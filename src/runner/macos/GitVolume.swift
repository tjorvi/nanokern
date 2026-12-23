import Darwin
import Foundation

// Freeze a revision before the first guest request. No checkout, filters or
// host pathname lookups. Only an explicitly writable branch has a ref to update.
private struct GitError: Error, CustomStringConvertible {
    let description: String
    init(_ message: String) { description = message }
}

private struct Repository {
    let path: String

    private func command(_ args: [String]) -> Process {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/git")
        process.arguments = ["--no-replace-objects", "-C", path, "-c", "core.hooksPath=/dev/null", "-c", "gc.auto=0", "-c", "maintenance.auto=false"] + args
        var env = ProcessInfo.processInfo.environment.filter { !$0.key.hasPrefix("GIT_") }
        env["GIT_NO_LAZY_FETCH"] = "1"
        env["GIT_TERMINAL_PROMPT"] = "0"
        process.environment = env
        return process
    }

    func run(_ args: [String], input: FileHandle? = nil, output: FileHandle? = nil) throws -> Data {
        let process = command(args), pipe = Pipe()
        process.standardInput = input ?? FileHandle.nullDevice
        if let output { process.standardOutput = output }
        else { process.standardOutput = pipe }
        try process.run()
        let result = output == nil ? pipe.fileHandleForReading.readDataToEndOfFile() : Data()
        process.waitUntilExit()
        guard process.terminationReason == .exit, process.terminationStatus == 0 else { throw GitError("git \(args[0]) failed in \(path)") }
        return result
    }

    // The expected old ID catches deletion and movement. Check the ref type
    // under Git's transaction lock as well: a symbolic alias can resolve to
    // the very same ID. Closing stdin before commit aborts the transaction.
    func advance(_ ref: String, from old: String, to new: String) throws {
        let process = command(["update-ref", "--no-deref", "--stdin"])
        let input = Pipe(), output = Pipe()
        process.standardInput = input
        process.standardOutput = output
        try process.run()
        let writer = input.fileHandleForWriting
        defer {
            try? writer.close()
            process.waitUntilExit()
        }
        func exchange(_ request: String, _ expected: String) throws {
            try writer.write(contentsOf: Data(request.utf8))
            let reply = output.fileHandleForReading.readData(ofLength: expected.utf8.count)
            guard reply.elementsEqual(expected.utf8) else { throw GitError("Git rejected \(ref)") }
        }
        try exchange("start\n", "start: ok\n")
        try exchange("update \(ref) \(new) \(old)\nprepare\n", "prepare: ok\n")
        guard try branch(ref).tip == old else { throw GitError("Git branch changed: \(ref)") }
        try exchange("commit\n", "commit: ok\n")
    }

    func oid(_ args: [String], input: FileHandle? = nil) throws -> String {
        let value = String(decoding: try run(args, input: input).dropLast(), as: UTF8.self)
        guard !value.isEmpty, value.allSatisfy({ $0.isHexDigit }) else { throw GitError("invalid Git object ID") }
        return value
    }

    // Resolve the exact local ref and its tip in one read. A symbolic alias
    // must not grant permission to move the branch it references.
    func branch(_ revision: String) throws -> (ref: String, tip: String) {
        let ref = revision.hasPrefix("refs/heads/") ? revision : "refs/heads/" + revision
        guard revision != "HEAD", !revision.hasPrefix("-"),
              !revision.hasPrefix("refs/") || revision.hasPrefix("refs/heads/") else {
            throw GitError(":rw requires an existing local branch")
        }
        _ = try run(["check-ref-format", ref])
        let refs = try run(["for-each-ref", "--format=%(refname)%00%(objectname)%00%(symref)", ref])
        for line in refs.split(separator: 10) {
            let parts = line.split(separator: 0, omittingEmptySubsequences: false)
            if parts.count == 3, parts[0].elementsEqual(ref.utf8), parts[2].isEmpty {
                return (ref, String(decoding: parts[1], as: UTF8.self))
            }
        }
        throw GitError(":rw requires an existing local branch: \(revision)")
    }
}

private final class GitNode {
    let id: Int64
    var mode: Int64
    let originalSize: Int64
    var bytes: Data?
    var size: Int64 { bytes.map { Int64($0.count) } ?? originalSize }
    var oid = ""
    var gitlink = false
    var changed = false
    var links: Int64 = 1
    var modified = Int64(Date().timeIntervalSince1970 * 1e9)
    let start: Int64
    var children: [Name: GitNode] = [:]
    var directory: Bool { mode & 0o170000 == 0o040000 }
    var link: Bool { mode & 0o170000 == 0o120000 }

    init(_ id: Int64, _ mode: Int64, _ size: Int64 = 0, _ start: Int64 = 0) {
        self.id = id
        self.mode = mode
        self.originalSize = size
        self.start = start
    }
}

final class GitVolume: ExportVolume {
    private var nodes = [Int64(1): GitNode(1, 0o040755)]
    private var files: [Int64: (node: GitNode, offset: Int64, writable: Bool)] = [:]
    private var next: Int64 = 0
    private let repo: Repository
    private let branch: (ref: String, tip: String)?
    private var entries = 0
    private var edited = 0
    private let limit = 256 << 20 // limits::files::GIT_EDIT_BYTES
    private var dirty = false
    private let blobs: FileHandle
    private var length: Int64 = 0

    // tmpfile unlinks immediately. Neither normal exit nor a killed VM
    // leaves a checkout behind. Git's batch output goes straight to disk.
    private static func temporary() throws -> FileHandle {
        guard let file = tmpfile() else { throw GitError("cannot allocate Git snapshot") }
        defer { fclose(file) }
        let fd = fcntl(fileno(file), F_DUPFD_CLOEXEC, 0)
        guard fd >= 0 else { throw GitError("cannot open Git snapshot") }
        return FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    }

    init(_ spec: MountSpec) throws {
        guard let colon = spec.source.lastIndex(of: ":") else { fail("--git expects REPO:REV:TARGET[:ro|rw|overlay]") }
        let path = String(spec.source[..<colon]), rev = String(spec.source[spec.source.index(after: colon)...])
        guard !path.isEmpty, !rev.isEmpty else { fail("--git requires a repository and revision") }
        repo = Repository(path: path)
        branch = spec.readOnly ? nil : try repo.branch(rev)
        let commit = try branch?.tip ?? repo.oid(["rev-parse", "--verify", "--end-of-options", rev + "^{commit}"])
        let tree = try repo.run(["ls-tree", "--full-tree", "-rtlz", commit])
        blobs = try Self.temporary()
        if branch != nil { nodes[1]!.oid = try repo.oid(["rev-parse", commit + "^{tree}"]) }
        var paths: [Data: GitNode] = [Data(): nodes[1]!]
        var requests = Data()
        var offsets: [Data: Int64] = [:]
        for record in tree.split(separator: 0) {
            guard nodes.count < exportNodes else { fail("Git snapshot exceeds inode limit") }
            guard let tab = record.firstIndex(of: 9) else { fail("invalid Git tree") }
            let fields = String(decoding: record[..<tab], as: UTF8.self).split(separator: " ")
            let path = record[(tab + 1)...]
            let slash = path.lastIndex(of: 47)
            let name = path[(slash.map { $0 + 1 } ?? path.startIndex)...].map { CChar(bitPattern: $0) }
            guard fields.count == 4, let dir = paths[Data(path[..<(slash ?? path.startIndex)])],
                  (1...255).contains(name.count), name != [46], name != [46, 46],
                  name != Array(".git".utf8CString.dropLast()), dir.children[name] == nil else { fail("unsupported Git path") }
            let id = Int64(nodes.count + 1)
            let node: GitNode
            switch fields[0] {
            case "040000", "160000":
                node = GitNode(id, 0o040755)
                // Gitlinks appear as empty directories. Never fetch submodules.
                if fields[0] == "040000" { paths[Data(path)] = node }
            case "100644", "100755", "120000":
                let mode: Int64 = fields[0] == "120000" ? 0o120777 : fields[0] == "100755" ? 0o100755 : 0o100644
                guard let size = Int64(fields[3]), size >= 0, mode != 0o120777 || size <= PATH_MAX else {
                    fail("unsupported Git blob or symlink length")
                }
                let header = Data("\(fields[2]) blob \(size)\n".utf8)
                // Repeated blobs share storage, but keep distinct inodes and modes.
                if offsets[header] == nil {
                    offsets[header] = length
                    requests.append(contentsOf: "\(fields[2])\n".utf8)
                    guard size < Int64.max - length - Int64(header.count) else { fail("Git snapshot too large") }
                    length += Int64(header.count) + size + 1
                }
                node = GitNode(id, mode, size, offsets[header]! + Int64(header.count))
            default: fail("unsupported Git mode \(fields[0])")
            }
            node.oid = String(fields[2])
            node.gitlink = fields[0] == "160000"
            nodes[id] = node
            dir.children[name] = node
        }
        entries = nodes.count
        next = Int64(nodes.count)
        if requests.isEmpty { return }
        let ids = try Self.temporary()
        do {
            try ids.write(contentsOf: requests)
            try ids.seek(toOffset: 0)
        } catch { fail("cannot prepare Git snapshot: \(error)") }
        _ = try repo.run(["cat-file", "--batch"], input: ids, output: blobs)
        guard lseek(blobs.fileDescriptor, 0, SEEK_END) == length else { fail("incomplete Git snapshot") }
        for (header, offset) in offsets {
            var actual = Data(count: header.count)
            let n = actual.withUnsafeMutableBytes { pread(blobs.fileDescriptor, $0.baseAddress, $0.count, offset) }
            guard n == header.count, actual == header else { fail("unexpected Git blob header") }
        }
    }

    func perform(_ op: Operation, _ id: Int64, _ a: Int, _ b: Int, _ c: Int,
                 _ input: Name, _ data: UnsafeMutableRawPointer) throws -> Int64 {
        switch op {
        case .add, .remove, .rename, .resize, .attr, .setXattr, .removeXattr:
            guard branch != nil else { throw Failure(-30) }
            return try mutate(op, id, a, b, c, input)
        case .sync, .listXattr: return 0
        case .getXattr: throw Failure(-61)
        case .used:
            let extra = branch == nil ? 0 : (a == 1 ? limit : edited)
            return length / Int64(pageSize) + Int64(extra / pageSize)
        case .close:
            guard let file = files.removeValue(forKey: id) else { throw Failure(-9) }
            reclaim(file.node)
            return 0
        case .read, .write, .seek:
            guard let file = files[id] else { throw Failure(-9) }
            if op == .seek {
                guard (0...2).contains(b) else { throw Failure(-22) }
                let base = b == 0 ? 0 : b == 1 ? file.offset : file.node.size
                let (offset, overflow) = base.addingReportingOverflow(Int64(a))
                guard !overflow, offset >= 0 else { throw Failure(-22) }
                files[id]?.offset = offset
                return offset
            }
            let offset = a == -1 ? file.offset : (a == -2 && op == .write ? file.node.size : Int64(a))
            guard offset >= 0, (0...directoryCapacity).contains(b) else { throw Failure(-22) }
            if op == .write {
                guard branch != nil else { throw Failure(-30) }
                guard file.writable else { throw Failure(-9) }
                if b == 0 { return 0 }
                guard offset <= limit - b else { throw Failure(-28) }
                let end = Int(offset) + b
                try resize(file.node, max(Int(file.node.size), end))
                file.node.bytes!.withUnsafeMutableBytes {
                    $0.baseAddress!.advanced(by: Int(offset)).copyMemory(from: data, byteCount: b)
                }
                if a < 0 { files[id]?.offset = Int64(end) }
                return Int64(b)
            }
            if offset >= file.node.size { return 0 }
            let count = min(b, Int(file.node.size - offset))
            let n = read(file.node, offset, data, count)
            guard n >= 0 else { throw Failure() }
            if a == -1 { files[id]?.offset += Int64(n) }
            return Int64(n)
        default: break
        }
        guard let node = nodes[id] else { throw Failure(-2) }
        switch op {
        case .info:
            let time = node.modified
            let fields: [Int64] = [id, node.mode, 0, 0, node.directory ? 2 : node.links, node.size,
                                   time, time, time, time, (node.size + Int64(pageSize) - 1) / Int64(pageSize)]
            fields.withUnsafeBytes { data.copyMemory(from: $0.baseAddress!, byteCount: $0.count) }
            if node.link {
                let n = read(node, 0, data.advanced(by: 88), Int(node.size))
                guard n == node.size else { throw Failure(-5) }
                return node.size
            }
            return 0
        case .open:
            guard (0...3).contains(a) else { throw Failure(-22) }
            if a & 2 != 0 && branch == nil { throw Failure(-30) }
            guard files.count < exportHandles else { throw Failure(-23) }
            guard !node.link else { throw Failure(-40) }
            next += 1
            files[next] = (node, 0, branch != nil && a != 1)
            return next
        case .lookup:
            guard node.directory else { throw Failure(-20) }
            guard let child = node.children[input] else { throw Failure(-2) }
            data.storeBytes(of: child.mode, toByteOffset: 8, as: Int64.self)
            return child.id
        case .list:
            guard node.directory else { throw Failure(-20) }
            if b > 0 {
                var page = OverlayPage(after: input, limit: min(b, directoryCapacity))
                for (name, child) in node.children {
                    page.add(UInt64(child.id), UInt8(child.mode >> 12), name)
                }
                return page.write(to: data)
            }
            var pos = 0, skip = !input.isEmpty
            for (name, child) in node.children {
                if skip { skip = name != input; continue }
                if !appendEntry(UInt64(child.id), UInt8(child.mode >> 12), name, to: data,
                                used: &pos, limit: directoryCapacity) { break }
            }
            return Int64(pos)
        default: throw Failure(-95)
        }
    }
}

private extension GitVolume {
    func read(_ node: GitNode, _ offset: Int64, _ data: UnsafeMutableRawPointer, _ count: Int) -> Int {
        if let bytes = node.bytes {
            bytes.copyBytes(to: data.assumingMemoryBound(to: UInt8.self), from: Int(offset)..<(Int(offset) + count))
            return count
        }
        return pread(blobs.fileDescriptor, data, count, node.start + offset)
    }

    func resize(_ node: GitNode, _ size: Int) throws {
        guard !node.directory, !node.link, size >= 0 else { throw Failure(-22) }
        let previous = node.bytes?.count ?? 0
        guard size <= limit - edited + previous else { throw Failure(-28) }
        if node.bytes == nil {
            var bytes = Data(count: size)
            let keep = min(size, Int(node.originalSize))
            if keep > 0 {
                let n = bytes.withUnsafeMutableBytes { pread(blobs.fileDescriptor, $0.baseAddress, keep, node.start) }
                guard n == keep else { throw Failure(-5) }
            }
            node.bytes = bytes
        } else {
            node.bytes!.count = size
        }
        edited += size - previous
        node.modified = Int64(Date().timeIntervalSince1970 * 1e9)
        node.changed = true
        dirty = true
    }

    func reclaim(_ node: GitNode) {
        guard node.links == 0, !files.values.contains(where: { $0.node === node }) else { return }
        edited -= node.bytes?.count ?? 0
        nodes.removeValue(forKey: node.id)
    }

    func validate(_ name: Name) throws {
        guard (1...255).contains(name.count), !name.contains(0), !name.contains(47),
              name != [46], name != [46, 46],
              String(decoding: name.map { UInt8(bitPattern: $0) }, as: UTF8.self).lowercased() != ".git"
        else { throw Failure(-22) }
    }

    func mutate(_ op: Operation, _ id: Int64, _ a: Int, _ b: Int, _ c: Int, _ input: Name) throws -> Int64 {
        guard let node = nodes[id] else { throw Failure(-2) }
        switch op {
        case .resize:
            try resize(node, a)
            return 0
        case .attr:
            if a == 0 {
                node.mode = (node.mode & 0o170000) | Int64(b & 0o777)
                node.changed = true
                dirty = true
            } else if a == 2 { node.modified = Int64(c) }
            else { throw Failure(-95) }
            return 0
        case .add, .remove, .rename: break
        default: throw Failure(-95)
        }
        guard node.directory, !node.gitlink, node.links > 0 else { throw Failure(-20) }
        let n = op == .rename ? b : a
        guard n > 0, n <= input.count else { throw Failure(-22) }
        let name = Array(input.prefix(n))
        try validate(name)
        let rest = Array(input.dropFirst(n))
        let now = Int64(Date().timeIntervalSince1970 * 1e9)
        if op == .add {
            guard node.children[name] == nil else { throw Failure(-17) }
            guard entries < exportNodes else { throw Failure(-28) }
            let child: GitNode
            if b == 0 {
                guard let source = nodes[Int64(c)], !source.directory, source.links > 0 else { throw Failure(-1) }
                source.links += 1
                child = source
            } else {
                guard nodes.count < exportNodes else { throw Failure(-28) }
                let kind = b & 0o170000
                guard [0o040000, 0o100000, 0o120000].contains(kind) else { throw Failure(-95) }
                next += 1
                child = GitNode(next, Int64(kind | (b & 0o777)))
                if child.link {
                    guard !rest.isEmpty, rest.count <= PATH_MAX, !rest.contains(0) else { throw Failure(-22) }
                    guard rest.count <= limit - edited else { throw Failure(-28) }
                    child.bytes = Data(rest.map { UInt8(bitPattern: $0) })
                    edited += rest.count
                } else if !child.directory { child.bytes = Data() }
                child.changed = true
                nodes[child.id] = child
            }
            entries += 1
            node.children[name] = child
            node.modified = now
            node.changed = true
            dirty = true
            return child.id
        }
        guard let child = node.children[name] else { throw Failure(-2) }
        if op == .remove {
            guard child.directory == (b != 0) else { throw Failure(child.directory ? -21 : -20) }
            guard child.children.isEmpty else { throw Failure(-39) }
            entries -= 1
            child.links -= 1
            reclaim(child)
        } else {
            try validate(rest)
            guard let dest = nodes[Int64(a)], dest.directory, !dest.gitlink, dest.links > 0 else { throw Failure(-20) }
            if child.directory {
                var pending = [child]
                while let dir = pending.popLast() {
                    guard dir !== dest else { throw Failure(-22) }
                    pending.append(contentsOf: dir.children.values.filter { $0.directory })
                }
            }
            if let old = dest.children[rest] {
                if old === child { return 0 }
                guard old.directory == child.directory else { throw Failure(old.directory ? -21 : -20) }
                guard old.children.isEmpty else { throw Failure(-39) }
                entries -= 1
                old.links -= 1
                reclaim(old)
            }
            dest.children[rest] = child
            dest.modified = now
            dest.changed = true
        }
        node.children.removeValue(forKey: name)
        node.modified = now
        node.changed = true
        dirty = true
        return 0
    }
}

extension GitVolume {
    // Walk bottom-up without recursion. Reuse unchanged objects, including
    // gitlinks. Names are NUL-delimited tree entries, never host paths.
    func commit() throws {
        guard let branch, dirty, let root = nodes[1] else { return }
        let original = root.oid
        let input = try Self.temporary()
        func store(_ command: [String], _ data: Data) throws -> String {
            try input.truncate(atOffset: 0)
            try input.seek(toOffset: 0)
            try input.write(contentsOf: data)
            try input.seek(toOffset: 0)
            return try repo.oid(command, input: input)
        }
        var dirs = [root]
        var i = 0
        while i < dirs.count {
            let dir = dirs[i]
            dirs.append(contentsOf: dir.children.values.filter { $0.directory && !$0.gitlink })
            i += 1
        }
        var written = Set<Int64>()
        for dir in dirs.reversed() {
            if dir.children.values.contains(where: { $0.changed }) { dir.changed = true }
            if !dir.changed { continue }
            var entries = Data()
            for (name, child) in dir.children {
                let type: String
                if child.gitlink { type = "160000 commit" }
                else if child.directory {
                    if child.oid.isEmpty { continue }
                    type = "040000 tree"
                } else {
                    if let bytes = child.bytes, written.insert(child.id).inserted {
                        child.oid = try store(["hash-object", "-w", "--stdin"], bytes)
                    }
                    type = child.link ? "120000 blob" : child.mode & 0o100 != 0 ? "100755 blob" : "100644 blob"
                }
                entries.append(contentsOf: "\(type) \(child.oid)\t".utf8)
                entries.append(contentsOf: name.map { UInt8(bitPattern: $0) })
                entries.append(0)
            }
            dir.oid = entries.isEmpty && dir !== root ? "" : try store(["mktree", "-z"], entries)
        }
        guard root.oid != original else { return }
        let result = try repo.oid(["commit-tree", root.oid, "-p", branch.tip, "-m", "Save nanokern VM changes"])
        do {
            try repo.advance(branch.ref, from: branch.tip, to: result)
        } catch {
            throw GitError("could not advance \(branch.ref) from \(branch.tip) in \(repo.path). Unpublished commit \(result)")
        }
        fputs("nano: \(branch.ref) -> \(result)\n", stderr)
    }
}
