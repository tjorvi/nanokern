import Darwin
import Foundation

// Freeze a revision before the first guest request. No checkout, filters or
// host pathname lookups. The guest can only read ranges of the captured blobs.
private struct Repository {
    let path: String

    func run(_ args: [String], input: FileHandle? = nil, output: FileHandle? = nil) -> Data {
        let process = Process(), pipe = Pipe()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/git")
        process.arguments = ["--no-replace-objects", "-C", path] + args
        var env = ProcessInfo.processInfo.environment.filter { !$0.key.hasPrefix("GIT_") }
        env["GIT_NO_LAZY_FETCH"] = "1"
        env["GIT_TERMINAL_PROMPT"] = "0"
        process.environment = env
        process.standardInput = input ?? FileHandle.nullDevice
        if let output { process.standardOutput = output }
        else { process.standardOutput = pipe }
        do { try process.run() } catch { fail("cannot start git: \(error)") }
        let result = output == nil ? pipe.fileHandleForReading.readDataToEndOfFile() : Data()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else { fail("git \(args[0]) failed in \(path)") }
        return result
    }
}

private final class GitNode {
    let id: Int64
    let mode: Int64
    let size: Int64
    let start: Int64
    var children: [Name: GitNode] = [:]
    var directory: Bool { mode == 0o040755 }
    var link: Bool { mode == 0o120777 }

    init(_ id: Int64, _ mode: Int64, _ size: Int64 = 0, _ start: Int64 = 0) {
        self.id = id
        self.mode = mode
        self.size = size
        self.start = start
    }
}

final class GitVolume: ExportVolume {
    private var nodes = [Int64(1): GitNode(1, 0o040755)]
    private var files: [Int64: (node: GitNode, offset: Int64)] = [:]
    private var next: Int64 = 0
    private let time = Int64(Date().timeIntervalSince1970 * 1e9)
    private let blobs: FileHandle
    private var length: Int64 = 0

    // tmpfile unlinks immediately. Neither normal exit nor a killed VM
    // leaves a checkout behind. Git's batch output goes straight to disk.
    private static func temporary() -> FileHandle {
        guard let file = tmpfile() else { fail("cannot allocate Git snapshot") }
        defer { fclose(file) }
        let fd = fcntl(fileno(file), F_DUPFD_CLOEXEC, 0)
        guard fd >= 0 else { fail("cannot open Git snapshot") }
        return FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    }

    init(_ spec: MountSpec) {
        guard let colon = spec.source.lastIndex(of: ":") else { fail("--git expects REPO:REV:TARGET[:ro]") }
        let path = String(spec.source[..<colon]), rev = String(spec.source[spec.source.index(after: colon)...])
        guard !path.isEmpty, !rev.isEmpty else { fail("--git requires a repository and revision") }
        let repo = Repository(path: path)
        let hash = repo.run(["rev-parse", "--verify", "--end-of-options", rev + "^{commit}"])
        let commit = String(decoding: hash.dropLast(), as: UTF8.self)
        guard !commit.isEmpty, commit.allSatisfy({ $0.isHexDigit }) else { fail("invalid Git revision") }
        let tree = repo.run(["ls-tree", "--full-tree", "-rtlz", commit])
        blobs = Self.temporary()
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
            nodes[id] = node
            dir.children[name] = node
        }
        if requests.isEmpty { return }
        let ids = Self.temporary()
        do {
            try ids.write(contentsOf: requests)
            try ids.seek(toOffset: 0)
        } catch { fail("cannot prepare Git snapshot: \(error)") }
        _ = repo.run(["cat-file", "--batch"], input: ids, output: blobs)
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
        case .add, .remove, .rename, .resize, .write, .attr, .setXattr, .removeXattr: throw Failure(-30)
        case .sync, .listXattr: return 0
        case .getXattr: throw Failure(-61)
        case .used: return length / Int64(pageSize)
        case .close:
            guard files.removeValue(forKey: id) != nil else { throw Failure(-9) }
            return 0
        case .read, .seek:
            guard let file = files[id] else { throw Failure(-9) }
            if op == .seek {
                guard (0...2).contains(b) else { throw Failure(-22) }
                let base = b == 0 ? 0 : b == 1 ? file.offset : file.node.size
                let (offset, overflow) = base.addingReportingOverflow(Int64(a))
                guard !overflow, offset >= 0 else { throw Failure(-22) }
                files[id]?.offset = offset
                return offset
            }
            let offset = a == -1 ? file.offset : Int64(a)
            guard offset >= 0, (0...directoryCapacity).contains(b) else { throw Failure(-22) }
            if offset >= file.node.size { return 0 }
            let count = min(b, Int(file.node.size - offset))
            let n = pread(blobs.fileDescriptor, data, count, file.node.start + offset)
            guard n >= 0 else { throw Failure() }
            if a == -1 { files[id]?.offset += Int64(n) }
            return Int64(n)
        default: break
        }
        guard let node = nodes[id] else { throw Failure(-2) }
        switch op {
        case .info:
            let fields: [Int64] = [id, node.mode, 0, 0, node.directory ? 2 : 1, node.size,
                                   time, time, time, time, (node.size + Int64(pageSize) - 1) / Int64(pageSize)]
            fields.withUnsafeBytes { data.copyMemory(from: $0.baseAddress!, byteCount: $0.count) }
            if node.link {
                let n = pread(blobs.fileDescriptor, data.advanced(by: 88), Int(node.size), node.start)
                guard n == node.size else { throw Failure(-5) }
                return node.size
            }
            return 0
        case .open:
            guard a == 0 || a == 1 else { throw Failure(-30) }
            guard files.count < exportHandles else { throw Failure(-23) }
            guard !node.link else { throw Failure(-40) }
            next += 1
            files[next] = (node, 0)
            return next
        case .lookup:
            guard node.directory else { throw Failure(-20) }
            guard let child = node.children[input] else { throw Failure(-2) }
            data.storeBytes(of: child.mode, toByteOffset: 8, as: Int64.self)
            return child.id
        case .list:
            guard node.directory else { throw Failure(-20) }
            let limit = b > 0 ? min(b, directoryCapacity) : directoryCapacity
            var pos = 0, skip = !input.isEmpty
            for (name, child) in node.children {
                if skip { skip = name != input; continue }
                if !appendEntry(UInt64(child.id), UInt8(child.mode >> 12), name, to: data,
                                used: &pos, limit: limit) { break }
            }
            return Int64(pos)
        default: throw Failure(-95)
        }
    }
}
