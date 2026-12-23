import Darwin
import Foundation
import Hypervisor

// Wire format shared with vfs/directory.rs and vfs/ops.rs. The only
// authority supplied by the guest is an index into the configured exports.
enum Operation: Int64 {
    case lookup = 1, add, remove, info, list, open, close, read, write, seek
    case sync, used, resize, attr, rename, setXattr, getXattr, listXattr, removeXattr
}

struct Failure: Error {
    let code: Int64
    init(_ code: Int64) { self.code = code }
    init() {
        switch errno {
        case EAGAIN: code = -11
        case ENOTEMPTY: code = -39
        case ELOOP: code = -40
        case ENAMETOOLONG: code = -36
        case EDQUOT: code = -122
        case ENOTSUP: code = -95
        case 1...34: code = -Int64(errno)
        default: code = -5
        }
    }
}

private func checked<T: SignedInteger>(_ value: T) throws -> T {
    if value < 0 { throw Failure() }
    return value
}

let directoryCapacity = 128 * 1024 // ops::BUF_MAX
typealias Name = [CChar]

// LIST records have a ten-byte header followed by the raw component bytes.
func appendEntry(_ ino: UInt64, _ type: UInt8, _ name: Name, to data: UnsafeMutableRawPointer,
                 used: inout Int, limit: Int) -> Bool {
    guard used + 10 + name.count <= limit else { return false }
    data.storeBytes(of: ino, toByteOffset: used, as: UInt64.self)
    data.storeBytes(of: type, toByteOffset: used + 8, as: UInt8.self)
    data.storeBytes(of: UInt8(name.count), toByteOffset: used + 9, as: UInt8.self)
    name.withUnsafeBytes { data.advanced(by: used + 10).copyMemory(from: $0.baseAddress!, byteCount: $0.count) }
    used += 10 + name.count
    return true
}

// Overlay LIST resumes by raw byte order, even when another layer supplied
// the cursor. Keep only the prefix that fits and the first excluded name.
struct OverlayPage {
    let after: Name
    let limit: Int
    private var rows: [(UInt64, UInt8, Name)] = []
    private var used = 0
    private var excluded: Name?

    init(after: Name, limit: Int) {
        self.after = after
        self.limit = limit
    }

    private func before(_ a: Name, _ b: Name) -> Bool {
        a.lexicographicallyPrecedes(b) { UInt8(bitPattern: $0) < UInt8(bitPattern: $1) }
    }

    mutating func add(_ ino: UInt64, _ type: UInt8, _ name: Name) {
        guard before(after, name) else { return }
        if let excluded, !before(name, excluded) { return }
        let index = rows.firstIndex { before(name, $0.2) } ?? rows.count
        rows.insert((ino, type, name), at: index)
        used += 10 + name.count
        while used > limit {
            let last = rows.removeLast().2
            excluded = last
            used -= 10 + last.count
        }
    }

    func write(to data: UnsafeMutableRawPointer) -> Int64 {
        var offset = 0
        for (ino, type, name) in rows {
            _ = appendEntry(ino, type, name, to: data, used: &offset, limit: limit)
        }
        return Int64(offset)
    }
}

protocol ExportVolume {
    func perform(_ op: Operation, _ id: Int64, _ a: Int, _ b: Int, _ c: Int,
                 _ input: Name, _ data: UnsafeMutableRawPointer) throws -> Int64
}

let exportNodes = 65536 // limits::files::HOST_NODES
let exportHandles = 8192 // limits::files::STORAGE_HANDLES

final class DirectoryDevice: @unchecked Sendable {
    private let lock = NSLock()
    private let volumes: [any ExportVolume]
    private let memory: UnsafeMutableRawPointer

    init(_ specs: [MountSpec], _ policies: [String: DirectoryPolicy], _ events: FileHandle?) {
        volumes = specs.map {
            if $0.op == "git" {
                do { return try GitVolume($0) }
                catch { fail("cannot mount Git source: \(error)") }
            }
            return DirectoryVolume($0, policies[$0.target], events)
        }
        let size = 9 * pageSize // limits::files::HOST_PAGES
        guard let p = mmap(nil, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0),
              p != MAP_FAILED else { fail("allocate directory window") }
        memory = p
        check(hv_vm_map(p, BlockDevice.base + 0x40000, size, UInt64(HV_MEMORY_READ | HV_MEMORY_WRITE)), "map directory window")
    }

    // A failed compare-and-swap on one branch must not discard other mounts.
    func commitBranches() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        var ok = true
        for case let volume as GitVolume in volumes {
            do { try volume.commit() }
            catch {
                fputs("nano: Git writeback failed: \(error)\n", stderr)
                ok = false
            }
        }
        return ok
    }

    func serve() {
        lock.lock()
        defer { lock.unlock() }
        let header = memory.assumingMemoryBound(to: Int64.self)
        let data = memory.advanced(by: 64)
        let (volume, opcode, key, a, b, c, length) = (Int(header[0]), header[1], header[2], Int(header[3]), Int(header[4]), Int(header[5]), Int(header[6]))
        do {
            guard volumes.indices.contains(volume), let op = Operation(rawValue: opcode),
                  (0...directoryCapacity).contains(length) else { throw Failure(-22) }
            // Snapshot names before validation. File data may transfer directly.
            let input = op == .write ? [] : Array(UnsafeBufferPointer(start: data.assumingMemoryBound(to: CChar.self), count: length))
            if op == .write && b != length { throw Failure(-22) }
            header[0] = try volumes[volume].perform(op, key, a, b, c, input, data)
        } catch let error as Failure { header[0] = error.code }
        catch { header[0] = -5 }
    }
}

private final class DirectoryVolume: ExportVolume {
    private let root: Int32
    private let device: dev_t
    private let readOnly: Bool
    private var nodes: [Int64: (parent: Int64, name: Name)] = [:]
    private var files: [Int64: (ino: Int64, fd: Int32, writable: Bool)] = [:]
    private var next: Int64 = 0

    private let sourceRoot: String
    private let policy: DirectoryPolicy?
    private let events: FileHandle?

    // Pin each component separately. A directory prepared by another child
    // may have changed between the MCP request and the runner starting.
    private static func pin(_ path: String) -> Int32 {
        let flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW
        var fd = open("/", flags)
        for part in path.split(separator: "/") {
            let next = openat(fd, String(part), flags)
            close(fd)
            guard next >= 0 else { fail("cannot pin policy root") }
            fd = next
        }
        guard actualPath(fd) == path else { fail("policy requires canonical directory spelling") }
        return fd
    }

    private static func actualPath(_ fd: Int32) -> String? {
        var bytes = [CChar](repeating: 0, count: Int(PATH_MAX))
        guard fcntl(fd, F_GETPATH, &bytes) == 0 else { return nil }
        return String(validatingCString: bytes)
    }

    private func path(_ id: Int64, _ leaf: Name? = nil) throws -> [String] {
        var parts: [String] = []
        func append(_ name: Name) throws {
            guard let text = String(validatingCString: name) else { throw Failure(-13) }
            parts.append(text)
        }
        if let leaf { try append(leaf) }
        var current = id
        while current != 1 {
            guard parts.count <= nodes.count + 1, let node = nodes[current] else { throw Failure(-2) }
            try append(node.name)
            current = node.parent
        }
        return parts.reversed()
    }

    // Another VM may rename a shared file while this one holds it open.
    // A stale descriptor must not keep write access at the new location.
    private func verify(_ fd: Int32, _ id: Int64) throws {
        guard policy != nil else { return }
        let expected = ([sourceRoot] + (try path(id))).joined(separator: "/")
        var st = stat()
        guard Self.actualPath(fd) == expected, fstat(fd, &st) == 0,
              st.st_mode & S_IFMT == S_IFDIR || st.st_nlink == 1 else { throw Failure(-13) }
    }

    private func require(_ access: Access, _ id: Int64, _ leaf: Name? = nil) throws {
        guard let policy else { return }
        let parts = try path(id, leaf)
        let layers = policy.denied(access, parts)
        if !layers.isEmpty {
            policy.report(access, parts, layers, to: events)
            throw Failure(access == .see ? -2 : -13)
        }
    }

    init(_ spec: MountSpec, _ policy: DirectoryPolicy?, _ events: FileHandle?) {
        if let policy, !policy.rootDenials().isEmpty {
            policy.report(.see, [], policy.rootDenials(), to: events)
            fail("mount root hidden by directory policy")
        }
        sourceRoot = spec.source
        self.policy = policy
        self.events = events
        readOnly = spec.readOnly
        root = policy != nil ? Self.pin(spec.source) : open(spec.source, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        var st = stat()
        guard root >= 0, fstat(root, &st) == 0 else { fail("cannot mount directory " + spec.source) }
        device = st.st_dev
    }

    // Reopen from the pinned root. Each component came from a validated
    // name, never a symlink target. Verify identity after host-side renames.
    private func directory(_ id: Int64) throws -> Int32 {
        var path: [Name] = []
        var current = id
        while current != 1 {
            guard let node = nodes[current], path.count < PATH_MAX else { throw Failure(-2) }
            path.append(node.name)
            current = node.parent
        }
        var fd = try checked(openat(root, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC))
        do {
            for name in path.reversed() {
                let child = try checked(openat(fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC))
                close(fd)
                fd = child
            }
            var st = stat()
            _ = try checked(fstat(fd, &st))
            if id != 1 && (st.st_dev != device || st.st_ino != UInt64(bitPattern: id)) { throw Failure(-2) }
            try verify(fd, id)
            return fd
        } catch { close(fd); throw error }
    }

    private func location(_ id: Int64) throws -> (Int32, Name) {
        if id == 1 { return (try directory(1), [46, 0]) }
        guard let node = nodes[id] else { throw Failure(-2) }
        return (try directory(node.parent), node.name)
    }

    private func inspect(_ dir: Int32, _ name: Name) throws -> stat {
        var st = stat()
        _ = try checked(fstatat(dir, name, &st, AT_SYMLINK_NOFOLLOW))
        guard st.st_dev == device else { throw Failure(-18) }
        guard [S_IFREG, S_IFDIR, S_IFLNK].contains(st.st_mode & S_IFMT) else { throw Failure(-95) }
        if policy != nil && name != [46, 0] {
            // Paths are the authority. Reject alternate spellings on APFS
            // and multiply linked files that could alias a protected name.
            guard st.st_mode & S_IFMT == S_IFDIR || st.st_nlink == 1 else { throw Failure(-13) }
            let fd = try checked(openat(dir, name, O_EVTONLY | O_SYMLINK | O_CLOEXEC))
            defer { close(fd) }
            guard let real = Self.actualPath(fd), real.split(separator: "/").last.map(String.init) == String(validatingCString: name)
                else { throw Failure(-2) }
        }
        return st
    }

    private func remember(_ parent: Int64, _ name: Name, _ st: stat) throws -> Int64 {
        guard st.st_ino > 1, st.st_ino <= Int64.max else { throw Failure(-75) }
        let ino = Int64(st.st_ino)
        guard nodes[ino] != nil || nodes.count < exportNodes else { throw Failure(-23) }
        nodes[ino] = (parent, name)
        return ino
    }

    private func acquire(_ id: Int64, _ access: Int32) throws -> Int32 {
        let (dir, name) = try location(id)
        defer { close(dir) }
        let st = try inspect(dir, name)
        guard st.st_mode & S_IFMT != S_IFLNK else { throw Failure(-40) }
        let fd = try checked(openat(dir, name, access | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK))
        var actual = stat()
        guard fstat(fd, &actual) == 0, actual.st_dev == device, actual.st_ino == st.st_ino,
              id == 1 || actual.st_ino == UInt64(bitPattern: id) else { close(fd); throw Failure(-2) }
        do { try verify(fd, id) }
        catch { close(fd); throw error }
        return fd
    }

    private func list(_ id: Int64, _ after: Name, _ limit: Int, _ data: UnsafeMutableRawPointer) throws -> Int64 {
        let fd = try directory(id)
        guard let stream = fdopendir(fd) else { let e = Failure(); close(fd); throw e }
        defer { closedir(stream) }
        let parent = try policy.map { _ in try path(id) } ?? []
        var page = OverlayPage(after: after, limit: min(limit, directoryCapacity))
        var skipping = limit == 0 && !after.isEmpty
        var used = 0
        while true {
            errno = 0
            guard let entry = readdir(stream) else {
                if errno != 0 { throw Failure() }
                break
            }
            let n = Int(entry.pointee.d_namlen)
            guard n > 0, n <= 255 else { continue }
            let name = withUnsafeBytes(of: &entry.pointee.d_name) { Array($0.bindMemory(to: CChar.self).prefix(n)) }
            if name == [46] || name == [46,46] { continue }
            if skipping { skipping = name != after; continue }
            if let policy {
                guard let leaf = String(validatingCString: name + [0]),
                      policy.denied(.see, parent + [leaf]).isEmpty else { continue }
            }
            if limit > 0 {
                page.add(entry.pointee.d_ino, entry.pointee.d_type, name)
            } else if !appendEntry(entry.pointee.d_ino, entry.pointee.d_type, name, to: data,
                                   used: &used, limit: directoryCapacity) { break }
        }
        return limit > 0 ? page.write(to: data) : Int64(used)
    }

    func perform(_ op: Operation, _ id: Int64, _ a: Int, _ b: Int, _ c: Int,
                 _ input: Name, _ data: UnsafeMutableRawPointer) throws -> Int64 {
        func component(_ bytes: ArraySlice<CChar>) throws -> Name {
            guard (1...255).contains(bytes.count), !bytes.contains(0), !bytes.contains(47),
                  !bytes.elementsEqual([46]), !bytes.elementsEqual([46,46]) else { throw Failure(-22) }
            return Array(bytes) + [0]
        }
        if readOnly && [.add, .remove, .write, .resize, .attr, .rename, .setXattr, .removeXattr].contains(op) {
            throw Failure(-30)
        }
        if policy != nil {
            switch op {
            case .open: try require(a & 2 != 0 ? .write : .read, id)
            case .info, .list: try require(.see, id)
            case .resize, .attr, .setXattr, .removeXattr: try require(.write, id)
            case .read, .write, .seek:
                guard let file = files[id] else { throw Failure(-9) }
                try require(op == .write ? .write : .read, file.ino)
                try verify(file.fd, file.ino)
            default: break
            }
        }
        switch op {
        case .lookup, .add, .remove:
            guard a > 0, a <= input.count else { throw Failure(-22) }
            let name = try component(input.prefix(a))
            try require(op == .lookup ? .see : op == .add ? .create : .delete, id, name)
            let dir = try directory(id)
            defer { close(dir) }
            if op == .remove {
                let old = try inspect(dir, name)
                _ = try checked(unlinkat(dir, name, b == 0 ? 0 : AT_REMOVEDIR))
                if old.st_nlink == 1 || old.st_mode & S_IFMT == S_IFDIR {
                    nodes.removeValue(forKey: Int64(bitPattern: old.st_ino))
                }
                return 0
            }
            if op == .add {
                guard nodes.count < exportNodes else { throw Failure(-23) }
                let mode = mode_t(b & 0o777)
                switch b & 0o170000 {
                case 0o040000: _ = try checked(mkdirat(dir, name, mode))
                case 0o100000:
                    close(try checked(openat(dir, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode)))
                case 0o120000:
                    let target = input.dropFirst(a)
                    guard !target.isEmpty, !target.contains(0) else { throw Failure(-22) }
                    _ = try checked(symlinkat(Array(target) + [0], dir, name))
                case 0 where b == 0:
                    guard policy == nil else { throw Failure(-13) }
                    let (source, old) = try location(Int64(c))
                    defer { close(source) }
                    _ = try checked(linkat(source, old, dir, name, 0))
                default: throw Failure(-95)
                }
            }
            let st = try inspect(dir, name)
            data.storeBytes(of: Int64(st.st_mode), toByteOffset: 8, as: Int64.self)
            return try remember(id, name, st)
        case .rename:
            guard b > 0, b < input.count else { throw Failure(-22) }
            let old = try component(input.prefix(b)), name = try component(input.dropFirst(b))
            try require(.delete, id, old)
            try require(.create, Int64(a), name)
            let src = try directory(id)
            defer { close(src) }
            let dst = try directory(Int64(a))
            defer { close(dst) }
            let st = try inspect(src, old)
            if policy != nil {
                // Moving a directory could reclassify every descendant.
                guard st.st_mode & S_IFMT != S_IFDIR else { throw Failure(-13) }
                if renameatx_np(src, old, dst, name, UInt32(RENAME_EXCL)) != 0 {
                    guard errno == EEXIST else { throw Failure() }
                    try require(.delete, Int64(a), name)
                    _ = try inspect(dst, name)
                    _ = try checked(renameat(src, old, dst, name))
                }
            } else {
                _ = try checked(renameat(src, old, dst, name))
            }
            _ = try remember(Int64(a), name, st)
            return 0
        case .info:
            var st = stat()
            var length = 0
            if let f = files.values.first(where: { $0.ino == id }) {
                try verify(f.fd, id)
                _ = try checked(fstat(f.fd, &st))
            } else {
                let (dir, name) = try location(id)
                defer { close(dir) }
                st = try inspect(dir, name)
                guard id == 1 || st.st_ino == UInt64(bitPattern: id) else { throw Failure(-2) }
                if st.st_mode & S_IFMT == S_IFLNK {
                    try require(.read, id)
                    length = try checked(readlinkat(dir, name, data.advanced(by: 88).assumingMemoryBound(to: CChar.self), Int(PATH_MAX)))
                }
            }
            func ns(_ t: timespec) -> Int64 { Int64(t.tv_sec) &* 1_000_000_000 &+ Int64(t.tv_nsec) }
            let fields: [Int64] = [id, Int64(st.st_mode), Int64(st.st_uid), Int64(st.st_gid), Int64(st.st_nlink),
                                   st.st_size, ns(st.st_atimespec), ns(st.st_mtimespec), ns(st.st_ctimespec),
                                   ns(st.st_birthtimespec), st.st_blocks / 32]
            fields.withUnsafeBytes { data.copyMemory(from: $0.baseAddress!, byteCount: $0.count) }
            return Int64(length)
        case .list:
            return try list(id, input, b, data)
        case .open:
            guard files.count < exportHandles else { throw Failure(-23) }
            if readOnly && a & 2 != 0 { throw Failure(-30) }
            let fd: Int32
            let writable: Bool
            switch a {
            case 0:
                if !readOnly, let rw = try? acquire(id, O_RDWR) { fd = rw; writable = true }
                else { fd = try acquire(id, O_RDONLY); writable = false }
            case 1: fd = try acquire(id, O_RDONLY); writable = false
            case 2: fd = try acquire(id, O_WRONLY); writable = true
            case 3: fd = try acquire(id, O_RDWR); writable = true
            default: throw Failure(-22)
            }
            next &+= 1
            files[next] = (id, fd, writable)
            return next
        case .close:
            guard let file = files.removeValue(forKey: id) else { throw Failure(-9) }
            return Int64(try checked(close(file.fd)))
        case .read, .write, .seek:
            guard let file = files[id] else { throw Failure(-9) }
            let fd = file.fd
            if op == .seek {
                guard (0...2).contains(b) else { throw Failure(-22) }
                return try checked(lseek(fd, Int64(a), Int32(b)))
            }
            guard (0...directoryCapacity).contains(b) else { throw Failure(-22) }
            if op == .read {
                return Int64(try checked(a == -1 ? read(fd, data, b) : pread(fd, data, b, Int64(a))))
            }
            if a == -2 {
                _ = try checked(fcntl(fd, F_SETFL, O_APPEND))
                defer { _ = fcntl(fd, F_SETFL, 0) }
                return Int64(try checked(write(fd, data, b)))
            }
            return Int64(try checked(a == -1 ? write(fd, data, b) : pwrite(fd, data, b, Int64(a))))
        case .resize, .attr, .sync:
            if op == .sync && id == 0 { return 0 }
            let held = files.values.first(where: { $0.ino == id && (op != .resize || $0.writable) })
            let fd = try held?.fd ?? acquire(id, op == .resize ? O_WRONLY : O_RDONLY)
            defer { if held == nil { close(fd) } }
            try verify(fd, id)
            if op == .sync { return Int64(try checked(fsync(fd))) }
            if op == .resize { return Int64(try checked(ftruncate(fd, Int64(a)))) }
            if a == 0 { return Int64(try checked(fchmod(fd, mode_t(b & 0o777)))) }
            if a == 2 {
                func time(_ n: Int) -> timespec {
                    let frac = (n % 1_000_000_000 + 1_000_000_000) % 1_000_000_000
                    return timespec(tv_sec: n / 1_000_000_000 - (n < 0 && frac != 0 ? 1 : 0), tv_nsec: frac)
                }
                return Int64(try checked(futimens(fd, [time(b), time(c)])))
            }
            throw Failure(-95)
        case .used:
            var s = statfs()
            _ = try checked(fstatfs(root, &s))
            let blocks = a == 1 ? s.f_blocks : s.f_blocks &- s.f_bavail
            return Int64(clamping: (blocks &* UInt64(s.f_bsize)) / UInt64(pageSize))
        case .listXattr: return 0
        case .getXattr: throw Failure(-61)
        default: throw Failure(-95)
        }
    }
}
