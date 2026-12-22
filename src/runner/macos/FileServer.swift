import Foundation

// An optional second mailbox with its own address space and backing memory.
// The worker receives guest mount points and modes. Host paths stay here.
func fileServer(tmp: MountSpec?, nanofs: (MountSpec, Int, Bool, Bool)?, other: [MountSpec]) -> App {
    let directory = URL(fileURLWithPath: CommandLine.arguments[0]).deletingLastPathComponent()
    guard let bytes = try? Data(contentsOf: directory.appendingPathComponent("files.nano")) else {
        fail("run ./boot (or ./src/nanolin/core/vfs/build) before using guest mounts")
    }
    var server = nativeELF(bytes)
    var config = Data()
    func put(_ value: UInt64) {
        withUnsafeBytes(of: value.littleEndian) { config.append(contentsOf: $0) }
    }
    var size = UInt64(256 << 20)
    if let text = tmp?.source, !text.isEmpty {
        var s = text.lowercased()
        if s.hasPrefix("size=") { s.removeFirst(5) }
        let scale: UInt64 = s.hasSuffix("m") ? 1048576 : s.hasSuffix("k") ? 1024 : 1
        if scale != 1 { s.removeLast() }
        guard let n = UInt64(s), n > 0, n <= size / scale else { fail("invalid guest tmpfs size") }
        size = n * scale
    }
    put(size)
    put(tmp?.readOnly == true ? 1 : 0)
    put(UInt64(Date().timeIntervalSince1970 * 1e9))
    for mount in [nil, tmp] {
        guard let m = mount else { put(0); continue }
        let target = m.target
        guard target.utf8.count <= 1024, target == "/" || !target.hasSuffix("/"),
              !target.contains("//"), !target.split(separator: "/").contains(where: { $0 == "." || $0 == ".." }),
              !hostLinuxService || !other.contains(where: { $0.target == target || $0.target.hasPrefix(target + "/") })
        else { fail("guest mount requires a distinct canonical subtree") }
        put(UInt64(target.utf8.count))
        config.append(contentsOf: target.utf8)
    }
    // Without the host service, the VFS serves pipes, socketpairs and polling itself.
    put(hostLinuxService ? 0 : 1)
    // Optional direct-mapped NanoFS image (runner/NanoFs.swift).
    if let (nf, nfSize, nfShared, durable) = nanofs {
        let target = nf.target
        guard target.utf8.count <= 1024, target == "/" || !target.hasSuffix("/"),
              !target.contains("//"), !target.split(separator: "/").contains(where: { $0 == "." || $0 == ".." })
        else { fail("nanofs mount requires a canonical target") }
        put(UInt64(target.utf8.count))
        config.append(contentsOf: target.utf8)
        put(NanoFsImage.base)
        put(UInt64(nfSize))
        put(nanofsOverlay ? 4 : (durable ? 3 : (nfShared ? 2 : (nf.readOnly ? 1 : 0))))
    } else {
        put(0); put(0); put(0); put(0)
    }
    // One volume may be the root and hold the other; otherwise they are apart.
    if let a = nanofs?.0.target, let b = tmp?.target,
       a == b || (a != "/" && b != "/" && (a.hasPrefix(b + "/") || b.hasPrefix(a + "/"))) {
        fail("overlapping guest mounts")
    }
    put(UInt64(exports.count))
    var targets = Set([tmp?.target, nanofs?.0.target].compactMap { $0 })
    for export in exports {
        let path = export.target
        guard path.utf8.count <= 480, path == "/" || !path.hasSuffix("/"),
              !path.contains("//"), !path.split(separator: "/").contains(where: { $0 == "." || $0 == ".." }),
              targets.insert(path).inserted else { fail("invalid or duplicate mount target " + path) }
        put(export.readOnly ? 1 : 0)
        put(UInt64(path.utf8.count))
        config.append(contentsOf: path.utf8)
    }
    guard config.count <= pageSize else { fail("mounts exceed VFS startup page") }
    server.regions.append(Region(address: 0x2fff_c000, pages: 1, flags: 4, bytes: config))
    func grant(_ address: UInt64, _ offset: UInt64, _ pages: Int) {
        let bytes = withUnsafeBytes(of: (sharedMemoryBase + offset).littleEndian) { Data($0) }
        server.regions.append(Region(address: address, pages: pages, flags: 8, bytes: bytes))
    }
    if !hostLinuxService {
        // The supervisor uses the low half for its catalog and app images.
        // Give tmpfs separate backing, sharing only the console and VFS state.
        grant(0x8000_0000, 0x2000_0000, 16384)
        grant(0x9000_0000, 0x1000_0000, 16384)
        grant(0xa000_0000, UInt64(pageSize), 1)
        // The rest of the window caches mapped files and shared memory.
        grant(0xb000_0000, 0x3000_0000, 81920)
    } else {
        grant(0x8000_0000, 0, 32768)
    }
    if let (_, nfSize, nfShared, _) = nanofs {
        for base in nfShared ? [NanoFsImage.base] : [NanoFsImage.base, NanoFsImage.programs] {
            let bytes = withUnsafeBytes(of: base.littleEndian) { Data($0) }
            server.regions.append(Region(address: base, pages: nfSize / pageSize, flags: 8, bytes: bytes))
        }
    }
    return server
}
