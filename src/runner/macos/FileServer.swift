import Foundation

// VFS view of the sparse metadata window. Worker packet pages are private.
let bridgeOffset: UInt64 = 0x1a00_0000
let bridgeBytes = 0x0420_0000
let bridgeStride = 0x8000

// An optional second mailbox with its own address space and backing memory.
// The worker receives guest mount points and modes. Host paths stay here.
private func tmpSize(_ text: String) -> UInt64 {
    let size = UInt64(256 << 20)
    if text.isEmpty { return size }
    var s = text.lowercased()
    if s.hasPrefix("size=") { s.removeFirst(5) }
    let scale: UInt64 = s.hasSuffix("m") ? 1048576 : s.hasSuffix("k") ? 1024 : 1
    if scale != 1 { s.removeLast() }
    guard let n = UInt64(s), n > 0, n <= size / scale else { fail("invalid guest tmpfs size") }
    return n * scale
}

func fileServer() -> App {
    let bytes = serverImage("files.nano", section: "__files")
    var server = nativeELF(bytes)
    var config = Data()
    func put(_ value: UInt64) {
        withUnsafeBytes(of: value.littleEndian) { config.append(contentsOf: $0) }
    }
    put(UInt64(Date().timeIntervalSince1970 * 1e9))
    put(hostLinuxService ? 0 : 1)
    // Kind and backend index match kind_backend in vfs.rs. Every record
    // has the same shape so all providers can use the same overlay path.
    var records: [(spec: MountSpec, kind: Int, mode: Int, address: UInt64, size: UInt64)] = []
    for (spec, i) in zip(nanofsSpecs, imageIDs) {
        let image = nanofsImages[i]
        let mode = image.isShared ? 2 : (i == 0 && nanofsDurable ? 3 : 0)
        records.append((spec, i << 8, mode, image.address, UInt64(image.size)))
    }
    for (i, export) in exports.enumerated() {
        records.append((export, 7 | i << 8, 0, 0, 0))
    }
    for tmp in guestTmp {
        records.append((tmp, 1, 0, 0, tmpSize(tmp.source)))
    }
    put(UInt64(records.count))
    var targets = Set<String>()
    for record in records.sorted(by: { $0.spec.target.count < $1.spec.target.count }) {
        let spec = record.spec
        let path = spec.target
        guard path.utf8.count <= 480, path == "/" || !path.hasSuffix("/"),
              !path.contains("//"), !path.split(separator: "/").contains(where: { $0 == "." || $0 == ".." }),
              targets.insert(path).inserted,
              !hostLinuxService || !mounts.contains(where: { $0.target == path || $0.target.hasPrefix(path + "/") })
        else { fail("invalid or duplicate mount target " + path) }
        put(UInt64(record.kind))
        put(spec.layered ? 4 : (spec.readOnly ? 1 : UInt64(record.mode)))
        put(record.address)
        put(record.size)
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
        grant(0x9000_0000, 0x1000_0000, 0x0a00_0000 / pageSize)
        // Leave the TCP rings and packet pump private to networking.
        if internetAvailable { grant(0x9a00_0000, bridgeOffset, bridgeBytes / pageSize) }
        grant(0x9f80_0000, 0x1f80_0000, 0x0080_0000 / pageSize)
        grant(0xa000_0000, UInt64(pageSize), 1)
        // The rest of the window caches mapped files and shared memory.
        grant(0xb000_0000, 0x3000_0000, 81920)
    } else {
        grant(0x8000_0000, 0, 32768)
    }
    for image in nanofsImages {
        var addresses = [image.address]
        if image.address == NanoFsImage.base && !image.isShared { addresses.append(NanoFsImage.programs) }
        for address in addresses {
            let bytes = withUnsafeBytes(of: address.littleEndian) { Data($0) }
            server.regions.append(Region(address: address, pages: image.size / pageSize, flags: 8, bytes: bytes))
        }
    }
    return server
}
