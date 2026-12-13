import Foundation

let pageSize = 16 * 1024
let nativeBase: UInt64 = 0x2000_0000
// A flat test server's zero-initialized data. The built server places its
// own (linux/supervisor/server.ld).
let serverStateBase: UInt64 = 0x2001_0000
let serverStatePages = 8
let nativeCapacity = 32 * 1024

// One page-aligned run of a native app. Flags use the ELF PF_X (1), PF_W (2),
// and PF_R (4) bits. Bytes past `bytes.count` start zeroed.
struct Region {
    var address: UInt64
    var pages: Int
    var flags: UInt32
    var bytes: Data
}

// A catalog entry. A Linux app has no regions here: the Linux service checks
// its file at startup and builds its image from that file at each launch.
struct App {
    var linux: Bool
    var regions: [Region]
    var pages: Int { regions.reduce(0) { $0 + $1.pages } }
}

// Files starting with the ELF magic are Linux apps; anything else is a native
// flat binary linked at nativeBase with its entry at byte zero.
func loadApp(_ file: Data) -> App {
    if file.starts(with: [0x7f, 69, 76, 70]) { return App(linux: true, regions: []) }
    guard !file.isEmpty && file.count <= nativeCapacity else { fail("invalid flat app size") }
    return App(linux: false, regions: [Region(address: nativeBase, pages: nativeCapacity / pageSize, flags: 7, bytes: file)])
}

// A .nano ELF is a freestanding native image. Translate its load segments to
// ordinary catalog regions. No dynamic loader, relocation or Linux service.
func nativeELF(_ file: Data) -> App {
    func read<T: FixedWidthInteger>(_ offset: Int) -> T {
        file.withUnsafeBytes { T(littleEndian: $0.loadUnaligned(fromByteOffset: offset, as: T.self)) }
    }
    guard file.count >= 64, file.starts(with: [0x7f, 69, 76, 70, 2, 1, 1]),
          read(16) == UInt16(2), read(18) == UInt16(183), read(24) == nativeBase,
          read(54) == UInt16(56) else { fail("invalid native ELF header") }
    let start: UInt64 = read(32)
    let count = Int(read(56) as UInt16)
    guard start <= file.count, count <= (file.count - Int(start)) / 56 else {
        fail("invalid native program headers")
    }
    var regions = [Region]()
    var end = nativeBase
    for i in 0..<count {
        let p = Int(start) + 56 * i
        let type: UInt32 = read(p)
        if type == 2 || type == 3 { fail("dynamic native ELF") }
        if type != 1 { continue }
        let flags: UInt32 = read(p + 4)
        let offset: UInt64 = read(p + 8)
        let address: UInt64 = read(p + 16)
        let size: UInt64 = read(p + 32)
        let memory: UInt64 = read(p + 40)
        let stack = nativeBase + 0x8000
        guard address >= end, address < ramBase, address % UInt64(pageSize) == 0,
              memory > 0, memory <= ramBase - address, size <= memory,
              offset <= file.count, size <= file.count - Int(offset),
              address >= stack + UInt64(pageSize) || address + memory <= stack,
              [4, 5, 6].contains(flags) else { fail("invalid native load segment") }
        let pages = (Int(memory) + pageSize - 1) / pageSize
        end = address + UInt64(pages * pageSize)
        regions.append(Region(address: address, pages: pages, flags: flags,
                              bytes: file.subdata(in: Int(offset)..<Int(offset + size))))
    }
    guard let first = regions.first, first.address == nativeBase, first.flags == 5,
          !first.bytes.isEmpty else { fail("missing native entry") }
    return App(linux: false, regions: regions)
}
