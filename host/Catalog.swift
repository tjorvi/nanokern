import Foundation

let pageSize = 16 * 1024
let nativeBase: UInt64 = 0x2000_0000
// The private EL0 server's zero-initialized data (supervisor/server.ld).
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
