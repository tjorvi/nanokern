import Foundation

let pageSize = 16 * 1024
let nativeBase: UInt64 = 0x4000_8000
let nativeCapacity = 32 * 1024
let linuxStackTop: UInt64 = 1 << 47
let linuxStackSize: UInt64 = 128 * 1024

// One page-aligned run of the catalog record. Flags use the ELF PF_X (1),
// PF_W (2), and PF_R (4) bits. Bytes past `bytes.count` start zeroed.
struct Region {
    var address: UInt64
    var pages: Int
    var flags: UInt32
    var bytes: Data
}

// A zero entry identifies the native flat-image ABI.
struct App {
    var entry: UInt64
    var regions: [Region]
    var pages: Int { regions.reduce(0) { $0 + $1.pages } }
}

// Executables load below linuxMmapBase; the service places mmap areas and
// the stack above it. EL0 also may not map pages the kernel uses through the
// shared translation tables, including the host memory window.
let linuxMmapBase: UInt64 = 1 << 36

func reservedPage(_ address: UInt64) -> Bool {
    if (0x1000_0000..<0x1200_0000).contains(address) { return true }
    if (0x4000_0000..<0x4200_0000).contains(address) {
        return !(0x4000_8000..<0x4001_4000).contains(address)
    }
    if (hostMemoryBase..<hostMemoryBase + UInt64(hostMemorySize)).contains(address) { return true }
    return address >= linuxMmapBase
}

func loadApp(_ file: Data) -> App {
    guard file.starts(with: [0x7f, 69, 76, 70]) else {
        guard !file.isEmpty && file.count <= nativeCapacity else { fail("invalid flat app size") }
        return App(entry: 0, regions: [Region(address: nativeBase, pages: nativeCapacity / pageSize, flags: 7, bytes: file)])
    }
    func word<T: FixedWidthInteger>(_ offset: Int, _: T.Type) -> T {
        file.withUnsafeBytes { T(littleEndian: $0.loadUnaligned(fromByteOffset: offset, as: T.self)) }
    }
    guard file.count >= 64, file[4] == 2, file[5] == 1, file[6] == 1,
          word(16, UInt16.self) == 2, word(18, UInt16.self) == 183,
          word(20, UInt32.self) == 1, word(52, UInt16.self) == 64,
          word(54, UInt16.self) == 56 else { fail("expected static AArch64 ELF64 ET_EXEC") }
    let entry = word(24, UInt64.self)
    let table = word(32, UInt64.self)
    let count = Int(word(56, UInt16.self))
    guard table <= UInt64(file.count), count <= (file.count - Int(table)) / 56 else {
        fail("invalid ELF program header table")
    }
    // Build the image page by page so segments sharing a page merge their
    // bytes and permissions.
    var pages: [UInt64: (flags: UInt32, bytes: Data)] = [:]
    var executableEntry = false
    for i in 0..<count {
        let p = Int(table) + i * 56
        let kind = word(p, UInt32.self)
        if kind == 2 || kind == 3 { fail("dynamic Linux ELF is unsupported") }
        if kind != 1 { continue }
        let flags = word(p + 4, UInt32.self) & 7
        let offset = word(p + 8, UInt64.self)
        let va = word(p + 16, UInt64.self)
        let size = word(p + 32, UInt64.self)
        let memory = word(p + 40, UInt64.self)
        guard size <= memory, offset <= UInt64(file.count), size <= UInt64(file.count) - offset,
              va < linuxStackTop, memory <= linuxStackTop - va else {
            fail("ELF load segment outside file or address space")
        }
        if memory == 0 { continue }
        let first = va / UInt64(pageSize)
        let last = (va + memory - 1) / UInt64(pageSize)
        for page in first...last {
            guard !reservedPage(page * UInt64(pageSize)) else {
                fail("ELF load segment overlaps a reserved address at 0x\(String(page * UInt64(pageSize), radix: 16))")
            }
            pages[page, default: (0, Data(count: pageSize))].flags |= flags
        }
        var copied: UInt64 = 0
        while copied < size {
            let address = va + copied
            let page = address / UInt64(pageSize)
            let within = Int(address % UInt64(pageSize))
            let length = min(UInt64(pageSize - within), size - copied)
            let source = Int(offset + copied)
            pages[page]!.bytes.replaceSubrange(within..<within + Int(length), with: file[source..<source + Int(length)])
            copied += length
        }
        if flags & 1 != 0 && entry >= va && entry - va < size { executableEntry = true }
    }
    guard executableEntry, entry % 4 == 0 else { fail("invalid ELF entry point") }
    // Coalesce consecutive pages with equal permissions and drop trailing zeros.
    var regions: [Region] = []
    for page in pages.keys.sorted() {
        let (flags, bytes) = pages[page]!
        let address = page * UInt64(pageSize)
        if var last = regions.last, last.flags == flags,
           last.address + UInt64(last.pages * pageSize) == address {
            last.bytes.count = last.pages * pageSize
            last.bytes.append(bytes)
            last.pages += 1
            regions[regions.count - 1] = last
        } else {
            regions.append(Region(address: address, pages: 1, flags: flags, bytes: bytes))
        }
        let trimmed = regions[regions.count - 1].bytes
        if let end = trimmed.lastIndex(where: { $0 != 0 }) {
            regions[regions.count - 1].bytes = Data(trimmed.prefix(through: end))
        } else {
            regions[regions.count - 1].bytes = Data()
        }
    }
    return App(entry: entry, regions: regions)
}
