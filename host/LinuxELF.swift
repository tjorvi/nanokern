import Foundation

let pageSize = 16 * 1024
let nativeBase: UInt64 = 0x4000_8000
let nativeCapacity = 32 * 1024
let linuxStackTop: UInt64 = 1 << 47
let linuxStackSize: UInt64 = 128 * 1024
// The signal return trampoline below the stack: mov x8, #139; svc #0.
// It matches TRAMPOLINE in host/linux_exec.py.
let linuxTrampoline = linuxStackTop - linuxStackSize - UInt64(16 * 1024)
let linuxTrampolineCode = Data([0x68, 0x11, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4])

// One page-aligned run of the catalog record. Flags use the ELF PF_X (1),
// PF_W (2), and PF_R (4) bits. Bytes past `bytes.count` start zeroed.
struct Region {
    var address: UInt64
    var pages: Int
    var flags: UInt32
    var bytes: Data
}

// A zero entry identifies the native flat-image ABI. phdr is where the
// program headers load, or 0 when no segment holds them.
struct App {
    var entry: UInt64
    var regions: [Region]
    var phdr: UInt64 = 0
    var phnum = 0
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
    var phdr: UInt64 = 0
    for i in 0..<count {
        let p = Int(table) + i * 56
        let kind = word(p, UInt32.self)
        if kind == 2 || kind == 3 { fail("dynamic Linux ELF is unsupported") }
        if kind == 6 { phdr = word(p + 16, UInt64.self) } // PT_PHDR
        if kind != 1 { continue }
        let flags = word(p + 4, UInt32.self) & 7
        let offset = word(p + 8, UInt64.self)
        let va = word(p + 16, UInt64.self)
        let size = word(p + 32, UInt64.self)
        let memory = word(p + 40, UInt64.self)
        if phdr == 0, offset <= table, table + UInt64(count * 56) <= offset &+ size {
            phdr = va + table - offset
        }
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
    regions.append(Region(address: linuxTrampoline, pages: 1, flags: 5, bytes: linuxTrampolineCode))
    return App(entry: entry, regions: regions, phdr: phdr, phnum: count)
}

// The initial stack contents for a Linux process: argc, argv, an empty envp,
// the auxiliary vector, then the strings and AT_RANDOM bytes they point to.
// The kernel copies the block so it ends at linuxStackTop and sets SP to its
// first byte, so the pointers are absolute. AT_EXECFN points at argv[0].
// The vector matches start_block in host/linux_exec.py.
let linuxHwcap: UInt64 = 0xB3F7FB

func linuxStartBlock(_ arguments: [String], _ app: App) -> Data {
    let strings = arguments.map { Data($0.utf8) + [0] }
    let words = 1 + arguments.count + 1 + 1 + 2 * 16
    let stringBytes = strings.reduce(16) { $0 + $1.count }
    let size = (words * 8 + stringBytes + 15) & ~15
    guard size <= pageSize else { fail("Linux arguments exceed one page") }
    let base = linuxStackTop - UInt64(size)
    var cursor = base + UInt64(words * 8)
    let random = cursor
    cursor += 16
    var block = Data()
    func put(_ word: UInt64) { withUnsafeBytes(of: word.littleEndian) { block.append(contentsOf: $0) } }
    put(UInt64(arguments.count))
    let execfn = cursor
    for string in strings {
        put(cursor)
        cursor += UInt64(string.count)
    }
    put(0) // argv terminator
    put(0) // empty envp
    let auxv: [(UInt64, UInt64)] = [
        (3, app.phdr), (4, 56), (5, UInt64(app.phnum)), (6, UInt64(pageSize)), (9, app.entry),
        (11, 0), (12, 0), (13, 0), (14, 0), (16, linuxHwcap), (26, 0), (17, 100), (23, 0),
        (25, random), (31, execfn), (0, 0),
    ]
    for (key, value) in auxv { put(key); put(value) }
    var entropy = [UInt8](repeating: 0, count: 16)
    arc4random_buf(&entropy, entropy.count)
    block.append(contentsOf: entropy)
    for string in strings { block.append(string) }
    block.count = size
    return block
}
