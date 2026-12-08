import Foundation

// Normalize a static Linux ELF into Nano's existing fixed process window.
// A zero entry field in the catalog identifies the native flat-image ABI.
func loadApp(_ file: Data) -> (image: Data, entry: UInt32) {
    let base: UInt64 = 0x4000_8000
    let capacity = 20 * 1024
    guard file.starts(with: [0x7f, 69, 76, 70]) else {
        guard !file.isEmpty && file.count <= capacity else { fail("invalid flat app size") }
        return (file, 0)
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
    var image = Data()
    var executableEntry = false
    for i in 0..<count {
        let p = Int(table) + i * 56
        let kind = word(p, UInt32.self)
        if kind == 2 || kind == 3 { fail("dynamic Linux ELF is unsupported") }
        if kind != 1 { continue }
        let offset = word(p + 8, UInt64.self)
        let va = word(p + 16, UInt64.self)
        let size = word(p + 32, UInt64.self)
        let memory = word(p + 40, UInt64.self)
        guard size <= memory, offset <= UInt64(file.count), size <= UInt64(file.count) - offset,
              va >= base, va - base <= capacity, memory <= UInt64(capacity) - (va - base) else {
            fail("ELF load segment outside file or Nano image window")
        }
        let start = Int(va - base)
        let end = start + Int(memory)
        if end > image.count { image.count = end }
        image.replaceSubrange(start..<start + Int(size), with: file[Int(offset)..<Int(offset + size)])
        image.resetBytes(in: start + Int(size)..<end)
        if word(p + 4, UInt32.self) & 1 != 0 && entry >= va && entry - va < size {
            executableEntry = true
        }
    }
    guard executableEntry, entry % 4 == 0 else { fail("invalid ELF entry point") }
    return (image, UInt32(entry))
}
