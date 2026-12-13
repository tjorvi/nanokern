import Foundation

// With --no-linux-service the private EL0 server runs Linux apps by itself.
// It sees this window of host memory, which starts at hostMemoryBase in guest
// physical memory, at el0WindowAddress in its own address space. The kernel
// maps low guest addresses itself, so the two differ. The runner writes the
// apps' table into the first page and the files and arguments after it. The
// server takes pages for its clients from the first free offset upwards.
//
// Window header (u64 words): app count, first free byte offset, then per app
// its catalog name address, file offset and size, arguments offset and size
// (NUL-terminated strings) and argument count.
let el0WindowPages = 32768
let el0WindowAddress: UInt64 = 0x10_0000_0000

func writeEL0Window(_ window: UnsafeMutableRawPointer, _ apps: [(name: UInt64, app: LinuxApp)]) {
    guard 16 + apps.count * 48 <= pageSize else { fail("too many Linux apps without a service") }
    var offset = pageSize
    func place(_ bytes: Data) -> (UInt64, UInt64) {
        let start = offset
        guard start + bytes.count <= el0WindowPages * pageSize else { fail("Linux apps exceed the EL0 window") }
        bytes.copyBytes(to: window.advanced(by: start).assumingMemoryBound(to: UInt8.self), count: bytes.count)
        offset = (start + bytes.count + pageSize - 1) / pageSize * pageSize
        return (UInt64(start), UInt64(bytes.count))
    }
    let words = window.assumingMemoryBound(to: UInt64.self)
    words[0] = UInt64(apps.count)
    for (i, entry) in apps.enumerated() {
        guard let file = try? Data(contentsOf: URL(fileURLWithPath: entry.app.path)) else {
            fail("cannot read " + entry.app.path)
        }
        let (fileOffset, fileSize) = place(file)
        let (argsOffset, argsSize) = place(Data(entry.app.arguments.map { $0 + "\0" }.joined().utf8))
        let fields = [entry.name, fileOffset, fileSize, argsOffset, argsSize, UInt64(entry.app.arguments.count)]
        for (j, value) in fields.enumerated() { words[2 + 6 * i + j] = value }
    }
    words[1] = UInt64(offset)
}
