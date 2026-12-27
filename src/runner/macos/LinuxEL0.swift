import Foundation

// With --no-linux-service the private EL0 server runs Linux apps by itself.
// It sees the supervisor's whole part of the host window, at
// sharedMemoryBase in guest physical memory, at el0WindowAddress in its own
// address space. The kernel maps low guest addresses itself, so the two
// differ. The runner writes the apps' table into the first page and the files
// and arguments after it. The server asks the kernel for its clients' memory.
//
// Window header (u64 words): app count, first free byte offset, then ten
// words per app: its catalog name address, file offset and size, arguments
// offset and size (NUL-terminated strings) and count, the same three for its
// environment, and flags. Flag 1 means the file is the program's path on a
// guest volume rather than its bytes. Flag 2 requests initial route installation. The page's last 32 bytes seed the
// server's random generator; it wipes them once read. The two words before
// them are the wall clock in nanoseconds since 1970 and the guest's virtual
// counter at the same moment.
let el0WindowPages = 131072
let el0WindowAddress: UInt64 = 0x10_0000_0000
// What the service's loader starts apps with (linux/service/process/loader.py).
let el0Environment = ["HOME=/", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"]

func writeEL0Window(_ window: UnsafeMutableRawPointer, _ apps: [(name: UInt64, app: LinuxApp)], wallNs: UInt64, counter: UInt64, cpus: Int = 1) {
    guard 16 + apps.count * 80 <= pageSize - 56 else { fail("too many Linux apps without a service") }
    // Reserve the second page for the console input mailbox.
    let limit = guestFiles ? 256 << 20 : el0WindowPages * pageSize
    var offset = 2 * pageSize
    func place(_ bytes: Data, mapped: Bool = false) -> (UInt64, UInt64) {
        let start = offset
        guard start + bytes.count <= limit else { fail("Linux apps exceed the EL0 window") }
        installBytes(bytes, at: window.advanced(by: start), payload: mapped ? "gateway" : nil)
        offset = (start + bytes.count + pageSize - 1) / pageSize * pageSize
        return (UInt64(start), UInt64(bytes.count))
    }
    let words = window.assumingMemoryBound(to: UInt64.self)
    words[0] = UInt64(apps.count)
    func strings(_ list: [String]) -> (UInt64, UInt64) { place(Data(list.map { $0 + "\0" }.joined().utf8)) }
    for (i, entry) in apps.enumerated() {
        // The owner of the HTTP service learns that it is.
        let environment = el0Environment + (interactive ? ["TERM=xterm"] : []) + (entry.app.name == service?.owner ? ["NANO_HTTP=1"] : [])
        let file: Data
        if let embedded = entry.app.embedded {
            file = embedded
        } else if entry.app.guest {
            file = Data(entry.app.path.utf8)
        } else {
            guard let bytes = try? Data(contentsOf: URL(fileURLWithPath: entry.app.path)) else {
                fail("cannot read " + entry.app.path)
            }
            file = bytes
        }
        let (fileOffset, fileSize) = place(file, mapped: entry.app.embedded != nil)
        let (argsOffset, argsSize) = strings(entry.app.arguments)
        let (envOffset, envSize) = strings(environment)
        let fields: [UInt64] = [entry.name, fileOffset, fileSize, argsOffset, argsSize, UInt64(entry.app.arguments.count),
                      envOffset, envSize, UInt64(environment.count), (entry.app.guest ? 1 : 0) | (i == 0 && internetAvailable && !scopedNetwork ? 2 : 0)]
        for (j, value) in fields.enumerated() { words[2 + 10 * i + j] = value }
    }
    words[1] = UInt64(offset)
    words[pageSize / 8 - 7] = UInt64(cpus)
    words[pageSize / 8 - 6] = wallNs
    words[pageSize / 8 - 5] = counter
    arc4random_buf(window.advanced(by: pageSize - 32), 32)
}
