import Darwin
import Foundation
import Hypervisor

// A host service's slot (kernel/machine/device.rs): a doorbell page and the
// memory the guest shares with the provider. Its content is between those
// two. The provider makes the memory and a socket pair, and the runner
// inherits one end. A byte on it, either way, says that something changed.
final class ServiceSlot: @unchecked Sendable {
    static let base: UInt64 = 0x6000_0000
    static let windowBase = base + UInt64(pageSize)
    static let goneOffset = 640 // http/window.rs, GONE
    let owner: String
    let pages: Int
    private let events: Int32
    private let memory: UnsafeMutableRawPointer
    private let source: DispatchSourceRead
    private let lock = NSLock()
    private var interrupt: ((Bool) -> Void)?

    // owner=window,events
    init(_ argument: String) {
        let parts = argument.split(separator: "=", maxSplits: 1)
        let fds = (parts.last ?? "").split(separator: ",").compactMap { Int32($0) }
        guard parts.count == 2, fds.count == 2 else { fail("expected --http owner=window,events") }
        owner = String(parts[0])
        events = fds[1]
        var info = stat()
        guard fstat(fds[0], &info) == 0, info.st_size > 0, info.st_size % Int64(pageSize) == 0,
              info.st_size <= 32 * 1024 * 1024 - Int64(pageSize),
              let window = mmap(nil, Int(info.st_size), PROT_READ | PROT_WRITE, MAP_SHARED, fds[0], 0),
              window != MAP_FAILED else { fail("--http needs a window of whole pages, below 32 MiB") }
        memory = window
        pages = Int(info.st_size) / pageSize
        close(fds[0])
        guard fcntl(events, F_SETFL, O_NONBLOCK) == 0, fcntl(events, F_SETFD, FD_CLOEXEC) == 0 else {
            fail("--http needs a socket for events")
        }
        source = DispatchSource.makeReadSource(fileDescriptor: events, queue: DispatchQueue(label: "nano.service", qos: .userInteractive))
    }

    // Once the VM exists. `gone` runs once if the provider goes first.
    func start(interrupt: @escaping (Bool) -> Void, gone: @escaping () -> Void) {
        check(hv_vm_map(memory, Self.windowBase, pages * pageSize, UInt64(HV_MEMORY_READ | HV_MEMORY_WRITE)), "map service window")
        self.interrupt = interrupt
        source.setEventHandler { [self] in
            var bytes = [UInt8](repeating: 0, count: 256)
            let n = read(events, &bytes, bytes.count)
            if n < 0 && (errno == EAGAIN || errno == EINTR) { return }
            if n <= 0 {
                // The provider is gone, and with it every exchange.
                nano_store_release(memory + Self.goneOffset, 1)
                source.cancel()
                gone()
            }
            raise(true)
        }
        source.activate()
    }

    private func raise(_ asserted: Bool) {
        lock.lock()
        interrupt?(asserted)
        lock.unlock()
    }

    // Register 0 rings the provider's bell; 4 acknowledges the interrupt.
    func write(_ register: UInt64) {
        if register == 4 { raise(false) }
        // A full socket holds a wake-up already.
        if register == 0 { var byte: UInt8 = 0; _ = Darwin.write(events, &byte, 1) }
    }
}
