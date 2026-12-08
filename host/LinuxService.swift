import Darwin
import Foundation

// The VM thread only snapshots requests and picks up finished replies.
final class LinuxService: @unchecked Sendable {
    private let worker = Process()
    private let channel: FileHandle
    private let sends = DispatchQueue(label: "nano.linux.requests")
    private let lock = NSLock()
    private var completed: [Completion] = []
    private let memory = HostMemory()
    // Called on the reader thread after each reply is queued, so the runner
    // can interrupt the guest instead of waiting for the next tick.
    var onReply: (() -> Void)?

    var hasReplies: Bool {
        lock.lock()
        defer { lock.unlock() }
        return !completed.isEmpty
    }

    private struct Completion {
        var request: UInt64
        var result: Int64
        var pid: UInt64
        var ops: [(kind: UInt32, flags: UInt32, address: UInt64, pages: UInt64)]
    }

    init(ram: Int32) {
        var pair = [Int32](repeating: -1, count: 2)
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else { fail("Linux service socketpair failed") }
        channel = FileHandle(fileDescriptor: pair[0], closeOnDealloc: true)
        let child = FileHandle(fileDescriptor: pair[1], closeOnDealloc: true)
        let directory = URL(fileURLWithPath: CommandLine.arguments[0]).deletingLastPathComponent()
        worker.executableURL = directory.appendingPathComponent("nano-python")
        worker.arguments = [directory.appendingPathComponent("linux_service.py").path]
        worker.standardInput = child
        do {
            try worker.run()
            try child.close()
        } catch { fail("starting Linux service: \(error)") }
        // First message: guest RAM, the host memory window, and the runner's stdin, in that order.
        let shared = [ram, memory.descriptor, FileHandle.standardInput.fileDescriptor]
        guard nano_send_fds(pair[0], shared, Int32(shared.count)) == 0 else { fail("sending guest memory to the Linux service") }
        DispatchQueue.global().async { self.readReplies() }
    }

    func stop() {
        lock.lock()
        stopping = true
        lock.unlock()
        if worker.isRunning { worker.terminate() }
        worker.waitUntilExit()
    }

    // A request is twelve u64 words from the scratch page: request ID,
    // thread ID, syscall number, six arguments, the caller's root table, its
    // thread group ID, and the ID reserved for a clone's new thread.
    static let requestSize = 96

    func submit(_ page: UnsafeRawPointer) {
        let request = Data(bytes: page, count: Self.requestSize)
        sends.async {
            do { try self.channel.write(contentsOf: request) }
            catch { fail("sending Linux syscall: \(error)") }
        }
    }

    // Nil once the runner is stopping and the service has closed the socket.
    private func readExactly(_ count: Int) -> Data? {
        var data = Data()
        while data.count < count {
            do {
                guard let bytes = try channel.read(upToCount: count - data.count), !bytes.isEmpty else {
                    lock.lock()
                    let expected = stopping
                    lock.unlock()
                    if expected { return nil }
                    fail("Linux service disconnected")
                }
                data.append(bytes)
            } catch { fail("reading Linux syscall completion: \(error)") }
        }
        return data
    }

    // Each reply is a u64 request ID, i64 result, u64 PID, and u32 operation
    // count, followed by that many (u32 kind, u32 flags, u64 VA, u64 pages).
    private func readReplies() {
        while true {
            guard let head = readExactly(28) else { return }
            func word<T: FixedWidthInteger>(_ data: Data, _ offset: Int, _: T.Type) -> T {
                data.withUnsafeBytes { T(littleEndian: $0.loadUnaligned(fromByteOffset: offset, as: T.self)) }
            }
            let count = Int(word(head, 24, UInt32.self))
            guard let body = readExactly(count * 24) else { return }
            let ops = (0..<count).map { i in
                (kind: word(body, i * 24, UInt32.self), flags: word(body, i * 24 + 4, UInt32.self),
                 address: word(body, i * 24 + 8, UInt64.self), pages: word(body, i * 24 + 16, UInt64.self))
            }
            let reply = Completion(request: word(head, 0, UInt64.self), result: word(head, 8, Int64.self),
                                   pid: word(head, 16, UInt64.self), ops: ops)
            lock.lock()
            completed.append(reply)
            lock.unlock()
            onReply?()
        }
    }

    private var stopping = false

    // Completion page: u64 request ID (zero if none), i64 result, u64
    // operation count, then (u32 kind, u32 flags, u64 VA, u64 pages, u64
    // physical address) per operation for the kernel to apply.
    func poll(_ page: UnsafeMutableRawPointer) {
        lock.lock()
        // Replies apply in the order the service sent them, so memory
        // operations from threads sharing an address space stay ordered.
        let reply = completed.isEmpty ? nil : completed.removeFirst()
        lock.unlock()
        var result = reply?.result ?? 0
        var ops: [KernelOp] = []
        if let reply, !reply.ops.isEmpty {
            if let translated = memory.translate(reply.pid, reply.ops) { ops = translated }
            else { result = -12 } // ENOMEM: the host memory window is full.
        }
        guard 24 + ops.count * 32 <= pageSize else { fail("too many memory operations in one reply") }
        page.storeBytes(of: reply?.request ?? 0, as: UInt64.self)
        page.storeBytes(of: result, toByteOffset: 8, as: Int64.self)
        page.storeBytes(of: UInt64(ops.count), toByteOffset: 16, as: UInt64.self)
        for (i, op) in ops.enumerated() {
            let base = 24 + i * 32
            page.storeBytes(of: UInt64(op.kind) | UInt64(op.flags) << 32, toByteOffset: base, as: UInt64.self)
            page.storeBytes(of: op.address, toByteOffset: base + 8, as: UInt64.self)
            page.storeBytes(of: op.pages, toByteOffset: base + 16, as: UInt64.self)
            page.storeBytes(of: op.physical, toByteOffset: base + 24, as: UInt64.self)
        }
    }

    // The kernel has torn down a Linux address space. Reclaim its host pages
    // and let the service forget its mappings.
    func released(_ page: UnsafeRawPointer) {
        let pid = page.load(as: UInt64.self)
        memory.release(pid)
        var notice = Data(count: Self.requestSize)
        notice.withUnsafeMutableBytes {
            $0.storeBytes(of: pid.littleEndian, toByteOffset: 8, as: UInt64.self)
            $0.storeBytes(of: UInt64.max, toByteOffset: 16, as: UInt64.self)
        }
        sends.async {
            do { try self.channel.write(contentsOf: notice) }
            catch { fail("sending Linux process exit: \(error)") }
        }
    }
}
