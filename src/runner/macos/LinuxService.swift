import Darwin
import Foundation

// A Linux catalog entry as the service sees it: the host or guest path and argv.
struct LinuxApp {
    var name: String
    var path: String
    var arguments: [String]
    var guest: Bool = false
    var embedded: Data? = nil
}

struct MountSpec {
    var op: String      // "mount", "git", "image", "overlay", "overlay-image", "tmpfs", "disk"
    var source: String
    var target: String
    var readOnly: Bool
    var layered = false

    var json: [String: Any] {
        ["op": op, "source": source, "target": target, "ro": readOnly]
    }
}

// The VM thread only snapshots requests and picks up finished replies.
final class LinuxService: @unchecked Sendable {
    private let worker = Process()
    private let channel: FileHandle
    private let acknowledgments: FileHandle
    private let sends = DispatchQueue(label: "nano.linux.requests")
    private let lock = NSLock()
    private var completed: [Completion] = []
    private let memory: HostMemory
    // The bytes of the last completion's FILL operations, by operation index.
    private var staged: [Int: Data] = [:]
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
        var ops: [ServiceOp]
    }

    init(ram: Int32, memory: HostMemory, port: DriverPort?, guestFiles: Bool, apps: [LinuxApp], mounts: [MountSpec] = [], interactive: Bool = false,
         timerOffset: UInt64, realtimeOffsetNs: UInt64) {
        self.memory = memory
        var pair = [Int32](repeating: -1, count: 2)
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else { fail("Linux service socketpair failed") }
        channel = FileHandle(fileDescriptor: pair[0], closeOnDealloc: true)
        let child = FileHandle(fileDescriptor: pair[1], closeOnDealloc: true)
        var ack = [Int32](repeating: -1, count: 2)
        guard pipe(&ack) == 0 else { fail("Linux copyout pipe failed") }
        acknowledgments = FileHandle(fileDescriptor: ack[1], closeOnDealloc: true)
        defer { close(ack[0]) }
        let directory = URL(fileURLWithPath: CommandLine.arguments[0]).deletingLastPathComponent()
        worker.executableURL = directory.appendingPathComponent("nano-python")
        worker.arguments = [directory.appendingPathComponent("linux_service.py").path]
        worker.standardInput = child
        do {
            try worker.run()
            try child.close()
        } catch { fail("starting Linux service: \(error)") }
        // First message: guest RAM, the host memory window, stdin, and copyout acknowledgments.
        let shared = [ram, memory.descriptor, FileHandle.standardInput.fileDescriptor, ack[0]] + (port?.descriptors ?? [])
        guard nano_send_fds(pair[0], shared, Int32(shared.count)) == 0 else { fail("sending guest memory to the Linux service") }
        // Second message: the Linux apps as a u32 length and JSON. The service
        // checks each file and answers with a u32 length and an error message,
        // empty if every app can start.
        let table = apps.map { ["name": $0.name, "path": $0.path, "argv": $0.arguments, "guest": $0.guest] as [String: Any] }
        var payload: [String: Any] = ["apps": table, "timer_offset": timerOffset,
                                      "realtime_offset_ns": realtimeOffsetNs]
        if !mounts.isEmpty { payload["mounts"] = mounts.map(\.json) }
        if guestFiles { payload["guest_files"] = true }
        if interactive { payload["tty"] = true }
        let json = try! JSONSerialization.data(withJSONObject: payload)
        do {
            try channel.write(contentsOf: withUnsafeBytes(of: UInt32(json.count).littleEndian) { Data($0) } + json)
        } catch { fail("sending the Linux apps to the service: \(error)") }
        // A mounted guest service can be needed to validate the initial
        // executable. Let the vCPU run it while the catalog is being read.
        if port != nil {
            DispatchQueue.global().async { self.acceptCatalog(); self.readReplies() }
        } else {
            acceptCatalog()
            DispatchQueue.global().async { self.readReplies() }
        }
    }

    private func acceptCatalog() {
        guard let head = readExactly(4) else { fail("Linux service disconnected") }
        let length = head.withUnsafeBytes { Int(UInt32(littleEndian: $0.loadUnaligned(as: UInt32.self))) }
        if length > 0 {
            guard let message = readExactly(length) else { fail("Linux service disconnected") }
            fail(String(decoding: message, as: UTF8.self))
        }
    }

    func stop() {
        lock.lock()
        stopping = true
        lock.unlock()
        sends.sync {
            _ = shutdown(self.channel.fileDescriptor, SHUT_RDWR)
        }
        if worker.isRunning { worker.terminate() }
        worker.waitUntilExit()
    }

    // A request is fourteen u64 words from the scratch page: request ID,
    // thread ID, syscall number, six arguments, the caller's root table, its
    // thread group ID, the ID reserved for a clone's new thread, the guest
    // address of the thread's saved registers, and the continuation word an
    // EL0 server passed with a forwarded call.
    static let requestSize = 112

    func submit(_ page: UnsafeRawPointer) {
        let request = Data(bytes: page, count: Self.requestSize)
        sends.async {
            runnerMetrics.pythonHost.pointee += 1
            do { try self.channel.write(contentsOf: request) }
            catch {
                self.lock.lock()
                let expected = self.stopping
                self.lock.unlock()
                if !expected { fail("sending Linux syscall: \(error)") }
            }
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
            } catch {
                lock.lock()
                let expected = stopping
                lock.unlock()
                if expected { return nil }
                fail("reading Linux syscall completion: \(error)")
            }
        }
        return data
    }

    // Each reply is a u64 request ID, i64 result, u64 PID, and u32 operation
    // count (a request ID of all ones asks the kernel to check the thread
    // named by the result for signals), followed by that many (u32 kind, u32 flags, u64 VA, u64 pages).
    // A load operation is followed by a u64 byte offset into its pages, a u64
    // length, and that many bytes. A share operation is followed by the u64
    // physical address of its first page, which must lie in the service's
    // part of the host window.
    private func readReplies() {
        func word<T: FixedWidthInteger>(_ data: Data, _ offset: Int, _: T.Type) -> T {
            data.withUnsafeBytes { T(littleEndian: $0.loadUnaligned(fromByteOffset: offset, as: T.self)) }
        }
        while true {
            guard let head = readExactly(28) else { return }
            let count = Int(word(head, 24, UInt32.self))
            var ops: [ServiceOp] = []
            for _ in 0..<count {
                guard let body = readExactly(24) else { return }
                var op = ServiceOp(kind: word(body, 0, UInt32.self), flags: word(body, 4, UInt32.self),
                                   address: word(body, 8, UInt64.self), pages: word(body, 16, UInt64.self))
                if op.kind == MemoryOp.load.rawValue {
                    guard let extent = readExactly(16) else { return }
                    let offset = word(extent, 0, UInt64.self), length = word(extent, 8, UInt64.self)
                    guard op.pages <= UInt64(hostMemorySize / pageSize),
                          offset <= op.pages * UInt64(pageSize), length <= op.pages * UInt64(pageSize) - offset else {
                        fail("Linux service load exceeds its pages")
                    }
                    op.offset = Int(offset)
                    guard let data = readExactly(Int(length)) else { return }
                    op.data = data
                } else if op.kind == MemoryOp.share.rawValue {
                    guard let extent = readExactly(8) else { return }
                    let physical = word(extent, 0, UInt64.self)
                    let end = hostMemoryBase + UInt64(hostMemorySize)
                    guard physical >= sharedMemoryBase, physical % UInt64(pageSize) == 0, physical < end,
                          op.pages <= (end - physical) / UInt64(pageSize) else {
                        fail("Linux service shares pages outside its part of the host window")
                    }
                    op.physical = physical
                }
                ops.append(op)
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
        // A synchronous copyout request carries root and VA in the result
        // and PID fields. Keep it ordered with ordinary memory completions.
        if let reply, reply.request == UInt64.max - 1 {
            page.storeBytes(of: reply.request, as: UInt64.self)
            page.storeBytes(of: reply.result, toByteOffset: 8, as: Int64.self)
            page.storeBytes(of: reply.pid, toByteOffset: 16, as: UInt64.self)
            return
        }
        let result = reply?.result ?? 0
        let ops = translate(reply?.ops ?? [])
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

    // The kernel is applying the last completion and wants a piece of a FILL's bytes.
    func stage(_ value: UInt32) {
        guard let data = staged[Int(value >> 22)] else { fail("staging an unknown fill") }
        memory.stage(data, piece: Int(value & 0x3f_ffff))
    }

    // The kernel chooses and counts the pages. A load becomes a map and a
    // fill of its bytes; a share keeps the service's physical address.
    private func translate(_ ops: [ServiceOp]) -> [KernelOp] {
        staged = [:]
        var result: [KernelOp] = []
        for op in ops {
            switch MemoryOp(rawValue: op.kind) {
            case .load:
                result.append(KernelOp(kind: MemoryOp.map.rawValue, flags: op.flags, address: op.address, pages: op.pages, physical: 0))
                if !op.data.isEmpty {
                    staged[result.count] = op.data
                    result.append(KernelOp(kind: kernelFill, flags: 0, address: op.address + UInt64(op.offset),
                                           pages: UInt64(op.data.count), physical: UInt64(result.count)))
                }
            case .share:
                result.append(KernelOp(kind: op.kind, flags: op.flags, address: op.address, pages: op.pages, physical: op.physical))
            case nil:
                fail("unknown memory operation \(op.kind)")
            default:
                result.append(KernelOp(kind: op.kind, flags: op.flags, address: op.address, pages: op.pages, physical: 0))
            }
        }
        return result
    }

    func acknowledge(_ value: UInt8) {
        do { try acknowledgments.write(contentsOf: Data([value])) }
        catch { fail("acknowledging Linux copyout: \(error)") }
    }

    // The kernel has torn down a Linux address space and reclaimed its
    // pages. Let the service forget its mappings.
    // The page holds the PID and its exit status, which the notice carries
    // in the first argument word.
    func released(_ page: UnsafeRawPointer) {
        let pid = page.load(as: UInt64.self)
        let status = page.load(fromByteOffset: 8, as: UInt64.self)
        var notice = Data(count: Self.requestSize)
        notice.withUnsafeMutableBytes {
            $0.storeBytes(of: pid.littleEndian, toByteOffset: 8, as: UInt64.self)
            $0.storeBytes(of: UInt64.max, toByteOffset: 16, as: UInt64.self)
            $0.storeBytes(of: status.littleEndian, toByteOffset: 24, as: UInt64.self)
        }
        sends.async {
            do { try self.channel.write(contentsOf: notice) }
            catch {
                self.lock.lock()
                let expected = self.stopping
                self.lock.unlock()
                if !expected { fail("sending Linux process exit: \(error)") }
            }
        }
    }
}
