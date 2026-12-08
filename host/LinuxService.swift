import Darwin
import Foundation

// The VM thread only snapshots requests and picks up finished replies.
final class LinuxService: @unchecked Sendable {
    private let worker = Process()
    private let channel: FileHandle
    private let sends = DispatchQueue(label: "nano.linux.requests")
    private let lock = NSLock()
    private var completed: [(UInt64, Int64)] = []

    init() {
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
        DispatchQueue.global().async { self.readReplies() }
    }

    func stop() {
        lock.lock()
        stopping = true
        lock.unlock()
        if worker.isRunning { worker.terminate() }
        worker.waitUntilExit()
    }

    func submit(_ page: UnsafeRawPointer, _ count: UInt32) {
        guard count == UInt32.max || count <= 4096 - 72 else { fail("invalid syscall payload") }
        var length = count.littleEndian
        var packet = withUnsafeBytes(of: &length) { Data($0) }
        packet.append(Data(bytes: page, count: 72 + (count == UInt32.max ? 0 : Int(count))))
        let request = packet
        sends.async {
            do { try self.channel.write(contentsOf: request) }
            catch { fail("sending Linux syscall: \(error)") }
        }
    }

    private func readReplies() {
        var reply = Data()
        while true {
            do {
                guard let bytes = try channel.read(upToCount: 16 - reply.count), !bytes.isEmpty else {
                    lock.lock()
                    let expected = stopping
                    lock.unlock()
                    if expected { return }
                    fail("Linux service disconnected")
                }
                reply.append(bytes)
            } catch { fail("reading Linux syscall completion: \(error)") }
            if reply.count == 16 {
                let result = reply.withUnsafeBytes {
                    ($0.loadUnaligned(as: UInt64.self), $0.loadUnaligned(fromByteOffset: 8, as: Int64.self))
                }
                lock.lock()
                completed.append(result)
                lock.unlock()
                reply.removeAll(keepingCapacity: true)
            }
        }
    }

    private var stopping = false

    func poll(_ page: UnsafeMutableRawPointer) {
        lock.lock()
        let reply = completed.popLast()
        lock.unlock()
        page.storeBytes(of: reply?.0 ?? 0, as: UInt64.self)
        page.storeBytes(of: reply?.1 ?? 0, toByteOffset: 8, as: Int64.self)
    }
}
