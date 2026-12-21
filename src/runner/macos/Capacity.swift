import Darwin
import Foundation
import Hypervisor

// Optional, inherited UNIX datagram socket. A command is one little-endian
// u32 (24-bit nonzero tag, 8-bit target). The reply adds a u16 running
// mask and u16 ready count. Width zero queries demand without a VM exit.
// Replies can be dropped. Only the newest target matters.
final class CapacityPort: @unchecked Sendable {
    static let register: UInt64 = 0x7000_0040
    private static let leaseMs = 1000 // limits::native::CAPACITY_LEASE_MS
    private let fd: Int32
    private let cpus: UInt32
    private let sample: UnsafeRawPointer
    private let wake: VcpuWake
    private let source: DispatchSourceRead
    private let timer: DispatchSourceTimer
    // Only the serial control queue touches the lease. The vCPUs can
    // acknowledge commands concurrently using the immutable socket.
    private var deadline: DispatchTime?

    init?(_ text: String?, cpus: Int, wake: VcpuWake, sample: UnsafeRawPointer) {
        guard let text else { return nil }
        var kind: Int32 = 0
        var size = socklen_t(MemoryLayout.size(ofValue: kind))
        var address = sockaddr()
        var length = socklen_t(MemoryLayout.size(ofValue: address))
        guard let fd = Int32(text), fd >= 0,
              getsockopt(fd, SOL_SOCKET, SO_TYPE, &kind, &size) == 0, kind == SOCK_DGRAM,
              getpeername(fd, &address, &length) == 0, address.sa_family == AF_UNIX else {
            fail("NANO_CAPACITY_FD requires a connected local datagram socket")
        }
        self.fd = fd
        self.cpus = UInt32(cpus)
        self.sample = sample
        self.wake = wake
        let queue = DispatchQueue(label: "nano.capacity")
        source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        timer = DispatchSource.makeTimerSource(queue: queue)
        source.setEventHandler { [weak self] in self?.receive() }
        timer.setEventHandler { [weak self] in self?.expire() }
        timer.resume()
        source.resume()
    }

    private func offer(_ command: UInt32) {
        runnerLines.offerCapacity(command)
        wake.signal()
    }

    // Datagram sockets do not reliably signal peer death. Only a reduced
    // limit needs a timer. Regular samples renew it without rearming on
    // every packet. An unresponsive controller loses its limit too.
    private func expire() {
        guard let deadline else { return }
        if deadline > .now() {
            timer.schedule(deadline: deadline)
        } else {
            self.deadline = nil
            offer(cpus) // Tag zero is reserved for this restore.
        }
    }

    private func receive() {
        var bytes: UInt64 = 0
        let n = recv(fd, &bytes, MemoryLayout.size(ofValue: bytes), MSG_DONTWAIT)
        if n < 0 {
            if errno != EAGAIN && errno != EINTR { source.cancel() }
            return
        }
        guard n == 4 else { return }
        let word = UInt32(truncatingIfNeeded: UInt64(littleEndian: bytes))
        let width = word & 255
        guard word >> 8 != 0, width <= cpus else {
            respond(UInt64(word & ~255))
            return
        }
        if width == cpus {
            deadline = nil
        } else if width != 0 || deadline != nil {
            let next = DispatchTime.now() + .milliseconds(Self.leaseMs)
            if deadline == nil { timer.schedule(deadline: next) }
            deadline = next
        }
        if width == 0 {
            let value = nano_capacity(sample)
            respond(UInt64(word) | (value >> 32 & 255) | (value << 32))
        } else {
            offer(word)
        }
    }

    // EL1 holds the scheduler lock while acknowledging. Never block on
    // the controller. A datagram is all or nothing.
    private func respond(_ value: UInt64) {
        var reply = value.littleEndian
        _ = send(fd, &reply, MemoryLayout<UInt64>.size, MSG_DONTWAIT)
    }

    func access(_ cpu: hv_vcpu_t, _ esr: UInt64) {
        let rt = UInt32((esr >> 16) & 31)
        let size = (esr >> 22) & 3
        let reg = hv_reg_t(rawValue: HV_REG_X0.rawValue + rt)
        if esr & (1 << 6) == 0 && size == 2 && rt != 31 {
            check(hv_vcpu_set_reg(cpu, reg, UInt64(runnerLines.takeCapacity())), "read capacity")
        } else if esr & (1 << 6) != 0 && size == 3 && rt != 31 {
            respond(readRegister(cpu, reg))
        } else {
            fail("unsupported capacity register access")
        }
    }
}
