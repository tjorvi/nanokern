import Foundation
import Hypervisor

// Guest physical addresses of the GICv3 (kernel/gic.rs), above the MMIO block.
let gicDistributor: UInt64 = 0x1200_0000
let gicRedistributor: UInt64 = 0x1400_0000
let gicEnd: UInt64 = 0x1600_0000
let runnerInterrupt: UInt32 = 32  // The kernel polls the runner when this fires.

// Must run after the VM exists and before any vCPU does.
func createInterruptController() {
    var size = 0, alignment = 0
    check(hv_gic_get_distributor_size(&size), "read GIC distributor size")
    check(hv_gic_get_distributor_base_alignment(&alignment), "read GIC distributor alignment")
    guard gicDistributor % UInt64(alignment) == 0, gicDistributor + UInt64(size) <= gicRedistributor else {
        fail("GIC distributor does not fit at \(String(gicDistributor, radix: 16))")
    }
    check(hv_gic_get_redistributor_region_size(&size), "read GIC redistributor region size")
    check(hv_gic_get_redistributor_base_alignment(&alignment), "read GIC redistributor alignment")
    guard gicRedistributor % UInt64(alignment) == 0, gicRedistributor + UInt64(size) <= gicEnd else {
        fail("GIC redistributors do not fit at \(String(gicRedistributor, radix: 16))")
    }
    var base: UInt32 = 0, count: UInt32 = 0
    check(hv_gic_get_spi_interrupt_range(&base, &count), "read GIC shared interrupt range")
    guard (base..<base + count).contains(runnerInterrupt) else { fail("GIC lacks interrupt \(runnerInterrupt)") }
    let config = hv_gic_config_create()
    check(hv_gic_config_set_distributor_base(config, gicDistributor), "place GIC distributor")
    check(hv_gic_config_set_redistributor_base(config, gicRedistributor), "place GIC redistributors")
    check(hv_gic_create(config), "create GIC")
}

// The level of the runner's interrupt: up while Linux replies wait, or
// from the arrival of host datagrams until the kernel's next host poll.
// The kernel keeps polling until the socket is empty, and only then does
// the message source resume, so a full guest inbox cannot hold the line
// up. Each refresh reads the reply queue under this lock, so the last one
// after any change sees it.
final class RunnerLine: @unchecked Sendable {
    private let lock = NSLock()
    var replies: () -> Bool = { false }
    private var messages = false
    private var suspended = false
    private var level = false

    var raised: Bool {
        lock.lock()
        defer { lock.unlock() }
        return level
    }

    func refresh() {
        lock.lock()
        apply()
        lock.unlock()
    }

    func messagesArrived(_ source: DispatchSourceRead) {
        lock.lock()
        if !suspended { suspended = true; source.suspend() }
        messages = true
        apply()
        lock.unlock()
    }

    func messagesPolled() {
        lock.lock()
        messages = false
        apply()
        lock.unlock()
    }

    func messagesDrained(_ source: DispatchSourceRead) {
        lock.lock()
        if suspended { suspended = false; source.resume() }
        lock.unlock()
    }

    private func apply() {
        let wanted = replies() || messages
        if wanted == level { return }
        level = wanted
        check(hv_gic_set_spi(runnerInterrupt, wanted), "set runner interrupt")
    }
}
