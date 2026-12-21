import Foundation
import Hypervisor

// Guest physical addresses of the GICv3 (kernel/machine/gic.rs), above the MMIO block.
let gicDistributor: UInt64 = 0x7200_0000
let gicRedistributor: UInt64 = 0x7400_0000
let gicEnd: UInt64 = 0x7600_0000
let deviceInterrupt: UInt32 = 34   // The block device's slot.
let serviceInterrupt: UInt32 = 35  // The host service's slot.
let capacityInterrupt: UInt32 = 36 // Updated dispatch limit, delivered to vCPU 0.
let repliesInterrupt: UInt32 = 32   // The kernel polls for Linux replies.
let messagesInterrupt: UInt32 = 33  // The kernel polls for host datagrams.

// Must run after the VM exists and before any vCPU does.
func createInterruptController(capacity: Bool) {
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
    let last = capacity ? capacityInterrupt : serviceInterrupt
    guard (base..<base + count).contains(last), base <= repliesInterrupt else {
        fail("GIC lacks interrupts \(repliesInterrupt) through \(last)")
    }
    let config = hv_gic_config_create()
    check(hv_gic_config_set_distributor_base(config, gicDistributor), "place GIC distributor")
    check(hv_gic_config_set_redistributor_base(config, gicRedistributor), "place GIC redistributors")
    check(hv_gic_create(config), "create GIC")
}

// Hypervisor.framework gives each vCPU the redistributor frame of its
// creation order, not of its affinity, and the secondaries are created on
// their own threads in any order. The kernel takes its frame in x2. Call
// after setting the vCPU's MPIDR_EL1.
func passRedistributor(_ vcpu: hv_vcpu_t, _ index: Int) {
    var base: hv_ipa_t = 0
    check(hv_gic_get_redistributor_base(vcpu, &base), "read redistributor of CPU \(index)")
    guard base >= gicRedistributor, base < gicEnd else { fail("redistributor of CPU \(index) at \(String(base, radix: 16))") }
    check(hv_vcpu_set_reg(vcpu, HV_REG_X2, base), "pass redistributor of CPU \(index)")
}

// The levels of the runner's interrupts. The replies line is up while
// Linux replies wait; each refresh reads the reply queue under this lock,
// so the last one after any change sees it. The messages line is up from
// the arrival of host datagrams until the kernel's next host poll. The
// kernel keeps polling until the socket is empty, and only then does the
// message source resume, so a full guest inbox cannot hold the line up.
final class RunnerLines: @unchecked Sendable {
    private let lock = NSLock()
    var replies: () -> Bool = { false }
    private var replyLevel = false
    private var messages = false
    private var suspended = false

    private var capacity: UInt32 = 0

    func offerCapacity(_ value: UInt32) {
        lock.lock()
        defer { lock.unlock() }
        if capacity == 0 { check(hv_gic_set_spi(capacityInterrupt, true), "request capacity") }
        capacity = value
    }

    func takeCapacity() -> UInt32 {
        lock.lock()
        defer { lock.unlock() }
        let value = capacity
        capacity = 0
        check(hv_gic_set_spi(capacityInterrupt, false), "accept capacity")
        return value
    }

    private var device = false
    private var service = false

    func setDevice(_ asserted: Bool) {
        lock.lock()
        defer { lock.unlock() }
        if device == asserted { return }
        device = asserted
        check(hv_gic_set_spi(deviceInterrupt, asserted), "set device interrupt")
    }

    func setService(_ asserted: Bool) {
        lock.lock()
        defer { lock.unlock() }
        if service == asserted { return }
        service = asserted
        check(hv_gic_set_spi(serviceInterrupt, asserted), "set service interrupt")
    }

    var raised: Bool {
        lock.lock()
        defer { lock.unlock() }
        return replyLevel || messages || device || service || capacity != 0
    }

    func refresh() {
        lock.lock()
        let wanted = replies()
        if wanted != replyLevel {
            replyLevel = wanted
            check(hv_gic_set_spi(repliesInterrupt, wanted), "set replies interrupt")
        }
        lock.unlock()
    }

    func messagesArrived(_ source: DispatchSourceRead) {
        lock.lock()
        if !suspended { suspended = true; source.suspend() }
        setMessages(true)
        lock.unlock()
    }

    func messagesPolled() {
        lock.lock()
        setMessages(false)
        lock.unlock()
    }

    func messagesDrained(_ source: DispatchSourceRead) {
        lock.lock()
        if suspended { suspended = false; source.resume() }
        lock.unlock()
    }

    private func setMessages(_ wanted: Bool) {
        if wanted == messages { return }
        messages = wanted
        check(hv_gic_set_spi(messagesInterrupt, wanted), "set messages interrupt")
    }
}
