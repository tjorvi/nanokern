import Darwin
import Foundation
import Hypervisor

func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data(("nano: " + message + "\n").utf8))
    exit(1)
}

func check(_ result: hv_return_t, _ operation: String) {
    if result != HV_SUCCESS { fail("\(operation) failed (\(result))") }
}

guard CommandLine.arguments.count >= 3 else { fail("usage: nano kernel.bin [name=]app.bin ...") }
let image = try Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1]))
let ramBase: UInt64 = 0x4000_0000
let ramSize = 32 * 1024 * 1024
let catalogOffset = 2 * 1024 * 1024
let logOffset = 0xf000
let logCapacity = 4096
guard !image.isEmpty && image.count <= 32 * 1024 else { fail("invalid kernel image size") }

let ram = mmap(nil, ramSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0)!
guard ram != MAP_FAILED else { fail("mmap failed") }
image.copyBytes(to: ram.assumingMemoryBound(to: UInt8.self), count: image.count)
sys_icache_invalidate(ram, image.count)

var cursor = catalogOffset + 8
var names = Set<Data>()
for argument in CommandLine.arguments.dropFirst(2) {
    let parts = argument.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
    let url = URL(fileURLWithPath: String(parts.last!))
    let name = Data((parts.count == 2 ? String(parts[0]) : url.deletingPathExtension().lastPathComponent).utf8)
    guard !name.isEmpty, names.insert(name).inserted else { fail("empty or duplicate app name in " + argument) }
    let app = try Data(contentsOf: url, options: .mappedIfSafe)
    guard !app.isEmpty && app.count <= 20 * 1024 else { fail("invalid app size in " + argument) }
    guard 8 + name.count + app.count <= ramSize - 7 * 4096 - cursor else { fail("app catalog exceeds RAM") }
    // Two little-endian lengths followed by the exact name and flat image.
    for length in [name.count, app.count] {
        var word = UInt32(length).littleEndian
        withUnsafeBytes(of: &word) { ram.advanced(by: cursor).copyMemory(from: $0.baseAddress!, byteCount: 4) }
        cursor += 4
    }
    for bytes in [name, app] {
        bytes.copyBytes(to: ram.advanced(by: cursor).assumingMemoryBound(to: UInt8.self), count: bytes.count)
        cursor += bytes.count
    }
}
ram.storeBytes(of: UInt64(cursor - catalogOffset).littleEndian, toByteOffset: catalogOffset, as: UInt64.self)
check(hv_vm_create(nil), "create VM")
check(hv_vm_map(ram, ramBase, ramSize, UInt64(HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC)), "map RAM")
var cpu: hv_vcpu_t = 0
var report: UnsafeMutablePointer<hv_vcpu_exit_t>?
check(hv_vcpu_create(&cpu, &report, nil), "create CPU")
check(hv_vcpu_set_reg(cpu, HV_REG_PC, ramBase), "set entry")
check(hv_vcpu_set_reg(cpu, HV_REG_CPSR, 0x3c5), "enter EL1h with interrupts masked")

func readRegister(_ register: hv_reg_t) -> UInt64 {
    var value: UInt64 = 0
    check(hv_vcpu_get_reg(cpu, register, &value), "read register")
    return value
}

var timerPending = false
while true {
    check(hv_vcpu_set_pending_interrupt(cpu, HV_INTERRUPT_TYPE_IRQ, timerPending), "drive timer IRQ")
    check(hv_vcpu_run(cpu), "run CPU")
    let event = report!.pointee
    if event.reason == HV_EXIT_REASON_VTIMER_ACTIVATED {
        timerPending = true
        continue
    }
    guard event.reason == HV_EXIT_REASON_EXCEPTION else { fail("unexpected VM exit: \(event.reason)") }
    let fault = event.exception
    let esr = fault.syndrome
    if esr >> 26 == 1 { // Trapped WFI/WFE hint.
        let kernelIdle = readRegister(HV_REG_CPSR) & 15 == 5 && esr & 1 == 0
        if kernelIdle && !timerPending {
            // CNTVCT = mach_absolute_time() - the vCPU's virtual timer offset.
            var deadline: UInt64 = 0
            var offset: UInt64 = 0
            check(hv_vcpu_get_sys_reg(cpu, HV_SYS_REG_CNTV_CVAL_EL0, &deadline), "read idle timer deadline")
            check(hv_vcpu_get_vtimer_offset(cpu, &offset), "read virtual timer offset")
            mach_wait_until(deadline &+ offset)
        }
        check(hv_vcpu_set_reg(cpu, HV_REG_PC, readRegister(HV_REG_PC) + 4), "resume after wait hint")
        continue
    }
    // Data abort with a valid instruction syndrome for a write.
    guard esr >> 26 == 0x24, esr & (1 << 24) != 0,
          esr & (1 << 6) != 0 else {
        fail("unexpected exception ESR=\(String(esr, radix: 16)) at PC=\(String(readRegister(HV_REG_PC), radix: 16))")
    }
    let rt = UInt32((esr >> 16) & 31)
    // Register 31 in a store supplies zero.
    let value = rt == 31 ? 0 : readRegister(hv_reg_t(rawValue: HV_REG_X0.rawValue + rt))
    let width = 1 << Int((esr >> 22) & 3)
    switch (fault.physical_address, width) {
    case (0x1000_0000, 1):
        guard putchar(Int32(value & 0xff)) != EOF else { fail("write to stdout failed") }
    case (0x1000_0001, 1):
        exit(Int32(value & 0xff))
    case (0x1000_0004, 4):
        let count = Int(UInt32(truncatingIfNeeded: value))
        guard count <= logCapacity else { fail("guest log length exceeds buffer") }
        let buffer = ram.advanced(by: logOffset)
        guard fwrite(buffer, 1, count, stdout) == count, fflush(stdout) == 0 else {
            fail("write to stdout failed")
        }
    case (0x1000_0008, 4):
        timerPending = false
        check(hv_vcpu_set_vtimer_mask(cpu, false), "unmask virtual timer")
    default:
        fail("unhandled guest write at \(String(fault.physical_address, radix: 16))")
    }
    check(hv_vcpu_set_reg(cpu, HV_REG_PC, readRegister(HV_REG_PC) + 4), "resume after store")
}
