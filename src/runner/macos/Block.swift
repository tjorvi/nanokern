import Darwin
import Foundation
import Hypervisor

struct BlockSpec {
    let driver: String
    let path: String
    let readOnly: Bool

    init(driver: String, path: String, readOnly: Bool) {
        self.driver = driver
        self.path = path
        self.readOnly = readOnly
    }

    init(_ argument: String) {
        let parts = argument.split(separator: "=", maxSplits: 1)
        guard parts.count == 2 else { fail("expected --virtio-blk driver=image[:ro|rw]") }
        driver = String(parts[0])
        readOnly = !parts[1].hasSuffix(":rw")
        path = String(parts[1].dropLast(parts[1].hasSuffix(":ro") || !readOnly ? 3 : 0))
    }
}

// Modern virtio-mmio, one split queue. The VM thread only posts a kick.
// Device state and reset serialize with outstanding requests on the I/O queue.
final class BlockDevice: @unchecked Sendable {
    static let base: UInt64 = 0x3000_0000
    private let io = DispatchQueue(label: "nano.block", qos: .userInitiated)
    private let interrupt: @Sendable (Bool) -> Void
    private let fd: Int32
    private let ro: Bool
    private let sectors: UInt64
    private var q = NanoQueue()
    private var featureSel: UInt32 = 0, driverSel: UInt32 = 0, queueSel: UInt32 = 0
    private var driverFeatures: [UInt32] = [0, 0]
    private var status: UInt32 = 0, pending: UInt32 = 0
    private var ready = false
    private var features: UInt32 { 2 | 4 | 512 | (ro ? 32 : 0) } // SIZE_MAX, SEG_MAX, FLUSH, RO

    init(_ spec: BlockSpec, interrupt: @escaping @Sendable (Bool) -> Void) {
        self.interrupt = interrupt
        ro = spec.readOnly
        fd = open(spec.path, (ro ? O_RDONLY : O_RDWR) | O_CLOEXEC | O_NONBLOCK)
        var info = stat()
        guard fd >= 0, fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
              info.st_size >= 512, info.st_size % 512 == 0,
              flock(fd, (ro ? LOCK_SH : LOCK_EX) | LOCK_NB) == 0 else {
            fail("block device needs an available, sector-aligned regular file: " + spec.path)
        }
        sectors = UInt64(info.st_size) / 512
        let size = 257 * pageSize
        let memory = mmap(nil, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0)!
        guard memory != MAP_FAILED else { fail("allocate block DMA window") }
        q.memory = memory.assumingMemoryBound(to: UInt8.self)
        q.base = Self.base + UInt64(pageSize)
        q.length = UInt64(size)
        check(hv_vm_map(memory, q.base, size, UInt64(HV_MEMORY_READ | HV_MEMORY_WRITE)), "map block DMA")
    }

    func drain() { io.sync {} }

    func read(_ reg: UInt64) -> UInt32 {
        io.sync {
            switch reg {
            case 0: return 0x74726976
            case 4: return 2
            case 8: return 2
            case 12: return 0x6f6e616e
            case 0x10: return featureSel == 0 ? features : (featureSel == 1 ? 1 : 0)
            case 0x34: return queueSel == 0 ? 8 : 0
            case 0x44: return queueSel == 0 && ready ? 1 : 0
            case 0x60: return pending
            case 0x70: return status
            case 0x100: return UInt32(truncatingIfNeeded: sectors)
            case 0x104: return UInt32(sectors >> 32)
            case 0x108: return 4 * 1024 * 1024
            case 0x10c: return 1
            default: return 0
            }
        }
    }

    func write(_ reg: UInt64, _ value: UInt32) {
        if reg == 0x50 {
            guard value == 0 else { return }
            io.async { [self] in
                guard ready, status == 15 else { return }
                let started = DispatchTime.now().uptimeNanoseconds
                let result = nano_block_drain(&q, fd, sectors, ro ? 1 : 0)
                RunnerMetrics.record(runnerMetrics.blockHost, DispatchTime.now().uptimeNanoseconds - started)
                if result < 0 { status |= 64; pending |= 2 }
                if result > 0 { pending |= 1 }
                if pending != 0 { interrupt(true) }
            }
            return
        }
        io.sync {
            func set(_ old: UInt64) -> UInt64 {
                reg & 4 == 0 ? (old & 0xffffffff00000000) | UInt64(value)
                             : (old & 0xffffffff) | (UInt64(value) << 32)
            }
            switch reg {
            case 0x14: featureSel = value
            case 0x24: driverSel = value
            case 0x20:
                if driverSel < 2 { driverFeatures[Int(driverSel)] = value }
            case 0x30: queueSel = value
            case 0x64:
                pending &= ~value
                if pending == 0 { interrupt(false) }
            case 0x70:
                status = value
                if value == 0 {
                    ready = false
                    q.consumed = 0; q.size = 0; q.desc = 0; q.avail = 0; q.used = 0
                    driverFeatures = [0, 0]
                    queueSel = 0; featureSel = 0; driverSel = 0
                    pending = 0
                    interrupt(false)
                } else if driverFeatures[1] != 1 || driverFeatures[0] & ~features != 0 {
                    status &= ~8
                }
            case 0x44:
                if queueSel == 0 { ready = value == 1 && nano_queue_valid(&q) != 0 }
            default:
                guard queueSel == 0, !ready else { return }
                switch reg {
                case 0x38: q.size = value <= 8 ? UInt16(value) : 0
                case 0x80, 0x84: q.desc = set(q.desc)
                case 0x90, 0x94: q.avail = set(q.avail)
                case 0xa0, 0xa4: q.used = set(q.used)
                default: break
                }
            }
        }
    }
}

// Private driver RPC uses native datagrams for control and an independent
// shared window for bulk data. The virtqueue cannot address this window.
final class DriverPort {
    let runner: Int32
    let descriptors: [Int32]

    init(bulk: Bool) {
        var pair = [Int32](repeating: -1, count: 2)
        guard socketpair(AF_UNIX, SOCK_DGRAM, 0, &pair) == 0 else { fail("driver socket") }
        runner = pair[0]
        if !bulk { descriptors = [pair[1]]; return }
        let size = 8 * pageSize
        let fd = nano_shared_memory(size)
        guard fd >= 0,
              let window = mmap(nil, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0),
              window != MAP_FAILED else { fail("create driver port") }
        check(hv_vm_map(window, BlockDevice.base + UInt64(258 * pageSize), size,
                        UInt64(HV_MEMORY_READ | HV_MEMORY_WRITE)), "map driver port")
        descriptors = [pair[1], fd]
    }
}
