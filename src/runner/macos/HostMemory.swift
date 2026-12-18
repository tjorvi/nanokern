import Darwin
import Foundation
import Hypervisor

// Guest-physical window backing supervised processes' memory. One lazily
// committed shared memory object is mapped at stage 2 once and shared with
// the Linux service. The kernel owns the private part below
// sharedMemoryBase (kernel/machine/frames.rs): it hands out, counts and
// takes back those pages, and tells the runner which freed pages to return
// to macOS. The supervisor owns the part from sharedMemoryBase up, for
// memory processes share; without the Linux service the EL0 server gets
// the start of it for the apps' files.
let hostMemoryBase: UInt64 = 0x1_0000_0000
let hostMemorySize = 8 << 30
let sharedMemoryBase: UInt64 = 0x2_8000_0000

// The kernel's bookkeeping at the top of the private part: its discard
// list, a page of u32 page indices, then the staging area for the bytes of
// a FILL operation, one piece at a time.
let stagingPages = 64
let stagingBase = sharedMemoryBase - UInt64(stagingPages * pageSize)
let discardBase = stagingBase - UInt64(pageSize)

// Operation kinds the Python service sends. Load is a map whose pages start
// with given bytes. Kill ends the thread group with a signal status in the
// address word. Share maps the service's own pages, starting at a given
// physical address.
enum MemoryOp: UInt32 {
    case filter = 13, resumeCall = 14
    case unmap = 1, map = 2, protect = 3, spawn = 4, fork = 5, exec = 6, load = 7, kill = 8, share = 9, context = 10, notify = 11, notifySecond = 12
}

// Kernel operation 7: copy bytes into the caller's pages. The runner puts
// the operation's index in the physical word and stages its bytes on request.
let kernelFill: UInt32 = 7

// One operation in a service reply. A load carries the byte offset into its
// pages where its data starts; a share, its first page's physical address.
struct ServiceOp {
    var kind: UInt32
    var flags: UInt32
    var address: UInt64
    var pages: UInt64
    var offset = 0
    var data = Data()
    var physical: UInt64 = 0
}

// What the kernel applies (kernel/chain/supervisor.rs).
struct KernelOp {
    var kind: UInt32
    var flags: UInt32
    var address: UInt64
    var pages: UInt64
    var physical: UInt64
}

final class HostMemory {
    private let host: UnsafeMutableRawPointer
    let descriptor: Int32

    init() {
        descriptor = nano_shared_memory(hostMemorySize)
        guard descriptor >= 0 else { fail("creating host memory failed") }
        let memory = mmap(nil, hostMemorySize, PROT_READ | PROT_WRITE, MAP_SHARED, descriptor, 0)!
        guard memory != MAP_FAILED else { fail("reserving host memory failed") }
        host = memory
        check(hv_vm_map(host, hostMemoryBase, hostMemorySize,
                        UInt64(HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC)), "map host memory")
    }

    // The host's view of a guest-physical address in the window.
    func at(_ physical: UInt64) -> UnsafeMutableRawPointer { host.advanced(by: Int(physical - hostMemoryBase)) }

    // The kernel freed these pages and will zero them before reuse.
    func discard(_ count: Int) {
        guard count <= pageSize / 4 else { fail("discard list too long") }
        let list = at(discardBase).assumingMemoryBound(to: UInt32.self)
        for i in 0..<count {
            let page = Int(list[i])
            guard page < Int(discardBase - hostMemoryBase) / pageSize else { fail("discarding outside the private window") }
            madvise(host.advanced(by: page * pageSize), pageSize, MADV_FREE)
        }
    }

    // Puts one piece of a FILL's bytes in the staging area.
    func stage(_ data: Data, piece: Int) {
        let size = stagingPages * pageSize
        let start = piece * size
        guard start < data.count else { fail("staging past the end of a fill") }
        let count = min(size, data.count - start)
        data.withUnsafeBytes { at(stagingBase).copyMemory(from: $0.baseAddress!.advanced(by: start), byteCount: count) }
    }
}
