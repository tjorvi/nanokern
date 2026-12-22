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
let hostMemoryAccess = UInt64(HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC)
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
    }

    // Finish installing file-backed app pages before registering the window.
    func mapIntoVM() {
        check(hv_vm_map(host, hostMemoryBase, hostMemorySize,
                        hostMemoryAccess), "map host memory")
    }

    // The host's view of a guest-physical address in the window.
    func at(_ physical: UInt64) -> UnsafeMutableRawPointer { host.advanced(by: Int(physical - hostMemoryBase)) }

    // Calls body with each contiguous run of the page indices at discardBase.
    private func runs(_ count: Int, _ body: (UnsafeMutableRawPointer, Int) -> Void) {
        guard count <= pageSize / MemoryLayout<UInt32>.stride else { fail("discard list too long") }
        let list = at(discardBase).assumingMemoryBound(to: UInt32.self)
        let limit = Int(discardBase - hostMemoryBase) / pageSize
        var i = 0
        while i < count {
            // A range of mappings commonly comes back in either order.
            var first = Int(list[i])
            var end = first + 1
            i += 1
            while i < count {
                let next = Int(list[i])
                if next == end { end += 1 }
                else if next + 1 == first { first = next }
                else { break }
                i += 1
            }
            guard end <= limit else { fail("discarding outside the private window") }
            body(host.advanced(by: first * pageSize), (end - first) * pageSize)
        }
    }

    // A new kernel requires clean pages at return (0x38). Older kernels
    // send 0x2c and clear each page themselves when reusing its index.
    // MADV_FREE alone can leave old bytes readable until reclamation.
    func discard(_ count: Int, clear: Bool) {
        runs(count) { start, bytes in
            if clear && madvise(start, bytes, MADV_ZERO) != 0 { memset(start, 0, bytes) }
            madvise(start, bytes, MADV_FREE)
        }
    }

    // Takes discarded pages that stayed unused out of the footprint. macOS
    // counts a page against this process while the VM's own tables map it,
    // whatever the advice. Revoking access drops those entries. The next
    // touch faults the page in and counts it again.
    func retire(_ count: Int) {
        runs(count) { start, bytes in
            let physical = hostMemoryBase + UInt64(start - host)
            check(hv_vm_protect(physical, bytes, 0), "unmap freed pages")
            check(hv_vm_protect(physical, bytes, hostMemoryAccess), "restore access to freed pages")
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
