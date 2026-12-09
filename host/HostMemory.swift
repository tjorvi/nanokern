import Darwin
import Foundation
import Hypervisor

// Guest-physical window backing Linux anonymous memory. One lazily committed
// shared memory object is mapped at stage 2 once and shared with the Linux
// service. Pages below sharedMemoryBase are handed out here on demand
// and returned to macOS when a mapping or process goes away. The service
// owns the pages from sharedMemoryBase up, for memory processes share.
let hostMemoryBase: UInt64 = 0x1_0000_0000
let hostMemorySize = 8 << 30
let sharedMemoryBase: UInt64 = 0x2_8000_0000

// Operation kinds shared by the Python reply and the kernel completion.
// Load is the service's alone: a map whose pages start with given bytes.
// Kill ends the thread group with a signal status in the address word.
// Share maps the service's own pages, starting at a given physical address.
enum MemoryOp: UInt32 {
    case unmap = 1, map = 2, protect = 3, spawn = 4, fork = 5, exec = 6, load = 7, kill = 8, share = 9
}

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

// What the kernel applies: install points pages at host memory.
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
    private let pages = Int(sharedMemoryBase - hostMemoryBase) / pageSize
    // Additional owners beyond the first. All updates run on the VM thread.
    private var extra = [Int](repeating: 0, count: Int(sharedMemoryBase - hostMemoryBase) / pageSize)
    private var nextFresh = 0              // Never-used pages are already zero.
    private var recycled: [Int] = []       // Returned pages, zeroed on reuse.
    private var owners: [UInt64: [UInt64: Int]] = [:]  // pid -> VA page -> window page

    init() {
        descriptor = nano_shared_memory(hostMemorySize)
        guard descriptor >= 0 else { fail("creating Linux host memory failed") }
        let memory = mmap(nil, hostMemorySize, PROT_READ | PROT_WRITE, MAP_SHARED, descriptor, 0)!
        guard memory != MAP_FAILED else { fail("reserving Linux host memory failed") }
        host = memory
        check(hv_vm_map(host, hostMemoryBase, hostMemorySize,
                        UInt64(HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC)), "map Linux host memory")
    }

    private func physical(_ page: Int) -> UInt64 { hostMemoryBase + UInt64(page * pageSize) }

    private func free(_ page: Int) {
        if extra[page] > 0 {
            extra[page] -= 1
            return
        }
        madvise(host.advanced(by: page * pageSize), pageSize, MADV_FREE)
        recycled.append(page)
    }

    // Returns runs of consecutive window pages, or nil when the window is full.
    private func allocate(_ count: Int) -> [(first: Int, count: Int)]? {
        var runs: [(first: Int, count: Int)] = []
        var needed = count
        let fresh = min(needed, pages - nextFresh)
        if fresh > 0 {
            runs.append((nextFresh, fresh))
            nextFresh += fresh
            needed -= fresh
        }
        guard needed <= recycled.count else {
            for run in runs { for page in run.first..<run.first + run.count { recycled.append(page) } }
            return nil
        }
        for page in recycled.suffix(needed).sorted() {
            memset(host.advanced(by: page * pageSize), 0, pageSize)
            if let last = runs.last, last.first + last.count == page {
                runs[runs.count - 1].count += 1
            } else {
                runs.append((page, 1))
            }
        }
        recycled.removeLast(needed)
        return runs
    }

    private func drop(_ pid: UInt64, _ first: UInt64, _ count: UInt64) {
        guard var owned = owners[pid] else { return }
        if UInt64(owned.count) < count {
            for (va, page) in owned where va >= first && va - first < count {
                owned[va] = nil
                free(page)
            }
        } else {
            for va in first..<first + count {
                if let page = owned.removeValue(forKey: va) { free(page) }
            }
        }
        owners[pid] = owned
    }

    // Pages belong to the thread group (pid), which all its threads share.
    // Turns Python's operations into kernel operations, backing fresh mappings
    // with zeroed host pages. Nil means host memory ran out; nothing changed
    // that the kernel can see, and the caller should fail the syscall.
    // Exec drops every page the process had before its loads fill the new
    // space; nothing runs in the guest between here and the kernel applying it.
    func translate(_ pid: UInt64, _ ops: [ServiceOp]) -> [KernelOp]? {
        let needed = ops.filter { $0.kind == MemoryOp.map.rawValue || $0.kind == MemoryOp.load.rawValue }
            .reduce(0) { $0 + Int($1.pages) }
        guard needed <= pages - nextFresh + recycled.count else { return nil }
        var result: [KernelOp] = []
        for op in ops {
            let first = op.address / UInt64(pageSize)
            switch MemoryOp(rawValue: op.kind) {
            case .unmap:
                drop(pid, first, op.pages)
                result.append(KernelOp(kind: op.kind, flags: 0, address: op.address, pages: op.pages, physical: 0))
            case .protect, .spawn, .fork, .kill:
                // Spawn and fork carry the new thread's stack and thread pointer.
                result.append(KernelOp(kind: op.kind, flags: op.flags, address: op.address, pages: op.pages, physical: 0))
            case .share:
                // The service's pages are its to count; only private pages here are dropped.
                drop(pid, first, op.pages)
                result.append(KernelOp(kind: MemoryOp.map.rawValue, flags: op.flags, address: op.address,
                                       pages: op.pages, physical: op.physical))
            case .exec:
                release(pid)
                result.append(KernelOp(kind: op.kind, flags: 0, address: op.address, pages: op.pages, physical: 0))
            case .map, .load:
                drop(pid, first, op.pages)
                var va = op.address
                var index = 0  // Page index within the operation.
                for run in allocate(Int(op.pages))! {
                    for i in 0..<run.count {
                        owners[pid, default: [:]][va / UInt64(pageSize) + UInt64(i)] = run.first + i
                        // Copy this page's share of the load's bytes.
                        let start = (index + i) * pageSize, end = start + pageSize
                        let from = max(start, op.offset), to = min(end, op.offset + op.data.count)
                        if from < to {
                            let target = host.advanced(by: (run.first + i) * pageSize + from - start)
                            op.data.withUnsafeBytes {
                                target.copyMemory(from: $0.baseAddress!.advanced(by: from - op.offset), byteCount: to - from)
                            }
                        }
                    }
                    // Instruction fetches must see the bytes just written.
                    if op.flags & 1 != 0 { sys_icache_invalidate(host.advanced(by: run.first * pageSize), run.count * pageSize) }
                    index += run.count
                    result.append(KernelOp(kind: MemoryOp.map.rawValue, flags: op.flags, address: va,
                                           pages: UInt64(run.count), physical: physical(run.first)))
                    va += UInt64(run.count * pageSize)
                }
            case nil:
                fail("unknown memory operation \(op.kind)")
            }
        }
        return result
    }

    func inherit(_ parent: UInt64, _ child: UInt64) {
        guard let mappings = owners[parent] else { return }
        owners[child] = mappings
        for page in mappings.values { extra[page] += 1 }
    }

    // A sole owner can recover write access without allocating or copying.
    func split(_ pid: UInt64, _ va: UInt64, _ source: UInt64) -> UInt64 {
        let key = va / UInt64(pageSize)
        guard let old = owners[pid]?[key], physical(old) == source else { return 0 }
        if extra[old] == 0 { return source }
        guard let run = allocate(1)?.first else { return 0 }
        let target = host.advanced(by: run.first * pageSize)
        target.copyMemory(from: host.advanced(by: old * pageSize), byteCount: pageSize)
        sys_icache_invalidate(target, pageSize)
        extra[old] -= 1
        owners[pid]?[key] = run.first
        return physical(run.first)
    }

    func release(_ pid: UInt64) {
        if let owned = owners.removeValue(forKey: pid) { for page in owned.values { free(page) } }
    }
}
