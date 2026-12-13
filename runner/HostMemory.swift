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
    case filter = 13, resumeCall = 14
    case unmap = 1, map = 2, protect = 3, spawn = 4, fork = 5, exec = 6, load = 7, kill = 8, share = 9, context = 10, notify = 11, notifySecond = 12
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
    private var recycled: [Int] = []       // Returned pages, coalesced into freeRuns on demand.
    private var freeRuns: [(first: Int, count: Int)] = []
    private var freeRunPages = 0
    private var owners: [UInt64: [UInt64: Int]] = [:]  // pid -> VA page -> window page
    private var dead: Set<UInt64> = []                 // pids whose address space has been released on exit

    init() {
        descriptor = nano_shared_memory(hostMemorySize)
        guard descriptor >= 0 else { fail("creating Linux host memory failed") }
        let memory = mmap(nil, hostMemorySize, PROT_READ | PROT_WRITE, MAP_SHARED, descriptor, 0)!
        guard memory != MAP_FAILED else { fail("reserving Linux host memory failed") }
        host = memory
        check(hv_vm_map(host, hostMemoryBase, hostMemorySize,
                        UInt64(HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC)), "map Linux host memory")
    }

    // The host's view of the window, for a runner that fills it directly.
    var window: UnsafeMutableRawPointer { host }

    private func physical(_ page: Int) -> UInt64 { hostMemoryBase + UInt64(page * pageSize) }

    private func free(_ page: Int) {
        if extra[page] > 0 {
            extra[page] -= 1
            return
        }
        madvise(host.advanced(by: page * pageSize), pageSize, MADV_FREE)
        recycled.append(page)
    }

    private var availablePages: Int { pages - nextFresh + freeRunPages + recycled.count }

    // Merges recently freed pages into freeRuns so recycled allocations stay contiguous.
    private func coalesce() {
        guard !recycled.isEmpty else { return }
        recycled.sort()
        freeRuns.sort { $0.first < $1.first }
        var added: [(first: Int, count: Int)] = []
        for page in recycled {
            if let last = added.last, last.first + last.count == page {
                added[added.count - 1].count += 1
            } else {
                added.append((page, 1))
            }
        }
        recycled.removeAll(keepingCapacity: true)
        var merged: [(first: Int, count: Int)] = []
        merged.reserveCapacity(freeRuns.count + added.count)
        var i = 0, j = 0
        func appendRun(_ run: (first: Int, count: Int)) {
            if let last = merged.last, last.first + last.count == run.first {
                merged[merged.count - 1].count += run.count
            } else {
                merged.append(run)
            }
        }
        while i < freeRuns.count && j < added.count {
            if freeRuns[i].first < added[j].first { appendRun(freeRuns[i]); i += 1 }
            else { appendRun(added[j]); j += 1 }
        }
        while i < freeRuns.count { appendRun(freeRuns[i]); i += 1 }
        while j < added.count { appendRun(added[j]); j += 1 }
        // Keep largest contiguous runs at the back so allocate() uses the fewest runs.
        merged.sort { $0.count < $1.count }
        freeRuns = merged
        freeRunPages = merged.reduce(0) { $0 + $1.count }
    }

    // Returns runs of consecutive window pages, or nil when the window is full.
    private func allocate(_ count: Int) -> [(first: Int, count: Int)]? {
        guard count <= availablePages else { return nil }
        var runs: [(first: Int, count: Int)] = []
        var needed = count
        let fresh = min(needed, pages - nextFresh)
        if fresh > 0 {
            runs.append((nextFresh, fresh))
            nextFresh += fresh
            needed -= fresh
        }
        if needed > 0 && (needed > freeRunPages || (!recycled.isEmpty && (freeRuns.last?.count ?? 0) < needed)) {
            coalesce()
        }
        while needed > 0 {
            var run = freeRuns.removeLast()
            let take = min(needed, run.count)
            let start = run.first + run.count - take
            run.count -= take
            if run.count > 0 { freeRuns.append(run) }
            freeRunPages -= take
            memset(host.advanced(by: start * pageSize), 0, take * pageSize)
            runs.append((start, take))
            needed -= take
        }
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
        if dead.contains(pid) { return [] }
        if memoryLog { logUsage() }
        let needed = ops.filter { $0.kind == MemoryOp.map.rawValue || $0.kind == MemoryOp.load.rawValue }
            .reduce(0) { $0 + Int($1.pages) }
        guard needed <= availablePages else { return nil }
        var result: [KernelOp] = []
        for op in ops {
            let first = op.address / UInt64(pageSize)
            switch MemoryOp(rawValue: op.kind) {
            case .unmap:
                drop(pid, first, op.pages)
                result.append(KernelOp(kind: op.kind, flags: 0, address: op.address, pages: op.pages, physical: 0))
            case .protect, .spawn, .fork, .kill, .context, .notify, .notifySecond, .filter, .resumeCall:
                // Spawn and fork carry the new thread's stack and thread pointer.
                result.append(KernelOp(kind: op.kind, flags: op.flags, address: op.address, pages: op.pages, physical: 0))
            case .share:
                // The service's pages are its to count; only private pages here are dropped.
                drop(pid, first, op.pages)
                result.append(KernelOp(kind: MemoryOp.map.rawValue, flags: op.flags, address: op.address,
                                       pages: op.pages, physical: op.physical))
            case .exec:
                dropAll(pid)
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
    // Source zero instead fills a demand-paged page: a zeroed page, or the
    // one the process already owns there. Zero means the window is full.
    func split(_ pid: UInt64, _ va: UInt64, _ source: UInt64) -> UInt64 {
        let key = va / UInt64(pageSize)
        if source == 0 {
            if let page = owners[pid]?[key] { return physical(page) }
            guard !dead.contains(pid), let run = allocate(1)?.first else { return 0 }
            owners[pid, default: [:]][key] = run.first
            return physical(run.first)
        }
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

    // NANO_MEMLOG=1 prints window use to stderr at most every ten seconds.
    private let memoryLog = ProcessInfo.processInfo.environment["NANO_MEMLOG"] != nil
    private var lastLog = Date.distantPast

    private func logUsage() {
        let now = Date()
        guard now.timeIntervalSince(lastLog) >= 10 else { return }
        lastLog = now
        let kib = pageSize >> 10
        let owned = owners.mapValues { $0.count }
        let shared = extra.reduce(0, +)
        let top = owned.sorted { $0.value > $1.value }.prefix(12)
            .map { "\($0.key):\(($0.value * kib) >> 10)M" }.joined(separator: " ")
        let line = "nano memlog: free \((availablePages * kib) >> 10) MiB of \((pages * kib) >> 10), "
            + "\(owned.count) pids own \((owned.values.reduce(0, +) * kib) >> 10) MiB (\((shared * kib) >> 10) MiB extra refs), "
            + "dead \(dead.count); top \(top)\n"
        FileHandle.standardError.write(line.data(using: .utf8)!)
    }

    private func dropAll(_ pid: UInt64) {
        if let owned = owners.removeValue(forKey: pid) { for page in owned.values { free(page) } }
    }

    func release(_ pid: UInt64) {
        dead.insert(pid)
        dropAll(pid)
    }
}
