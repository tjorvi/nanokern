import Darwin
import Foundation
import Hypervisor

// Metrics (SPEC.md): numbers each part of the system keeps about itself,
// which the runner reads straight from memory, so a snapshot costs the guest
// nothing. Every native program gets a region of the runner's memory at
// METRICS_VA (guest/metrics.rs); the runner names its owner there. The
// kernel keeps its call profile (runner/Profile.swift) and its time accounts
// in RAM. NANO_METRICS=<path> appends a snapshot of all of them, as one line
// of JSON, on SIGUSR1, every NANO_METRICS_INTERVAL seconds if that is set,
// and at exit. `./nanostat` reads them.
//
// The guest writes all of it, so it is read as untrusted: every bound is
// checked, no guest pointer is followed, and names are short and plain.

let metricsPhysical: UInt64 = 0x5000_0000  // METRICS in kernel/machine/memory.rs
let metricsVirtual: UInt64 = 0x3800_0000   // METRICS_VA there and BASE in guest/metrics.rs
let metricsRegions = 32                    // limits::metrics::REGIONS
let metricsRegionSize = 8 * pageSize       // limits::metrics::PAGES
let metricsMagic = UInt64(littleEndian: 0x6372_746d_6f6e_616e) // "nanomtrc"
let metricsPath = ProcessInfo.processInfo.environment["NANO_METRICS"]
// Set by startMetrics, before the guest runs.
var metricsStarted: UInt64 = 0

// Committed by macOS as the guest touches it.
let metricsMemory: UnsafeMutableRawPointer = {
    let size = metricsRegions * metricsRegionSize
    guard let memory = mmap(nil, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0),
          memory != MAP_FAILED else { fail("allocate metrics memory") }
    return memory
}()
var metricsOwners: [String] = []

// The region for the next native program, named `owner`.
func metricsRegion(owner: String) -> Region {
    guard metricsOwners.count < metricsRegions else { fail("more than \(metricsRegions) native programs") }
    let index = metricsOwners.count
    metricsOwners.append(owner)
    let region = metricsMemory.advanced(by: index * metricsRegionSize)
    for (offset, word) in [metricsMagic, 1, UInt64(metricsRegionSize)].enumerated() {
        region.storeBytes(of: word.littleEndian, toByteOffset: 8 * offset, as: UInt64.self)
    }
    let name = Array(owner.utf8.prefix(63))
    region.advanced(by: 64).copyMemory(from: name, byteCount: name.count)
    let physical = metricsPhysical + UInt64(index * metricsRegionSize)
    let grant = withUnsafeBytes(of: physical.littleEndian) { Data($0) }
    return Region(address: metricsVirtual, pages: metricsRegionSize / pageSize, flags: 8, bytes: grant)
}

// Once the VM exists.
func mapMetrics() {
    check(hv_vm_map(metricsMemory, metricsPhysical, metricsRegions * metricsRegionSize,
                    UInt64(HV_MEMORY_READ | HV_MEMORY_WRITE)), "map metrics")
}

// One region in the format of guest/metrics.rs, or nil if it is not one.
func readMetricsRegion(_ base: UnsafeRawPointer, size: Int, owner: String) -> [String: Any]? {
    func word(_ offset: Int) -> UInt64 { base.load(fromByteOffset: offset, as: UInt64.self) }
    guard size >= 256, word(0) == metricsMagic, word(8) == 1, word(16) == UInt64(size) else { return nil }
    // The writer may keep the region's end for itself (word 5); entries stop before it.
    let end = 256 + Int(min(word(32), UInt64(size - 256) - min(word(40), UInt64(size - 256))))
    var entries: [[String: Any]] = []
    var at = 256
    while at + 40 <= end {
        let bytes = UnsafeRawBufferPointer(start: base.advanced(by: at), count: 32)
        let name = bytes.prefix { $0 != 0 }
        guard !name.isEmpty, name.allSatisfy({ (97...122).contains($0) || (48...57).contains($0) || "._-".utf8.contains($0) })
        else { break }
        let kind = base.load(fromByteOffset: at + 32, as: UInt32.self)
        let unit = base.load(fromByteOffset: at + 36, as: UInt32.self)
        guard (1...3).contains(kind), unit <= 2 else { break }
        let words = kind == 3 ? 68 : 1
        guard at + 40 + 8 * words <= end else { break }
        var entry: [String: Any] = ["name": String(decoding: name, as: UTF8.self),
                                    "kind": ["counter", "gauge", "histogram"][Int(kind) - 1],
                                    "unit": ["events", "ticks", "bytes"][Int(unit)]]
        if kind == 3 {
            histogram(base.advanced(by: at + 40), into: &entry)
        } else {
            entry["value"] = word(at + 40)
        }
        entries.append(entry)
        at += 40 + 8 * words
    }
    return ["owner": owner, "hz": word(24), "entries": entries]
}

// Count, total, max, a reserved word, then 64 buckets; trailing empty
// buckets are left out.
func histogram(_ slot: UnsafeRawPointer, into entry: inout [String: Any]) {
    let buckets = (0..<64).map { slot.load(fromByteOffset: 32 + 8 * $0, as: UInt64.self) }
    entry["count"] = slot.load(as: UInt64.self)
    entry["total"] = slot.load(fromByteOffset: 8, as: UInt64.self)
    entry["max"] = slot.load(fromByteOffset: 16, as: UInt64.self)
    entry["buckets"] = Array(buckets.prefix((buckets.lastIndex { $0 != 0 } ?? -1) + 1))
}

// The kernel's call profile as a region of histograms named by call.
func callProfileRegion(ram: UnsafeMutableRawPointer) -> [String: Any]? {
    guard let profile = CallProfile(ram) else { return nil }
    var entries: [[String: Any]] = []
    for index in 0..<512 {
        guard let row = profile.read(index) else { continue }
        let end = (row.buckets.lastIndex { $0 != 0 } ?? -1) + 1
        entries.append(["name": syscallNames[index] ?? "#\(index)", "kind": "histogram",
                        "unit": "ticks", "count": row.count, "total": row.total, "max": row.max,
                        "buckets": Array(row.buckets.prefix(end))])
    }
    return ["owner": "kernel.calls", "hz": profile.hz, "entries": entries]
}

// Use the same interval as the guest metrics. No host accounting calls
// on vCPU exits or when metrics are off.
private struct HostCPU {
    var runnable: UInt64 = 0
    var running: UInt64 = 0

    init?() {
        guard nano_host_cpu(&runnable, &running) != 0 else { return nil }
    }

    func since(_ start: HostCPU) -> [String: Any]? {
        guard runnable >= start.runnable, running >= start.running else { return nil }
        func ns(_ ticks: UInt64) -> UInt64 {
            let product = ticks.multipliedFullWidth(by: UInt64(initialTimebase.numer))
            return UInt64(initialTimebase.denom).dividingFullWidth(product).quotient
        }
        var threads: [String: UInt64] = [:]
        for (id, thread) in vcpuThreads {
            var now: UInt64 = 0
            if nano_thread_cpu(thread.port, &now) != 0 && now >= thread.start {
                threads[String(id)] = now - thread.start
            }
        }
        return ["pid": getpid(), "vcpu_ns": threads,
                "runnable_ns": ns(runnable - start.runnable), "running_ns": ns(running - start.running)]
    }
}

// Borrow each thread's Mach port until VM exit. The vCPU threads never
// terminate individually. All accesses are serialized with snapshot writes.
private var vcpuThreads: [Int: (port: thread_t, start: UInt64)] = [:]
private var initialHostCPU: HostCPU?

func registerMetricsThread(_ id: Int) {
    guard metricsPath != nil else { return }
    let port = pthread_mach_thread_np(pthread_self())
    metricsLock.lock()
    defer { metricsLock.unlock() }
    var start: UInt64 = 0
    if nano_thread_cpu(port, &start) != 0 { vcpuThreads[id] = (port, start) }
}

// The kernel prepares this region itself (__metrics in kernel/kernel.ld).
func kernelMetricsRegion(ram: UnsafeMutableRawPointer) -> [String: Any]? {
    readMetricsRegion(UnsafeRawPointer(ram.advanced(by: 0xd_8000)), size: 0x1_0000, owner: "kernel")
}

func metricsSnapshot(ram: UnsafeMutableRawPointer) -> Data? {
    // Timestamp the sample before walking potentially large regions.
    let seconds = Double(DispatchTime.now().uptimeNanoseconds &- metricsStarted) / 1e9
    let host = initialHostCPU.flatMap { HostCPU()?.since($0) }
    var regions: [[String: Any]] = []
    if let calls = callProfileRegion(ram: ram) { regions.append(calls) }
    if let kernel = kernelMetricsRegion(ram: ram) { regions.append(kernel) }
    if let runner = readMetricsRegion(runnerMetrics.base, size: RunnerMetrics.size, owner: "runner") { regions.append(runner) }
    for (index, owner) in metricsOwners.enumerated() {
        let base = UnsafeRawPointer(metricsMemory.advanced(by: index * metricsRegionSize))
        if let region = readMetricsRegion(base, size: metricsRegionSize, owner: owner) { regions.append(region) }
    }
    var snapshot: [String: Any] = ["version": 1, "seconds": seconds, "regions": regions]
    if let host { snapshot["host_cpu"] = host }
    guard var line = try? JSONSerialization.data(withJSONObject: snapshot, options: [.sortedKeys]) else { return nil }
    line.append(10)
    return line
}

private let metricsLock = NSLock()

func writeMetrics(ram: UnsafeMutableRawPointer) {
    guard let metricsPath else { return }
    metricsLock.lock()
    defer { metricsLock.unlock() }
    guard metricsStarted != 0, let line = metricsSnapshot(ram: ram) else { return }
    let fd = open(metricsPath, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0o644)
    guard fd >= 0 else { return }
    _ = line.withUnsafeBytes { write(fd, $0.baseAddress, $0.count) }
    close(fd)
}

// Keeps the timer alive for the life of the runner.
var metricsTimer: DispatchSourceTimer?

func startMetrics(ram: UnsafeMutableRawPointer) {
    guard metricsPath != nil else { return }
    metricsLock.lock()
    // Secondary vCPUs may already be waiting for the boot CPU.
    vcpuThreads = vcpuThreads.compactMapValues { thread in
        var start: UInt64 = 0
        guard nano_thread_cpu(thread.port, &start) != 0 else { return nil }
        return (thread.port, start)
    }
    initialHostCPU = HostCPU()
    metricsStarted = DispatchTime.now().uptimeNanoseconds
    metricsLock.unlock()
    guard let text = ProcessInfo.processInfo.environment["NANO_METRICS_INTERVAL"] else { return }
    guard let seconds = Double(text), seconds >= 0.01 else { fail("NANO_METRICS_INTERVAL needs seconds, at least 0.01") }
    let timer = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
    timer.schedule(deadline: .now() + seconds, repeating: seconds)
    timer.setEventHandler { writeMetrics(ram: ram) }
    timer.resume()
    metricsTimer = timer
}

// The runner's own numbers, in the same format, in its own memory. Times are
// in nanoseconds. Each entry has one writing thread.
final class RunnerMetrics: @unchecked Sendable {
    static let size = 64 * 1024
    let base: UnsafeMutableRawPointer
    private var used = 0

    init() {
        base = UnsafeMutableRawPointer.allocate(byteCount: Self.size, alignment: 16384)
        base.initializeMemory(as: UInt8.self, repeating: 0, count: Self.size)
        for (offset, word) in [metricsMagic, 1, UInt64(Self.size), 1_000_000_000].enumerated() {
            base.storeBytes(of: word.littleEndian, toByteOffset: 8 * offset, as: UInt64.self)
        }
        // All made here, before any thread writes.
        exitCanceled = counter("exit.canceled")
        exitWait = counter("exit.wait")
        exitDevice = counter("exit.device")
        exitDoorbell = counter("exit.doorbell")
        exitWake = counter("exit.wake")
        exitOther = counter("exit.kernel")
        blockHost = histogram("block.host")
        pythonHost = counter("python.host")
    }

    private func add(_ name: String, kind: UInt32, unit: UInt32, words: Int) -> UnsafeMutablePointer<UInt64> {
        let at = 256 + used
        precondition(at + 40 + 8 * words <= Self.size && name.utf8.count <= 32)
        base.advanced(by: at).copyMemory(from: Array(name.utf8), byteCount: name.utf8.count)
        base.storeBytes(of: kind, toByteOffset: at + 32, as: UInt32.self)
        base.storeBytes(of: unit, toByteOffset: at + 36, as: UInt32.self)
        used += 40 + 8 * words
        base.storeBytes(of: UInt64(used), toByteOffset: 32, as: UInt64.self)
        return base.advanced(by: at + 40).assumingMemoryBound(to: UInt64.self)
    }

    func counter(_ name: String) -> UnsafeMutablePointer<UInt64> { add(name, kind: 1, unit: 0, words: 1) }
    func histogram(_ name: String) -> UnsafeMutablePointer<UInt64> { add(name, kind: 3, unit: 1, words: 68) }

    // The buckets of guest/metrics.rs.
    static func record(_ h: UnsafeMutablePointer<UInt64>, _ value: UInt64) {
        let bucket = value < 2 ? 0 : min(2 * (63 - value.leadingZeroBitCount) + Int((value >> (62 - value.leadingZeroBitCount)) & 1), 63)
        h[0] += 1
        h[1] &+= value
        if value > h[2] { h[2] = value }
        h[4 + bucket] += 1
    }

    // Exits by reason, counted on the vCPU's thread.
    private(set) var exitCanceled: UnsafeMutablePointer<UInt64>!
    private(set) var exitWait: UnsafeMutablePointer<UInt64>!
    private(set) var exitDevice: UnsafeMutablePointer<UInt64>!
    private(set) var exitDoorbell: UnsafeMutablePointer<UInt64>!
    // The kernel's idle-wake doorbell for SGIs (0x7000_0034).
    private(set) var exitWake: UnsafeMutablePointer<UInt64>!
    // The kernel's own MMIO: console, host messages, exit.
    private(set) var exitOther: UnsafeMutablePointer<UInt64>!
    // The block device's requests on the host, on its queue.
    private(set) var blockHost: UnsafeMutablePointer<UInt64>!
    // Calls sent to the Linux service on the host, which is Python.
    private(set) var pythonHost: UnsafeMutablePointer<UInt64>!
}

let runnerMetrics = RunnerMetrics()
