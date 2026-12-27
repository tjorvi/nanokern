import Darwin
import Foundation
import Hypervisor

func fail(_ message: String) -> Never {
    restoreTerminal()
    FileHandle.standardError.write(Data(("nano: " + message + "\n").utf8))
    exit(1)
}

// The host's performance cores, or all its cores where it has one kind.
func performanceCores() -> Int {
    for name in ["hw.perflevel0.physicalcpu", "hw.physicalcpu"] {
        var count: Int32 = 0
        var size = MemoryLayout<Int32>.size
        if sysctlbyname(name, &count, &size, nil, 0) == 0 && count > 0 { return Int(count) }
    }
    return 1
}

func check(_ result: hv_return_t, _ operation: String) {
    guard result != HV_SUCCESS else { return }
    let reason: String
    switch result {
    case Int32(truncatingIfNeeded: HV_DENIED): reason = "access denied. Check the runner's hypervisor entitlement and host restrictions"
    case Int32(truncatingIfNeeded: HV_UNSUPPORTED): reason = "unsupported on this host"
    case Int32(truncatingIfNeeded: HV_NO_DEVICE): reason = "hypervisor device unavailable"
    case Int32(truncatingIfNeeded: HV_NO_RESOURCES): reason = "insufficient hypervisor resources"
    case Int32(truncatingIfNeeded: HV_BUSY): reason = "hypervisor busy"
    case Int32(truncatingIfNeeded: HV_BAD_ARGUMENT): reason = "invalid hypervisor argument"
    default: reason = "Hypervisor.framework error"
    }
    fail("\(operation) failed: \(reason) (\(result))")
}

let usage = "usage: nano [-it] [--cpus N [--oversubscribe]] [--host-linux-service] [--no-network | --scoped-network] [--http app=window,events] [--nanofs image:path[:ro|rw|overlay]] [--nanofs-durable] [--nanofs-no-prefetch] [--nanofs-shared image:path:socket] [--guest-tmpfs path[:size=N][:ro|rw|overlay]] [--virtio-blk driver=image[:ro|rw]] [--git repo:rev:path[:ro|rw|overlay]] [--mount dir:path[:ro|rw|overlay] | --image img:path | --overlay dir:path[:ro|rw] | --overlay-image img:path | --tmpfs path[:size=N[K|M|G]][:ro|rw] | --hole path]... (kernel.bin | --bundled) [name=]app [-- arg ... [--]] ..."
var cliArgs = Array(CommandLine.arguments.dropFirst())[...]
#if BUNDLED
cliArgs = publicCommand(cliArgs)
#endif
var mounts: [MountSpec] = []
var directoryPolicies: [String: DirectoryPolicy] = [:]
var directoryEvents: FileHandle?
var bundled = false
var workloadArgv = false
var interactive = false
var cpuCount = 1
let maxCpus = 16 // limits::native::MAX_CPUS
var oversubscribe = false
var blockSpec: BlockSpec?
var guestTmp: [MountSpec] = []
var nanofsSpecs: [MountSpec] = []
var nanofsCoord: String?
var nanofsAutoCkpt = false
var nanofsCkptLabel: String?
var nanofsCow = false
var nanofsDurable = false
var nanofsPrefetch = true
var hostLinuxService = false
var noNetwork = false
var scopedNetwork = false
var service: ServiceSlot?

func takeValue(_ flag: String, _ inline: Substring?) -> String {
    if let inline = inline { return String(inline) }
    guard let next = cliArgs.popFirst() else { fail("missing value for " + flag) }
    return next
}

func parseMount(_ op: String, _ spec: String, alwaysReadOnly: Bool) -> MountSpec {
    let rest: String
    let ro: Bool
    let layered = spec.hasSuffix(":overlay") && ["git", "mount", "nanofs"].contains(op)
    if layered {
        ro = true
        rest = String(spec.dropLast(8))
    } else if spec.hasSuffix(":ro") {
        ro = true
        rest = String(spec.dropLast(3))
    } else if spec.hasSuffix(":rw") {
        guard !alwaysReadOnly else { fail("--\(op) is always read-only: " + spec) }
        ro = false
        rest = String(spec.dropLast(3))
    } else {
        ro = alwaysReadOnly || op == "git"
        rest = spec
    }
    guard let colon = rest.lastIndex(of: ":") else {
        fail("invalid --\(op) spec (expected source:target[:ro|rw]): " + spec)
    }
    let source = String(rest[..<colon])
    let target = String(rest[rest.index(after: colon)...])
    guard !source.isEmpty else { fail("missing source in --\(op): " + spec) }
    guard target.hasPrefix("/") else { fail("mount target must start with / in --\(op): " + spec) }
    return MountSpec(op: op, source: source, target: target, readOnly: ro, layered: layered)
}

func parseTmpfs(_ spec: String) -> MountSpec {
    var rest = spec
    var ro = false
    if rest.hasSuffix(":ro") {
        ro = true
        rest = String(rest.dropLast(3))
    } else if rest.hasSuffix(":rw") {
        rest = String(rest.dropLast(3))
    }
    let target: String
    let size: String
    if let colon = rest.lastIndex(of: ":") {
        target = String(rest[..<colon])
        size = String(rest[rest.index(after: colon)...])
    } else {
        target = rest
        size = ""
    }
    guard target.hasPrefix("/") else { fail("mount target must start with / in --tmpfs: " + spec) }
    return MountSpec(op: "tmpfs", source: size, target: target, readOnly: ro)
}

while let arg = cliArgs.first, arg.hasPrefix("-"), arg != "-", arg != "--" {
    cliArgs.removeFirst()
    if arg == "--bundled" { bundled = true; continue }
    if arg == "--no-network" { noNetwork = true; continue }
    if arg == "--scoped-network" { scopedNetwork = true; continue }
    if arg == "--workload-argv" { workloadArgv = true; continue }
    if arg == "-it" {
        interactive = true
        continue
    }
    if arg == "--host-linux-service" {
        hostLinuxService = true
        continue
    }
    if arg == "--oversubscribe" {
        oversubscribe = true
        continue
    }
    if arg == "--no-linux-service" {
        hostLinuxService = false
        continue
    }
    let eq = arg.firstIndex(of: "=")
    let flag = eq.map { String(arg[..<$0]) } ?? arg
    let inline = eq.map { arg[arg.index(after: $0)...] }
    switch flag {
    case "--cpus":
        guard let n = Int(takeValue(flag, inline)), (1...maxCpus).contains(n) else {
            fail("invalid --cpus (expected 1..\(maxCpus))")
        }
        cpuCount = n
    case "--directory-policy":
        let url = URL(fileURLWithPath: takeValue(flag, inline))
        guard directoryPolicies.isEmpty,
              let policies = try? JSONDecoder().decode([String: DirectoryPolicy].self, from: Data(contentsOf: url)),
              !policies.isEmpty else { fail("invalid directory policy") }
        directoryPolicies = policies
    case "--directory-events":
        guard let fd = Int32(takeValue(flag, inline)), fd >= 0 else { fail("invalid event descriptor") }
        directoryEvents = FileHandle(fileDescriptor: fd)
    case "--git":
        mounts.append(parseMount("git", takeValue(flag, inline), alwaysReadOnly: false))
    case "--mount":
        mounts.append(parseMount("mount", takeValue(flag, inline), alwaysReadOnly: false))
    case "--image":
        mounts.append(parseMount("image", takeValue(flag, inline), alwaysReadOnly: true))
    case "--overlay":
        mounts.append(parseMount("overlay", takeValue(flag, inline), alwaysReadOnly: false))
    case "--overlay-image":
        mounts.append(parseMount("overlay-image", takeValue(flag, inline), alwaysReadOnly: true))
    case "--tmpfs":
        mounts.append(parseTmpfs(takeValue(flag, inline)))
    case "--virtio-blk":
        guard blockSpec == nil else { fail("only one device slot") }
        blockSpec = BlockSpec(takeValue(flag, inline))
    case "--http":
        guard service == nil else { fail("only one HTTP provider") }
        service = ServiceSlot(takeValue(flag, inline))
    case "--guest-tmpfs":
        let value = takeValue(flag, inline)
        let layered = value.hasSuffix(":overlay")
        var tmp = parseTmpfs(layered ? String(value.dropLast(8)) : value)
        tmp.layered = layered
        guestTmp.append(tmp)
    case "--nanofs":
        nanofsSpecs.append(parseMount("nanofs", takeValue(flag, inline), alwaysReadOnly: false))
    case "--nanofs-shared":
        guard nanofsCoord == nil else { fail("only one NanoFS coordinator RPC window") }
        guard blockSpec == nil else { fail("only one device slot") }
        let raw = takeValue(flag, inline)
        let parts = raw.split(separator: ":", maxSplits: 2, omittingEmptySubsequences: false)
        guard parts.count == 3, !parts[0].isEmpty, parts[1].hasPrefix("/"), !parts[2].isEmpty else {
            fail("--nanofs-shared expects IMAGE:TARGET:SOCKET")
        }
        nanofsSpecs.insert(MountSpec(op: "nanofs", source: String(parts[0]), target: String(parts[1]), readOnly: false), at: 0)
        nanofsCoord = String(parts[2])
    case "--nanofs-checkpoint":
        nanofsAutoCkpt = true
        if let inline { nanofsCkptLabel = String(inline) }
    case "--nanofs-durable":
        nanofsDurable = true
    case "--nanofs-no-prefetch":
        nanofsPrefetch = false
    case "--nanofs-cow":
        nanofsCow = true
    case "--hole":
        let target = takeValue(flag, inline)
        guard target.hasPrefix("/") else { fail("--hole target must be an absolute guest path: " + target) }
        mounts.append(MountSpec(op: "hole", source: "", target: target, readOnly: false))
    default:
        fail("unknown option: " + flag)
    }
}

guard !cliArgs.isEmpty else { fail(usage) }
if interactive { enableInteractiveTerminal() }
if noNetwork && scopedNetwork { fail("conflicting network options") }
if hostLinuxService && (noNetwork || scopedNetwork) { fail("network options require the in-guest Linux service") }
if bundled && hostLinuxService { fail("--bundled requires the in-guest Linux service") }
let image: Data
if bundled { image = guestImage("__kernel") }
else {
    guard let path = cliArgs.popFirst(), !cliArgs.isEmpty else { fail(usage) }
    do { image = try Data(contentsOf: URL(fileURLWithPath: path)) }
    catch { fail("cannot read kernel \(path): \(error.localizedDescription)") }
}
let ramBase: UInt64 = 0x4000_0000
let ramSize = 256 * 1024 * 1024
let catalogOffset = 2 * 1024 * 1024
let logOffset = 0x8_4000
let logCapacity = 4096
guard !image.isEmpty && image.count <= 512 * 1024 else { fail("invalid kernel image size") }

// Guest RAM is shared memory so the Linux service can read and write
// process memory directly.
let ramFD = nano_shared_memory(ramSize)
guard ramFD >= 0 else { fail("creating guest RAM failed") }
let ram = mmap(nil, ramSize, PROT_READ | PROT_WRITE, MAP_SHARED, ramFD, 0)!
guard ram != MAP_FAILED else { fail("mmap failed") }
installBytes(image, at: ram, payload: bundled ? "kernel.bin" : nil)
sys_icache_invalidate(ram, image.count)
traceBoot("kernel installed, building catalog")

var initialLinux = false
var linuxApps: [LinuxApp] = []
// In default (in-guest) mode, the catalog name address of each Linux app,
// which the EL0 server receives with the app's first check.
var el0Apps: [(name: UInt64, app: LinuxApp)] = []
var cursor = catalogOffset + 8
var names = Set<Data>()
// Words between a lone "--" and the next "--" (or the end) are extra
// arguments for the app before them. A Linux app's argv[0] is its name.
var specs: [(argument: String, extra: [String])] = []
var rest = cliArgs
while let argument = rest.popFirst() {
    guard argument != "--" else { fail("expected an app before --") }
    var extra: [String] = []
    if rest.first == "--" {
        rest.removeFirst()
        if workloadArgv && bundled && argument == "@gateway" {
            // A workload's argv can itself contain a literal "--".
            specs.append((argument, Array(rest)))
            break
        }
        while let word = rest.first, word != "--" { extra.append(word); rest.removeFirst() }
        if rest.first == "--" { rest.removeFirst() }
    }
    specs.append((argument, extra))
}
for (argument, extra) in specs {
    let parts = argument.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
    let rawPath = String(parts.last!)
    let gateway = bundled && rawPath == "@gateway"
    let url = URL(fileURLWithPath: rawPath)
    let label = parts.count == 2 ? String(parts[0]) : (gateway ? "gateway" : url.deletingPathExtension().lastPathComponent)
    let name = Data(label.utf8)
    guard !name.isEmpty, names.insert(name).inserted else { fail("empty or duplicate app name in " + argument) }
    // Absolute paths under a guest volume name guest files.
    let guestRoot = !hostLinuxService && (guestTmp + nanofsSpecs).contains {
        $0.target == "/" || rawPath.hasPrefix($0.target + "/")
    }
    let guestPath = (!mounts.isEmpty || guestRoot) && rawPath.hasPrefix("/")
    let app: App
    if gateway {
        guard !noNetwork && !scopedNetwork && hasServerImage("network.nano", section: "__network") else {
            fail("@gateway requires VM-wide split networking")
        }
        app = App(linux: true, regions: [])
        linuxApps.append(LinuxApp(name: label, path: rawPath, arguments: [label] + extra, embedded: guestImage("__gateway")))
    } else if bundled && (rawPath == "@parent" || rawPath == "@child" || rawPath == "@immediate") {
        app = loadApp(guestImage("__" + rawPath.dropFirst()))
    } else if guestPath {
        app = App(linux: true, regions: [])
        linuxApps.append(LinuxApp(name: label, path: rawPath, arguments: [label] + extra, guest: true))
    } else {
        let file: Data
        do { file = try Data(contentsOf: url, options: .mappedIfSafe) }
        catch { fail("cannot read application \(rawPath): \(error.localizedDescription)") }
        app = url.pathExtension == "nano" ? nativeELF(file) : loadApp(file)
        guard app.linux || extra.isEmpty else { fail("arguments are only for Linux apps: " + argument) }
        if app.linux { linuxApps.append(LinuxApp(name: label, path: url.path, arguments: [label] + extra)) }
    }
    if names.count == 1 { initialLinux = app.linux }
    let driver = label == blockSpec?.driver
    if driver && app.linux { fail("device requires a native driver") }
    if app.linux && !hostLinuxService {
        el0Apps.append((ramBase + UInt64(cursor + 12), linuxApps.last!))
    }
    if let service, label == service.owner {
        guard !app.linux || !hostLinuxService else { fail("a Linux owner of the HTTP service cannot use --host-linux-service") }
        let grant = withUnsafeBytes(of: ServiceSlot.windowBase.littleEndian) { Data($0) }
        let window = Region(address: ServiceSlot.windowBase, pages: service.pages, flags: 8, bytes: grant)
        appendImage(name, App(linux: false, regions: app.regions + [window]), kind: (driver ? 0x300 : 0x200) | (app.linux ? 4 : 0))
        continue
    }
    appendImage(name, app, kind: driver ? 0x100 : (app.linux ? (hostLinuxService ? 1 : 4) : 0))
}
if let service, !names.contains(Data(service.owner.utf8)) { fail("unknown HTTP service owner") }
if hostLinuxService && mounts.contains(where: { $0.op == "git" }) {
    fail("--git requires the guest VFS without --host-linux-service")
}
let exports = hostLinuxService ? [] : mounts
if exports.contains(where: { $0.op != "mount" && $0.op != "git" }) || (!hostLinuxService && !linuxApps.isEmpty && blockSpec != nil) {
    fail("legacy mounts other than --mount and Linux --virtio-blk require --host-linux-service")
}
if cpuCount > 1 && hostLinuxService {
    fail("--cpus > 1 is not supported with --host-linux-service")
}
// Every vCPU is a host thread. With more than the host has performance cores,
// macOS parks some, and one parked or on an efficiency core while it holds
// the kernel lock stalls every other vCPU: 16 vCPUs on 8 performance cores
// spun nearly three times as long as 8 and finished no sooner. Tests that
// want that on purpose, to shake out races, say so.
if cpuCount > 1 && !oversubscribe {
    let cores = performanceCores()
    if cpuCount > cores {
        fail("--cpus \(cpuCount) exceeds this host's \(cores) performance cores; pass --oversubscribe to run anyway")
    }
}
// The host service keeps its own root; only the EL0 server can stand on a guest one.
if hostLinuxService && (guestTmp + nanofsSpecs).contains(where: { $0.target == "/" }) {
    fail("a guest volume at / cannot be used with --host-linux-service")
}

// The guest VFS owns descriptors, mounts and namespaces for Linux apps.
let guestFiles = !exports.isEmpty || !guestTmp.isEmpty || !nanofsSpecs.isEmpty || initialLinux
if let blockSpec, !names.contains(Data(blockSpec.driver.utf8)) { fail("unknown block driver") }

if nanofsDurable && (nanofsSpecs.first?.readOnly != false || nanofsCoord != nil || blockSpec != nil || nanofsAutoCkpt) {
    fail("--nanofs-durable requires a private rw image without a block device or automatic checkpoints")
}
if hostLinuxService && (nanofsSpecs + mounts + guestTmp).contains(where: { $0.layered }) {
    fail(":overlay requires the guest VFS without --host-linux-service")
}
// Image zero owns the program alias and optional coordinator/durability RPC
// window. Additional images use the regular VFS page cache for mmap and exec.
var nextImage = NanoFsImage.base
var nanofsImages: [NanoFsImage] = []
var imageIDs: [Int] = []
var readOnlyImages: [Data: Int] = [:]
for spec in nanofsSpecs {
    // A read-only base can back any number of independent overlay views.
    if spec.readOnly, let id = readOnlyImages[Data(spec.source.utf8)] {
        imageIDs.append(id)
        continue
    }
    let index = nanofsImages.count
    guard index < 16 else { fail("too many NanoFS volumes") } // limits::nanofs::VOLUMES
    let image = NanoFsImage(spec, address: nextImage, coordSocket: index == 0 ? nanofsCoord : nil,
                            durable: index == 0 && nanofsDurable)
    if nanofsImages.contains(where: { $0.identity == image.identity && (!$0.readOnly || !image.readOnly) }) {
        fail("a writable NanoFS image cannot be mounted twice")
    }
    nextImage += UInt64(image.size)
    guard nextImage <= NanoFsImage.programs else { fail("NanoFS images exceed the 32 GiB window") }
    if spec.readOnly { readOnlyImages[Data(spec.source.utf8)] = index }
    imageIDs.append(index)
    nanofsImages.append(image)
}
let nanofsImage = nanofsImages.first
let internetAvailable = guestFiles && !hostLinuxService && !noNetwork && hasServerImage("network.nano", section: "__network")
if scopedNetwork && !internetAvailable { fail("--scoped-network requires network.nano") }
if guestFiles {
    guard initialLinux else { fail("guest mounts require a Linux initial application") }
    let needsDevice = !exports.isEmpty || nanofsCoord != nil || nanofsDurable
    if internetAvailable {
        var network = nativeELF(serverImage("network.nano", section: "__network"))
        // Private lazy RW packet buffers. The 16-byte grant selects one
        // slice of the VFS metadata window per instance of this image.
        network.regions.append(Region(address: 0x9a00_0000, pages: 0x0420_0000 / pageSize, flags: 22, bytes: Data()))
        var grant = withUnsafeBytes(of: (sharedMemoryBase + bridgeOffset).littleEndian) { Data($0) }
        withUnsafeBytes(of: UInt64(bridgeBytes / bridgeStride).littleEndian) { grant.append(contentsOf: $0) }
        network.regions.append(Region(address: 0x9e20_0000, pages: bridgeStride / pageSize, flags: 8, bytes: grant))
        appendImage(Data(), network, kind: 5)
    }
    appendImage(Data(), fileServer(),
                kind: needsDevice ? 0x103 : 3)
}

// Anonymous records are private to kernel endpoints. They cannot be
// selected by a native app's launch-by-name calls.
if !linuxApps.isEmpty {
    let server = serverImage("linux.bin", section: "__linux")
    var regions: [Region]
    if server.starts(with: [0x7f, 69, 76, 70]) {
        // The built server places its own completion page, state and code
        // (linux/supervisor/server.ld).
        regions = nativeELF(server).regions
    } else {
        // A flat test server: one code page, the completion page, and
        // zeroed state such as futex waiters.
        guard !server.isEmpty && server.count <= pageSize else { fail("invalid Linux supervisor") }
        regions = [Region(address: nativeBase, pages: 1, flags: 5, bytes: server),
                   Region(address: nativeBase + UInt64(pageSize), pages: 1, flags: 6, bytes: Data()),
                   Region(address: serverStateBase, pages: serverStatePages, flags: 6, bytes: Data())]
    }
    if !hostLinuxService {
        // The server's part of the host window, starting with the apps'
        // table and files (runner/LinuxEL0.swift).
        let grant = withUnsafeBytes(of: sharedMemoryBase.littleEndian) { Data($0) }
        regions.append(Region(address: el0WindowAddress, pages: el0WindowPages, flags: 8, bytes: grant))
        // Program files the VFS stages from the image itself, at the same
        // distance from the window as in physical memory.
        if let nf = nanofsImage, !nf.isShared {
            let image = withUnsafeBytes(of: NanoFsImage.programs.littleEndian) { Data($0) }
            regions.append(Region(address: el0WindowAddress + NanoFsImage.programs - sharedMemoryBase,
                                  pages: nf.size / pageSize, flags: 8, bytes: image))
        }
    }
    appendImage(Data(), App(linux: false, regions: regions), kind: 2)
}

func appendImage(_ name: Data, _ app: App, kind: UInt32) {
    var app = app
    // Every native program, servers included, gets a metrics region.
    let personality = kind & 0xff
    if personality != 1 && personality != 4 {
        let owner = !name.isEmpty ? String(decoding: name, as: UTF8.self)
            : personality == 2 ? "supervisor" : personality == 3 ? "vfs" : personality == 5 ? "network" : "driver"
        app.regions.append(metricsRegion(owner: owner))
    }
    func put<T: FixedWidthInteger>(_ value: T) {
        withUnsafeBytes(of: value.littleEndian) { ram.advanced(by: cursor).copyMemory(from: $0.baseAddress!, byteCount: $0.count) }
        cursor += MemoryLayout<T>.size
    }
    // A native region may explicitly store zeros in its unused tail.
    // Use that space to align the next ELF segment after its header. The
    // RAM reservation is already zeroed. No padding outside records and
    // no change to the catalog reader. If it cannot fit, copy as usual.
    let payload: String? = bundled ? (personality == 2 ? "linux.bin" : personality == 3 ? "files.nano" : personality == 5 ? "network.nano" : nil) : nil
    var size = 12 + name.count
    var lengths = [Int]()
    for (i, region) in app.regions.enumerated() {
        var length = region.bytes.count
        size += 20 + length
        if payload != nil && region.flags != 8 && i + 1 < app.regions.count &&
           app.regions[i + 1].bytes.count >= pageSize {
            let padding = (pageSize - (cursor + size + 20) % pageSize) % pageSize
            if padding <= region.pages * pageSize - length {
                length += padding
                size += padding
            }
        }
        lengths.append(length)
    }
    // Leave the first process room for its pages, stack, tables, and bookkeeping.
    let firstProcess = cursor == catalogOffset + 8 ? (app.pages + 16) * pageSize : 0
    guard name.count <= UInt32.max, size + firstProcess <= ramSize - pageSize - cursor else { fail("app catalog exceeds RAM") }
    put(UInt32(name.count))
    put(UInt32(app.regions.count))
    put(kind)
    installBytes(name, at: ram.advanced(by: cursor))
    cursor += name.count
    for (region, length) in zip(app.regions, lengths) {
        put(region.address)
        put(UInt32(region.pages))
        put(region.flags)
        put(UInt32(length))
        installBytes(region.bytes, at: ram.advanced(by: cursor), payload: region.bytes.count >= pageSize ? payload : nil)
        cursor += length
    }
}
ram.storeBytes(of: UInt64(cursor - catalogOffset).littleEndian, toByteOffset: catalogOffset, as: UInt64.self)
traceBoot("creating VM")
check(hv_vm_create(nil), "create VM")
traceBoot("mapping RAM")
check(hv_vm_map(ram, ramBase, ramSize, UInt64(HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC)), "map RAM")
mapMetrics()
let capacityText = ProcessInfo.processInfo.environment["NANO_CAPACITY_FD"]
traceBoot("creating interrupt controller")
createInterruptController(capacity: capacityText != nil)
var cpu: hv_vcpu_t = 0
var report: UnsafeMutablePointer<hv_vcpu_exit_t>?
traceBoot("creating boot CPU")
check(hv_vcpu_create(&cpu, &report, nil), "create CPU")
// The GIC finds a vCPU's redistributor by the affinity in MPIDR_EL1, which
// starts out zero; bit 31 is RES1.
check(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_MPIDR_EL1, 0x8000_0000), "set CPU affinity")
check(hv_vcpu_set_reg(cpu, HV_REG_X0, UInt64(cpuCount)), "set CPU count")
passRedistributor(cpu, 0)
check(hv_vcpu_set_reg(cpu, HV_REG_PC, ramBase), "set entry")
check(hv_vcpu_set_reg(cpu, HV_REG_CPSR, 0x3c5), "enter EL1h with interrupts masked")
var initialVtimerOffset: UInt64 = 0
check(hv_vcpu_get_vtimer_offset(cpu, &initialVtimerOffset), "read initial virtual timer offset")
var initialTimebase = mach_timebase_info_data_t()
mach_timebase_info(&initialTimebase)
let initialMach = mach_absolute_time()
let initialMonoFull = initialMach.multipliedFullWidth(by: UInt64(initialTimebase.numer))
let initialMonoNs = UInt64(initialTimebase.denom).dividingFullWidth(initialMonoFull).quotient
var initialWall = timespec()
clock_gettime(CLOCK_REALTIME, &initialWall)
let initialWallNs = UInt64(initialWall.tv_sec) * 1_000_000_000 + UInt64(initialWall.tv_nsec)

@Sendable
func readRegister(_ vcpu: hv_vcpu_t, _ register: hv_reg_t) -> UInt64 {
    var value: UInt64 = 0
    check(hv_vcpu_get_reg(vcpu, register, &value), "read register")
    return value
}

// Per-vCPU wake condition for host-side WFI waits. Coalesces multiple signals
// so an idle vCPU wakes immediately on SPIs or cross-CPU SGIs without losing
// wakeups or accumulating stale counts.
final class VcpuWake: @unchecked Sendable {
    private let cond = NSCondition()
    private var pending = false

    func signal() {
        cond.lock()
        pending = true
        cond.signal()
        cond.unlock()
    }

    func wait(untilUptimeNs deadlineNs: UInt64?) {
        cond.lock()
        defer { cond.unlock() }
        if pending {
            pending = false
            return
        }
        guard let deadlineNs else {
            while !pending { cond.wait() }
            pending = false
            return
        }
        let nowNs = DispatchTime.now().uptimeNanoseconds
        if deadlineNs > nowNs {
            let delta = Double(deadlineNs - nowNs) / 1e9
            _ = cond.wait(until: Date(timeIntervalSinceNow: min(delta, 10.0)))
        }
        pending = false
    }
}

let wakes = (0..<cpuCount).map { _ in VcpuWake() }
let mmioLock = NSLock()

// Optional connected datagram socket inherited from the host application.
// One datagram is an 8-byte little-endian guest PID followed by its payload.
let port = guestFiles ? DriverPort(bulk: false) : nil
let externalFD: Int32? = ProcessInfo.processInfo.environment["NANO_MESSAGE_FD"].map { text in
    guard let fd = Int32(text), fd >= 0 else { fail("invalid NANO_MESSAGE_FD") }
    var kind: Int32 = 0
    var size = socklen_t(MemoryLayout.size(ofValue: kind))
    guard getsockopt(fd, SOL_SOCKET, SO_TYPE, &kind, &size) == 0, kind == SOCK_DGRAM else {
        fail("NANO_MESSAGE_FD must name a datagram socket")
    }
    return fd
}
if port != nil && externalFD != nil { fail("filesystem worker requires the host message port") }
let messageFD = port?.runner ?? externalFD
if let capacityText, let messageFD, Int32(capacityText) == messageFD {
    fail("capacity and message sockets must differ")
}
let maxPacket = 8 + 256
var incoming = [UInt8](repeating: 0, count: maxPacket + 1)
var incomingCount = 0

signal(SIGPIPE, SIG_IGN)
watchProfileSignal(ram: ram) { [bootCPU = cpu] in
    // Only the thread running a vCPU can inspect its registers. Request an
    // exit from the signal queue and let the owner take the snapshot below.
    if traceBundle || helloWatch != nil {
        helloWatch?.observe(ram: ram)
        var target = bootCPU
        if traceBundle { fputs("nano: requesting CPU 0 sample\n", stderr) }
        let result = hv_vcpus_exit(&target, 1)
        if result != HV_SUCCESS { fputs("nano: sample request failed (\(result))\n", stderr) }
    }
}
helloWatch?.ready()
// A Linux reply or host datagram raises the runner's interrupt line at once,
// and the kernel polls for them only then. The line stays up until a poll
// finds nothing left.
let wake = wakes[0]
let hostMemory = linuxApps.isEmpty ? nil : HostMemory()
if let hostMemory, !hostLinuxService { writeEL0Window(hostMemory.at(sharedMemoryBase), el0Apps,
                                                      wallNs: initialWallNs, counter: initialMach &- initialVtimerOffset, cpus: cpuCount) }
hostMemory?.mapIntoVM()
let linuxService = linuxApps.isEmpty || !hostLinuxService ? nil : LinuxService(
    ram: ramFD, memory: hostMemory!, port: port, guestFiles: guestFiles, apps: linuxApps, mounts: mounts, interactive: interactive,
    timerOffset: initialVtimerOffset, realtimeOffsetNs: initialWallNs &- initialMonoNs)
for target in directoryPolicies.keys where exports.filter({ $0.op == "mount" && $0.target == target }).count != 1 {
    fail("directory policy requires one matching host export")
}
let directories = exports.isEmpty ? nil : DirectoryDevice(exports, directoryPolicies, directoryEvents)
let runnerLines = RunnerLines()
let capacityPort = CapacityPort(capacityText, cpus: cpuCount, wake: wake,
                                sample: ram.advanced(by: 0xF_0000)) // __capacity at 0x400F0000
check(hv_vcpu_set_reg(cpu, HV_REG_X3, capacityPort == nil ? 0 : 1), "set CPU control")
let block = blockSpec.map { spec in
    BlockDevice(spec) { asserted in
        runnerLines.setDevice(asserted)
        if asserted { wake.signal() }
    }
}
for nf in nanofsImages {
    if nanofsDurable && nf === nanofsImage && nf.hasAutoCheckpointFlag { fail("disable automatic checkpoints before durable use") }
    if nanofsCow { nf.enableCowFlag() }
    if nanofsAutoCkpt || nf.hasAutoCheckpointFlag {
        nf.takeCheckpoint(trigger: 1, label: nanofsCkptLabel ?? "vm-start")
    }
    nf.map()
    if nanofsPrefetch { nf.prefetch() }
    nf.startEvents { asserted in
        runnerLines.setDevice(asserted)
        if asserted { wake.signal() }
    }
}
// The end of a VM. Its disk gets what the guest has written to it.
@Sendable
func stop(_ status: Int32) -> Never {
    mmioLock.lock()
    if profilePath != nil { writeProfile(ram: ram) }
    writeMetrics(ram: ram)
    for nf in nanofsImages where nanofsAutoCkpt || nf.hasAutoCheckpointFlag {
        nf.takeCheckpoint(trigger: 2, label: "exit=\(status)")
    }
    block?.drain()
    linuxService?.stop()
    restoreTerminal()
    if status == 0, directories?.commitBranches() == false { exit(1) }
    exit(status)
}
service?.start(interrupt: { asserted in
    runnerLines.setService(asserted)
    if asserted { wake.signal() }
}, gone: {
    // It started the VM and waits for it. Without it nobody would, the guest
    // has no way out, and an audit would end before the VM did.
    FileHandle.standardError.write(Data("nano: the HTTP provider is gone\n".utf8))
    stop(1)
})
if let linuxService { runnerLines.replies = { linuxService.hasReplies } }
linuxService?.onReply = {
    runnerLines.refresh()
    wake.signal()  // Ends an idle wait early.
}
let messageSource = messageFD.map { fd in
    let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: .global(qos: .userInitiated))
    source.setEventHandler { runnerLines.messagesArrived(source); wake.signal() }
    source.activate()
    return source
}
let consolePage = !hostLinuxService && interactive ? hostMemory?.at(sharedMemoryBase).advanced(by: pageSize) : nil
if let consolePage { startConsole(consolePage) }

@Sendable
func traceCPU(_ index: Int, _ vcpu: hv_vcpu_t) {
    func hex(_ n: UInt64) -> String { "0x" + String(n, radix: 16) }
    func system(_ reg: hv_sys_reg_t) -> String {
        var value: UInt64 = 0
        return hv_vcpu_get_sys_reg(vcpu, reg, &value) == HV_SUCCESS ? hex(value) : "unavailable"
    }
    let address = readRegister(vcpu, HV_REG_PC)
    helloWatch?.sampled(pc: address, kernelBase: ramBase, kernelBytes: image.count)
    guard traceBundle else { return }
    let pc = hex(address)
    let pstate = hex(readRegister(vcpu, HV_REG_CPSR))
    var offset: UInt64 = 0
    let counter = hv_vcpu_get_vtimer_offset(vcpu, &offset) == HV_SUCCESS
        ? hex(mach_absolute_time() &- offset) : "unavailable"
    fputs("nano: CPU \(index) sample pc=\(pc) pstate=\(pstate) " +
              "elr=\(system(HV_SYS_REG_ELR_EL1)) esr=\(system(HV_SYS_REG_ESR_EL1)) " +
              "far=\(system(HV_SYS_REG_FAR_EL1)) sctlr=\(system(HV_SYS_REG_SCTLR_EL1)) " +
              "mpidr=\(system(HV_SYS_REG_MPIDR_EL1)) " +
              "timer_ctl=\(system(HV_SYS_REG_CNTV_CTL_EL0)) " +
              "timer_deadline=\(system(HV_SYS_REG_CNTV_CVAL_EL0)) host_ticks_minus_offset=\(counter)\n", stderr)
}

func runVcpu(_ cpuIndex: Int, _ vcpu: hv_vcpu_t, _ vreport: UnsafeMutablePointer<hv_vcpu_exit_t>) -> Never {
    registerMetricsThread(cpuIndex)
    let myWake = wakes[cpuIndex]
    var firstExit = traceBundle || helloWatch != nil
    traceBoot("entering CPU \(cpuIndex)")
    while true {
        check(hv_vcpu_run(vcpu), "run CPU")
        let event = vreport.pointee
        if event.reason == HV_EXIT_REASON_CANCELED {
            if traceBundle || helloWatch != nil { traceCPU(cpuIndex, vcpu) }
            mmioLock.lock(); runnerMetrics.exitCanceled.pointee += 1; mmioLock.unlock()
            continue
        }
        if firstExit {
            firstExit = false
            traceBoot("CPU \(cpuIndex) first exit reason=\(event.reason.rawValue) pc=0x\(String(readRegister(vcpu, HV_REG_PC), radix: 16))")
            if traceBundle {
                var control: UInt64 = 0
                if hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_SCTLR_EL1, &control) == HV_SUCCESS {
                    fputs("nano: CPU \(cpuIndex) sctlr=0x\(String(control, radix: 16))\n", stderr)
                }
            }
        }
        guard event.reason != HV_EXIT_REASON_VTIMER_ACTIVATED else { fail("virtual timer exit despite the GIC") }
        guard event.reason == HV_EXIT_REASON_EXCEPTION else { fail("unexpected VM exit: \(event.reason)") }
        let fault = event.exception
        let esr = fault.syndrome
        if esr >> 26 == 1 { // Trapped WFI/WFE hint.
            mmioLock.lock(); runnerMetrics.exitWait.pointee += 1; mmioLock.unlock()
            let kernelIdle = readRegister(vcpu, HV_REG_CPSR) & 15 == 5 && esr & 1 == 0
            if kernelIdle && (cpuIndex != 0 || !runnerLines.raised) {
                // CNTVCT = mach_absolute_time() - the vCPU's virtual timer offset.
                var control: UInt64 = 0
                check(hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_CNTV_CTL_EL0, &control), "read idle timer control")
                if control & 1 == 0 {
                    myWake.wait(untilUptimeNs: nil)
                } else {
                    var deadline: UInt64 = 0
                    var offset: UInt64 = 0
                    check(hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_CNTV_CVAL_EL0, &deadline), "read idle timer deadline")
                    check(hv_vcpu_get_vtimer_offset(vcpu, &offset), "read virtual timer offset")
                    // DispatchTime counts mach_absolute_time in nanoseconds.
                    var timebase = mach_timebase_info_data_t()
                    mach_timebase_info(&timebase)
                    let ticks = (deadline &+ offset).multipliedFullWidth(by: UInt64(timebase.numer))
                    let nanoseconds = UInt64(timebase.denom).dividingFullWidth(ticks).quotient
                    myWake.wait(untilUptimeNs: nanoseconds)
                }
            }
            check(hv_vcpu_set_reg(vcpu, HV_REG_PC, readRegister(vcpu, HV_REG_PC) + 4), "resume after wait hint")
            continue
        }
        if let directories, fault.physical_address == BlockDevice.base + 8,
           esr >> 26 == 0x24, esr & (1 << 24) != 0, esr & (1 << 6) != 0, (esr >> 22) & 3 == 2 {
            directories.serve()
            check(hv_vcpu_set_reg(vcpu, HV_REG_PC, readRegister(vcpu, HV_REG_PC) + 4), "resume directory request")
            continue
        }
        if let nf = nanofsImage, (nf.isShared || nanofsDurable), esr >> 26 == 0x24, esr & (1 << 24) != 0,
           (BlockDevice.base..<BlockDevice.base + UInt64(pageSize)).contains(fault.physical_address) {
            mmioLock.lock()
            if esr & (1 << 6) != 0 {
                if fault.physical_address == BlockDevice.base + 4 {
                    nf.ackEvents()
                } else {
                    nf.rpcDoorbell()
                }
            }
            runnerMetrics.exitDevice.pointee += 1
            mmioLock.unlock()
            check(hv_vcpu_set_reg(vcpu, HV_REG_PC, readRegister(vcpu, HV_REG_PC) + 4), "resume after nanofs rpc")
            continue
        }
        if let block, esr >> 26 == 0x24, esr & (1 << 24) != 0,
           (BlockDevice.base..<BlockDevice.base + UInt64(pageSize)).contains(fault.physical_address) {
            mmioLock.lock()
            let offset = fault.physical_address - BlockDevice.base
            let rt = UInt32((esr >> 16) & 31)
            let reg = hv_reg_t(rawValue: HV_REG_X0.rawValue + rt)
            let word = (esr >> 22) & 3 == 2 && offset % 4 == 0
            if esr & (1 << 6) != 0 {
                if word { block.write(offset, rt == 31 ? 0 : UInt32(truncatingIfNeeded: readRegister(vcpu, reg))) }
            } else if rt != 31 {
                check(hv_vcpu_set_reg(vcpu, reg, word ? UInt64(block.read(offset)) : 0), "read device")
            }
            runnerMetrics.exitDevice.pointee += 1
            mmioLock.unlock()
            check(hv_vcpu_set_reg(vcpu, HV_REG_PC, readRegister(vcpu, HV_REG_PC) + 4), "resume after MMIO")
            continue
        }
        if let service, esr >> 26 == 0x24, esr & (1 << 24) != 0, esr & (1 << 6) != 0,
           (ServiceSlot.base..<ServiceSlot.windowBase).contains(fault.physical_address) {
            mmioLock.lock()
            service.write(fault.physical_address - ServiceSlot.base)
            runnerMetrics.exitDoorbell.pointee += 1
            mmioLock.unlock()
            check(hv_vcpu_set_reg(vcpu, HV_REG_PC, readRegister(vcpu, HV_REG_PC) + 4), "resume after doorbell")
            continue
        }
        if let capacityPort, fault.physical_address == CapacityPort.register,
           esr >> 26 == 0x24, esr & (1 << 24) != 0 {
            mmioLock.lock(); runnerMetrics.exitOther.pointee += 1; mmioLock.unlock()
            capacityPort.access(vcpu, esr)
            check(hv_vcpu_set_reg(vcpu, HV_REG_PC, readRegister(vcpu, HV_REG_PC) + 4), "resume after capacity")
            continue
        }
        // Data abort with a valid instruction syndrome for a write.
        guard esr >> 26 == 0x24, esr & (1 << 24) != 0,
              esr & (1 << 6) != 0 else {
            fail("unexpected exception on vCPU \(cpuIndex) ESR=\(String(esr, radix: 16)) at PC=\(String(readRegister(vcpu, HV_REG_PC), radix: 16)) address=\(String(fault.physical_address, radix: 16))")
        }
        let rt = UInt32((esr >> 16) & 31)
        // Register 31 in a store supplies zero.
        let value = rt == 31 ? 0 : readRegister(vcpu, hv_reg_t(rawValue: HV_REG_X0.rawValue + rt))
        let width = 1 << Int((esr >> 22) & 3)
        if fault.physical_address == 0x7000_0048 && width == 8 {
            let syndrome = readRegister(vcpu, HV_REG_X1)
            let kind: String
            switch syndrome >> 26 {
            case 0x00: kind = "undefined instruction"
            case 0x18: kind = "system instruction trap"
            case 0x21: kind = "instruction abort"
            case 0x22: kind = "PC alignment fault"
            case 0x25: kind = syndrome & 64 == 0 ? "read fault" : "write fault"
            case 0x26: kind = "stack alignment fault"
            case 0x3c: kind = "breakpoint"
            default: kind = "exception"
            }
            let location = value >= ramBase && value - ramBase < UInt64(image.count)
                ? "K-\(String(value - ramBase, radix: 16))" : "PC-\(String(value, radix: 16))"
            fputs("nano: guest kernel \(kind) [\(location)] on CPU \(cpuIndex)\n", stderr)
            if traceBundle {
                let far = readRegister(vcpu, HV_REG_X2), sp = readRegister(vcpu, HV_REG_X3)
                fputs("nano: esr=0x\(String(syndrome, radix: 16)) far=0x\(String(far, radix: 16)) sp=0x\(String(sp, radix: 16))\n", stderr)
            }
            stop(1)
        }
        if fault.physical_address == 0x7000_0034 && width == 4 {
            // SGI idle-wake doorbell: wake each targeted vCPU's host thread.
            let mask = UInt32(truncatingIfNeeded: value)
            mmioLock.lock(); runnerMetrics.exitWake.pointee += 1; mmioLock.unlock()
            for i in 0..<cpuCount where (mask & (1 << i)) != 0 {
                wakes[i].signal()
            }
            check(hv_vcpu_set_reg(vcpu, HV_REG_PC, readRegister(vcpu, HV_REG_PC) + 4), "resume after SGI wake")
            continue
        }
        if fault.physical_address == 0x7000_0001 && width == 1 {
            stop(Int32(value & 0xff))
        }
        mmioLock.lock()
        runnerMetrics.exitOther.pointee += 1
        switch (fault.physical_address, width) {
        case (0x7000_0000, 1):
            var byte = UInt8(value & 0xff)
            guard writeKernelLog(&byte, count: 1) else { fail("write to stdout failed") }
        case (0x7000_0004, 4):
            let count = Int(UInt32(truncatingIfNeeded: value))
            guard count <= logCapacity else { fail("guest log length exceeds buffer") }
            let buffer = ram.advanced(by: logOffset)
            guard writeKernelLog(buffer, count: count) else {
                fail("write to stdout failed")
            }
        case (0x7000_000c, 4):
            let buffer = ram.advanced(by: logOffset)
            var status = UInt64.max
            if let fd = messageFD, value <= 256 {
                let length = 8 + Int(value)
                let sent = send(fd, buffer, length, MSG_DONTWAIT)
                if sent == length { status = 0 }
                else if sent < 0 && [EAGAIN, ENOBUFS, EINTR].contains(errno) { status = 1 }
            }
            buffer.storeBytes(of: status, as: UInt64.self)
        case (0x7000_0010, 4):
            let buffer = ram.advanced(by: logOffset)
            buffer.storeBytes(of: UInt64.max, as: UInt64.self)
            if let fd = messageFD {
                runnerLines.messagesPolled()
                if value == 0 {
                    incomingCount = incoming.withUnsafeMutableBytes {
                        recv(fd, $0.baseAddress!, $0.count, MSG_DONTWAIT)
                    }
                    if incomingCount < 0, let messageSource { runnerLines.messagesDrained(messageSource) }
                }
                if (8...maxPacket).contains(incomingCount) {
                    buffer.storeBytes(of: UInt64(incomingCount - 8), as: UInt64.self)
                    incoming.withUnsafeBytes {
                        buffer.advanced(by: 8).copyMemory(from: $0.baseAddress!, byteCount: incomingCount)
                    }
                }
            }
        case (0x7000_0014, 4):
            linuxService?.submit(ram.advanced(by: logOffset))
        case (0x7000_0018, 4):
            if let linuxService { linuxService.poll(ram.advanced(by: logOffset)) }
            else { ram.advanced(by: logOffset).storeBytes(of: UInt64(0), as: UInt64.self) }
            runnerLines.refresh()
        case (0x7000_001c, 4):
            linuxService?.released(ram.advanced(by: logOffset))
        case (0x7000_0028, 4):
            linuxService?.acknowledge(UInt8(truncatingIfNeeded: value))
        case (0x7000_002c, 4), (0x7000_0038, 4):
            guard let hostMemory else { fail("discard without host memory") }
            hostMemory.discard(Int(UInt32(truncatingIfNeeded: value)), clear: fault.physical_address == 0x7000_0038)
        case (0x7000_003c, 4):
            guard let hostMemory else { fail("retire without host memory") }
            hostMemory.retire(Int(UInt32(truncatingIfNeeded: value)))
        case (0x7000_0030, 4):
            guard let linuxService else { fail("fill without a Linux service") }
            linuxService.stage(UInt32(truncatingIfNeeded: value))
        default:
            fail("unhandled guest write at \(String(fault.physical_address, radix: 16))")
        }
        mmioLock.unlock()
        check(hv_vcpu_set_reg(vcpu, HV_REG_PC, readRegister(vcpu, HV_REG_PC) + 4), "resume after store")
    }
}

for i in 1..<cpuCount {
    let idx = i
    let thread = Thread {
        var secondary: hv_vcpu_t = 0
        var secondaryReport: UnsafeMutablePointer<hv_vcpu_exit_t>?
        check(hv_vcpu_create(&secondary, &secondaryReport, nil), "create secondary CPU \(idx)")
        check(hv_vcpu_set_sys_reg(secondary, HV_SYS_REG_MPIDR_EL1, 0x8000_0000 | UInt64(idx)), "set secondary CPU affinity")
        check(hv_vcpu_set_vtimer_offset(secondary, initialVtimerOffset), "sync secondary virtual timer offset")
        check(hv_vcpu_set_reg(secondary, HV_REG_X0, UInt64(cpuCount)), "set secondary CPU count")
        passRedistributor(secondary, idx)
        check(hv_vcpu_set_reg(secondary, HV_REG_PC, ramBase), "set secondary entry")
        check(hv_vcpu_set_reg(secondary, HV_REG_CPSR, 0x3c5), "enter secondary EL1h")
        runVcpu(idx, secondary, secondaryReport!)
    }
    thread.name = "nano-vcpu-\(idx)"
    thread.start()
}

// Measure the run, excluding host window and device setup.
startMetrics(ram: ram)
runVcpu(0, cpu, report!)
