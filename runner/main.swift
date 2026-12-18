import Darwin
import Foundation
import Hypervisor

func fail(_ message: String) -> Never {
    restoreTerminal()
    FileHandle.standardError.write(Data(("nano: " + message + "\n").utf8))
    exit(1)
}

func check(_ result: hv_return_t, _ operation: String) {
    if result != HV_SUCCESS { fail("\(operation) failed (\(result))") }
}

let usage = "usage: nano [-it] [--no-linux-service] [--http app=window,events] [--guest-disk image:path[:ro|rw]] [--guest-tmpfs path[:size=N]] [--virtio-blk driver=image[:ro|rw]] [--mount dir:path[:ro|rw] | --image img:path | --overlay dir:path[:ro|rw] | --overlay-image img:path | --tmpfs path[:size=N[K|M|G]][:ro|rw] | --disk image:path[:ro|rw] | --disk-el0 image:path[:ro|rw] | --hole path]... kernel.bin [name=]app [-- arg ... [--]] ..."
var cliArgs = Array(CommandLine.arguments.dropFirst())[...]
var mounts: [MountSpec] = []
var interactive = false
var blockSpec: BlockSpec?
var guestDisk: MountSpec?
var guestTmp: MountSpec?
var nanofsSpec: MountSpec?
var nanofsCoord: String?
var nanofsAutoCkpt = false
var nanofsCkptLabel: String?
var nanofsCow = false
var noLinuxService = false
var service: ServiceSlot?

func takeValue(_ flag: String, _ inline: Substring?) -> String {
    if let inline = inline { return String(inline) }
    guard let next = cliArgs.popFirst() else { fail("missing value for " + flag) }
    return next
}

func parseMount(_ op: String, _ spec: String, alwaysReadOnly: Bool) -> MountSpec {
    let rest: String
    let ro: Bool
    if spec.hasSuffix(":ro") {
        ro = true
        rest = String(spec.dropLast(3))
    } else if spec.hasSuffix(":rw") {
        guard !alwaysReadOnly else { fail("--\(op) is always read-only: " + spec) }
        ro = false
        rest = String(spec.dropLast(3))
    } else {
        ro = alwaysReadOnly
        rest = spec
    }
    guard let colon = rest.lastIndex(of: ":") else {
        fail("invalid --\(op) spec (expected source:target[:ro|rw]): " + spec)
    }
    let source = String(rest[..<colon])
    let target = String(rest[rest.index(after: colon)...])
    guard !source.isEmpty else { fail("missing source in --\(op): " + spec) }
    guard target.hasPrefix("/") else { fail("mount target must start with / in --\(op): " + spec) }
    return MountSpec(op: op, source: source, target: target, readOnly: ro)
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
    if arg == "-it" {
        interactive = true
        continue
    }
    if arg == "--no-linux-service" {
        noLinuxService = true
        continue
    }
    let eq = arg.firstIndex(of: "=")
    let flag = eq.map { String(arg[..<$0]) } ?? arg
    let inline = eq.map { arg[arg.index(after: $0)...] }
    switch flag {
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
    case "--guest-disk":
        guard blockSpec == nil else { fail("only one device slot") }
        let mount = parseMount("guest-disk", takeValue(flag, inline), alwaysReadOnly: false)
        guestDisk = mount
        blockSpec = BlockSpec(driver: "", path: mount.source, readOnly: mount.readOnly)
    case "--guest-tmpfs":
        guard guestTmp == nil else { fail("only one guest tmpfs") }
        guestTmp = parseTmpfs(takeValue(flag, inline))
    case "--nanofs":
        guard nanofsSpec == nil else { fail("only one nanofs mount") }
        nanofsSpec = parseMount("nanofs", takeValue(flag, inline), alwaysReadOnly: false)
    case "--nanofs-shared":
        guard nanofsSpec == nil else { fail("only one nanofs mount") }
        guard blockSpec == nil else { fail("only one device slot") }
        let raw = takeValue(flag, inline)
        let parts = raw.split(separator: ":", maxSplits: 2, omittingEmptySubsequences: false)
        guard parts.count == 3, !parts[0].isEmpty, parts[1].hasPrefix("/"), !parts[2].isEmpty else {
            fail("--nanofs-shared expects IMAGE:TARGET:SOCKET")
        }
        nanofsSpec = MountSpec(op: "nanofs", source: String(parts[0]), target: String(parts[1]), readOnly: false)
        nanofsCoord = String(parts[2])
    case "--nanofs-checkpoint":
        nanofsAutoCkpt = true
        if let inline { nanofsCkptLabel = String(inline) }
    case "--nanofs-cow":
        nanofsCow = true
    case "--disk-el0":
        guard blockSpec == nil else { fail("only one device slot") }
        let mount = parseMount("disk-el0", takeValue(flag, inline), alwaysReadOnly: false)
        mounts.append(mount)
        blockSpec = BlockSpec(driver: "", path: mount.source, readOnly: mount.readOnly)
    case "--disk":
        mounts.append(parseMount("disk", takeValue(flag, inline), alwaysReadOnly: false))
    case "--hole":
        let target = takeValue(flag, inline)
        guard target.hasPrefix("/") else { fail("--hole target must be an absolute guest path: " + target) }
        mounts.append(MountSpec(op: "hole", source: "", target: target, readOnly: false))
    default:
        fail("unknown option: " + flag)
    }
}

guard let kernelPath = cliArgs.popFirst(), !cliArgs.isEmpty else { fail(usage) }
if interactive { enableInteractiveTerminal() }
let image = try Data(contentsOf: URL(fileURLWithPath: kernelPath))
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
image.copyBytes(to: ram.assumingMemoryBound(to: UInt8.self), count: image.count)
sys_icache_invalidate(ram, image.count)

var initialLinux = false
var linuxApps: [LinuxApp] = []
// With --no-linux-service, the catalog name address of each Linux app, which
// the EL0 server receives with the app's first check.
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
        while let word = rest.first, word != "--" { extra.append(word); rest.removeFirst() }
        if rest.first == "--" { rest.removeFirst() }
    }
    specs.append((argument, extra))
}
for (argument, extra) in specs {
    let parts = argument.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
    let rawPath = String(parts.last!)
    let url = URL(fileURLWithPath: rawPath)
    let label = parts.count == 2 ? String(parts[0]) : url.deletingPathExtension().lastPathComponent
    let name = Data(label.utf8)
    guard !name.isEmpty, names.insert(name).inserted else { fail("empty or duplicate app name in " + argument) }
    // With guest mounts, or without the service but with a guest volume at
    // /, an absolute path names a file in the guest.
    let guestRoot = noLinuxService && (guestDisk?.target == "/" || guestTmp?.target == "/" || nanofsSpec?.target == "/")
    let guestPath = (!mounts.isEmpty || guestRoot) && rawPath.hasPrefix("/")
    let app: App
    if guestPath {
        app = App(linux: true, regions: [])
        linuxApps.append(LinuxApp(name: label, path: rawPath, arguments: [label] + extra, guest: true))
    } else {
        let file = try Data(contentsOf: url, options: .mappedIfSafe)
        app = url.pathExtension == "nano" ? nativeELF(file) : loadApp(file)
        guard app.linux || extra.isEmpty else { fail("arguments are only for Linux apps: " + argument) }
        if app.linux { linuxApps.append(LinuxApp(name: label, path: url.path, arguments: [label] + extra)) }
    }
    if names.count == 1 { initialLinux = app.linux }
    let driver = label == blockSpec?.driver
    if driver && app.linux { fail("device requires a native driver") }
    if app.linux && noLinuxService {
        el0Apps.append((ramBase + UInt64(cursor + 12), linuxApps.last!))
    }
    if let service, label == service.owner {
        guard !app.linux || noLinuxService else { fail("a Linux owner of the HTTP service needs --no-linux-service") }
        let grant = withUnsafeBytes(of: ServiceSlot.windowBase.littleEndian) { Data($0) }
        let window = Region(address: ServiceSlot.windowBase, pages: service.pages, flags: 8, bytes: grant)
        appendImage(name, App(linux: false, regions: app.regions + [window]), kind: (driver ? 0x300 : 0x200) | (app.linux ? 4 : 0))
        continue
    }
    appendImage(name, app, kind: driver ? 0x100 : (app.linux ? (noLinuxService ? 4 : 1) : 0))
}
if let service, !names.contains(Data(service.owner.utf8)) { fail("unknown HTTP service owner") }
// Without the service only the guest VFS's own volumes exist: host
// directories, images and the older Python mounts all need Python.
if noLinuxService && (!mounts.isEmpty || (blockSpec != nil && guestDisk == nil)) {
    fail("--no-linux-service supports only --guest-disk and --guest-tmpfs")
}
// The host service keeps its own root; only the EL0 server can stand on a guest one.
if !noLinuxService && (guestDisk?.target == "/" || guestTmp?.target == "/") {
    fail("a guest volume at / requires --no-linux-service")
}

// A VM that stopped short leaves its disk's last changes to be replayed, which
// needs writing. Read-only, the volume would not mount, and its files would
// seem to be missing. diskfs/image.h: a magic, then the database's, WAL's and
// journal's lengths.
if let guestDisk, guestDisk.readOnly, let image = FileHandle(forReadingAtPath: guestDisk.source),
   let header = try? image.read(upToCount: 32), header.count == 32, header.prefix(8) == Data("NANODSK1".utf8),
   header[16..<32].contains(where: { $0 != 0 }) {
    fail("\(guestDisk.source) has changes to replay: mount it read-write once first")
}

let privateDriver = blockSpec?.driver == "" && guestDisk == nil
if privateDriver && (guestDisk != nil || guestTmp != nil) { fail("choose one filesystem worker") }
// The guest VFS owns descriptors, mounts and namespaces for Linux apps.
// The older private --disk-el0 worker keeps them in Python.
let guestFiles = guestDisk != nil || guestTmp != nil || nanofsSpec != nil || (initialLinux && !privateDriver)
if privateDriver {
    guard initialLinux else { fail("--disk-el0 needs a Linux initial application") }
    let directory = URL(fileURLWithPath: CommandLine.arguments[0]).deletingLastPathComponent()
    guard let worker = try? Data(contentsOf: directory.appendingPathComponent("disk-el0/disk.nano")) else {
        fail("run ./diskfs/build before using --disk-el0")
    }
    appendImage(Data(), nativeELF(worker), kind: 0x100)
} else if guestDisk == nil, let blockSpec, !names.contains(Data(blockSpec.driver.utf8)) { fail("unknown block driver") }

let nanofsImage = nanofsSpec.map { NanoFsImage($0, coordSocket: nanofsCoord) }
if guestFiles {
    guard initialLinux else { fail("guest mounts require a Linux initial application") }
    let nf = nanofsSpec.flatMap { spec in nanofsImage.map { (spec, $0.size, $0.isShared) } }
    let needsDevice = guestDisk != nil || nanofsCoord != nil
    appendImage(Data(), fileServer(disk: guestDisk, tmp: guestTmp, nanofs: nf, other: mounts),
                kind: needsDevice ? 0x103 : 3)
}

// Anonymous records are private to kernel endpoints. They cannot be
// selected by a native app's launch-by-name calls.
if !linuxApps.isEmpty {
    let directory = URL(fileURLWithPath: CommandLine.arguments[0]).deletingLastPathComponent()
    let server = try Data(contentsOf: directory.appendingPathComponent("linux.bin"))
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
    if noLinuxService {
        // The server's part of the host window, starting with the apps'
        // table and files (runner/LinuxEL0.swift).
        let grant = withUnsafeBytes(of: sharedMemoryBase.littleEndian) { Data($0) }
        regions.append(Region(address: el0WindowAddress, pages: el0WindowPages, flags: 8, bytes: grant))
    }
    appendImage(Data(), App(linux: false, regions: regions), kind: 2)
}

func appendImage(_ name: Data, _ app: App, kind: UInt32) {
    var app = app
    // Every native program, servers included, gets a metrics region.
    let personality = kind & 0xff
    if personality != 1 && personality != 4 {
        let owner = !name.isEmpty ? String(decoding: name, as: UTF8.self)
            : personality == 2 ? "supervisor" : personality == 3 ? "vfs" : "driver"
        app.regions.append(metricsRegion(owner: owner))
    }
    func put<T: FixedWidthInteger>(_ value: T) {
        withUnsafeBytes(of: value.littleEndian) { ram.advanced(by: cursor).copyMemory(from: $0.baseAddress!, byteCount: $0.count) }
        cursor += MemoryLayout<T>.size
    }
    func put(_ bytes: Data) {
        bytes.copyBytes(to: ram.advanced(by: cursor).assumingMemoryBound(to: UInt8.self), count: bytes.count)
        cursor += bytes.count
    }
    let size = 12 + name.count + app.regions.reduce(0) { $0 + 20 + $1.bytes.count }
    // Leave the first process room for its pages, stack, tables, and bookkeeping.
    let firstProcess = cursor == catalogOffset + 8 ? (app.pages + 16) * pageSize : 0
    guard name.count <= UInt32.max, size + firstProcess <= ramSize - pageSize - cursor else { fail("app catalog exceeds RAM") }
    put(UInt32(name.count))
    put(UInt32(app.regions.count))
    put(kind)
    put(name)
    for region in app.regions {
        put(region.address)
        put(UInt32(region.pages))
        put(region.flags)
        put(UInt32(region.bytes.count))
        put(region.bytes)
    }
}
ram.storeBytes(of: UInt64(cursor - catalogOffset).littleEndian, toByteOffset: catalogOffset, as: UInt64.self)
check(hv_vm_create(nil), "create VM")
check(hv_vm_map(ram, ramBase, ramSize, UInt64(HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC)), "map RAM")
mapMetrics()
createInterruptController()
var cpu: hv_vcpu_t = 0
var report: UnsafeMutablePointer<hv_vcpu_exit_t>?
check(hv_vcpu_create(&cpu, &report, nil), "create CPU")
// The GIC finds a vCPU's redistributor by the affinity in MPIDR_EL1, which
// starts out zero; bit 31 is RES1.
check(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_MPIDR_EL1, 0x8000_0000), "set CPU affinity")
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

func readRegister(_ register: hv_reg_t) -> UInt64 {
    var value: UInt64 = 0
    check(hv_vcpu_get_reg(cpu, register, &value), "read register")
    return value
}

// Optional connected datagram socket inherited from the host application.
// One datagram is an 8-byte little-endian guest PID followed by its payload.
let port = privateDriver || guestFiles ? DriverPort(bulk: privateDriver) : nil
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
let maxPacket = 8 + 256
var incoming = [UInt8](repeating: 0, count: maxPacket + 1)
var incomingCount = 0

signal(SIGPIPE, SIG_IGN)
watchProfileSignal(ram: ram)
startMetrics(ram: ram)
// A Linux reply or host datagram raises the runner's interrupt line at once,
// and the kernel polls for them only then. The line stays up until a poll
// finds nothing left.
let wake = DispatchSemaphore(value: 0)
let hostMemory = linuxApps.isEmpty ? nil : HostMemory()
if let hostMemory, noLinuxService { writeEL0Window(hostMemory.at(sharedMemoryBase), el0Apps,
                                                     wallNs: initialWallNs, counter: initialMach &- initialVtimerOffset) }
let linuxService = linuxApps.isEmpty || noLinuxService ? nil : LinuxService(
    ram: ramFD, memory: hostMemory!, port: port, guestFiles: guestFiles, apps: linuxApps, mounts: mounts, interactive: interactive,
    timerOffset: initialVtimerOffset, realtimeOffsetNs: initialWallNs &- initialMonoNs)
let runnerLines = RunnerLines()
let block = blockSpec.map { spec in
    BlockDevice(spec) { asserted in
        runnerLines.setDevice(asserted)
        if asserted { wake.signal() }
    }
}
if let nf = nanofsImage {
    if nanofsCow { nf.enableCowFlag() }
    if nanofsAutoCkpt || nf.hasAutoCheckpointFlag {
        nf.takeCheckpoint(trigger: 1, label: nanofsCkptLabel ?? "vm-start")
    }
    nf.map()
    nf.startEvents { asserted in
        runnerLines.setDevice(asserted)
        if asserted { wake.signal() }
    }
}
// The end of a VM. Its disk gets what the guest has written to it.
func stop(_ status: Int32) -> Never {
    if profilePath != nil { writeProfile(ram: ram) }
    writeMetrics(ram: ram)
    if let nf = nanofsImage, nanofsAutoCkpt || nf.hasAutoCheckpointFlag {
        nf.takeCheckpoint(trigger: 2, label: "exit=\(status)")
    }
    block?.drain()
    linuxService?.stop()
    restoreTerminal()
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
let consolePage = noLinuxService && interactive ? hostMemory?.at(sharedMemoryBase).advanced(by: pageSize) : nil
if let consolePage { startConsole(consolePage) }
while true {
    check(hv_vcpu_run(cpu), "run CPU")
    let event = report!.pointee
    if event.reason == HV_EXIT_REASON_CANCELED { runnerMetrics.exitCanceled.pointee += 1; continue }
    guard event.reason != HV_EXIT_REASON_VTIMER_ACTIVATED else { fail("virtual timer exit despite the GIC") }
    guard event.reason == HV_EXIT_REASON_EXCEPTION else { fail("unexpected VM exit: \(event.reason)") }
    let fault = event.exception
    let esr = fault.syndrome
    if esr >> 26 == 1 { // Trapped WFI/WFE hint.
        runnerMetrics.exitWait.pointee += 1
        let kernelIdle = readRegister(HV_REG_CPSR) & 15 == 5 && esr & 1 == 0
        if kernelIdle && !runnerLines.raised {
            // CNTVCT = mach_absolute_time() - the vCPU's virtual timer offset.
            var deadline: UInt64 = 0
            var offset: UInt64 = 0
            check(hv_vcpu_get_sys_reg(cpu, HV_SYS_REG_CNTV_CVAL_EL0, &deadline), "read idle timer deadline")
            check(hv_vcpu_get_vtimer_offset(cpu, &offset), "read virtual timer offset")
            // DispatchTime counts mach_absolute_time in nanoseconds.
            var timebase = mach_timebase_info_data_t()
            mach_timebase_info(&timebase)
            let ticks = (deadline &+ offset).multipliedFullWidth(by: UInt64(timebase.numer))
            let nanoseconds = UInt64(timebase.denom).dividingFullWidth(ticks).quotient
            _ = wake.wait(timeout: DispatchTime(uptimeNanoseconds: nanoseconds))
        }
        check(hv_vcpu_set_reg(cpu, HV_REG_PC, readRegister(HV_REG_PC) + 4), "resume after wait hint")
        continue
    }
    if let nf = nanofsImage, nf.isShared, esr >> 26 == 0x24, esr & (1 << 24) != 0,
       (BlockDevice.base..<BlockDevice.base + UInt64(pageSize)).contains(fault.physical_address) {
        if esr & (1 << 6) != 0 {
            if fault.physical_address == BlockDevice.base + 4 {
                nf.ackEvents()
            } else {
                nf.rpcDoorbell()
            }
        }
        runnerMetrics.exitDevice.pointee += 1
        check(hv_vcpu_set_reg(cpu, HV_REG_PC, readRegister(HV_REG_PC) + 4), "resume after nanofs rpc")
        continue
    }
    if let block, esr >> 26 == 0x24, esr & (1 << 24) != 0,
       (BlockDevice.base..<BlockDevice.base + UInt64(pageSize)).contains(fault.physical_address) {
        let offset = fault.physical_address - BlockDevice.base
        let rt = UInt32((esr >> 16) & 31)
        let reg = hv_reg_t(rawValue: HV_REG_X0.rawValue + rt)
        let word = (esr >> 22) & 3 == 2 && offset % 4 == 0
        if esr & (1 << 6) != 0 {
            if word { block.write(offset, rt == 31 ? 0 : UInt32(truncatingIfNeeded: readRegister(reg))) }
        } else if rt != 31 {
            check(hv_vcpu_set_reg(cpu, reg, word ? UInt64(block.read(offset)) : 0), "read device")
        }
        runnerMetrics.exitDevice.pointee += 1
        check(hv_vcpu_set_reg(cpu, HV_REG_PC, readRegister(HV_REG_PC) + 4), "resume after MMIO")
        continue
    }
    if let service, esr >> 26 == 0x24, esr & (1 << 24) != 0, esr & (1 << 6) != 0,
       (ServiceSlot.base..<ServiceSlot.windowBase).contains(fault.physical_address) {
        service.write(fault.physical_address - ServiceSlot.base)
        runnerMetrics.exitDoorbell.pointee += 1
        check(hv_vcpu_set_reg(cpu, HV_REG_PC, readRegister(HV_REG_PC) + 4), "resume after doorbell")
        continue
    }
    runnerMetrics.exitOther.pointee += 1
    // Data abort with a valid instruction syndrome for a write.
    guard esr >> 26 == 0x24, esr & (1 << 24) != 0,
          esr & (1 << 6) != 0 else {
        fail("unexpected exception ESR=\(String(esr, radix: 16)) at PC=\(String(readRegister(HV_REG_PC), radix: 16)) address=\(String(fault.physical_address, radix: 16))")
    }
    let rt = UInt32((esr >> 16) & 31)
    // Register 31 in a store supplies zero.
    let value = rt == 31 ? 0 : readRegister(hv_reg_t(rawValue: HV_REG_X0.rawValue + rt))
    let width = 1 << Int((esr >> 22) & 3)
    switch (fault.physical_address, width) {
    case (0x7000_0000, 1):
        var byte = UInt8(value & 0xff)
        guard writeKernelLog(&byte, count: 1) else { fail("write to stdout failed") }
    case (0x7000_0001, 1):
        stop(Int32(value & 0xff))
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
    case (0x7000_002c, 4):
        guard let hostMemory else { fail("discard without host memory") }
        hostMemory.discard(Int(UInt32(truncatingIfNeeded: value)))
    case (0x7000_0030, 4):
        guard let linuxService else { fail("fill without a Linux service") }
        linuxService.stage(UInt32(truncatingIfNeeded: value))
    default:
        fail("unhandled guest write at \(String(fault.physical_address, radix: 16))")
    }
    check(hv_vcpu_set_reg(cpu, HV_REG_PC, readRegister(HV_REG_PC) + 4), "resume after store")
}
