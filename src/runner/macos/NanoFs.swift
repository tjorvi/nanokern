import Darwin
import Foundation
import Hypervisor

// Single-file mmap-backed NanoFS image mapped directly into files.nano's
// address space (32 MiB L2 blocks at 0x4_0000_0000..0xc_0000_0000).
// macOS's unified buffer cache backs the file; zero guest RAM cache is used.
//
// In shared mode (--nanofs-shared image:path:socket), the image is mapped
// MAP_SHARED on the host and HV_MEMORY_READ (hardware read-only) in the guest
// so concurrent VMs read live coordinator updates with zero VM exits.
// Mutations go through a 128 KiB shm_open RPC window shared directly with
// nanofs-coord (0 syscalls on hot path; Unix socket used only as sleep bell).
final class NanoFsImage {
    static let base: UInt64 = 0x4_0000_0000
    // The same image, read-only for everyone, where programs map its files.
    static let programs: UInt64 = 0xC_0000_0000
    static let maxSize: Int = 16 * 1024 * 1024 * 1024 // 16 GiB
    static let blockSize: Int = 32 * 1024 * 1024     // 32 MiB L2 block
    static let rpcWindowSize: Int = 8 * pageSize     // 128 KiB
    static let prefetchFaults = 500 // limits::nanofs::PREFETCH_FAULTS
    static let prefetchBytes = 256 << 10 // limits::nanofs::PREFETCH_BYTES
    static let prefetchPages = 2 // limits::nanofs::PREFETCH_PAGES
    static let prefetchShare = 20 // limits::nanofs::PREFETCH_SHARE
    static let prefetchPollMs = 20 // limits::nanofs::PREFETCH_POLL_MS
    static let prefetchIdleMs = 200 // limits::nanofs::PREFETCH_IDLE_MS
    static let shmReqSeqOff: Int = rpcWindowSize - 128
    static let shmRepSeqOff: Int = rpcWindowSize - 120
    static let shmCoordSleepOff: Int = rpcWindowSize - 112
    static let shmRunnerSleepOff: Int = rpcWindowSize - 108

    private let publisher: DurableNanoFs?
    let address: UInt64
    let identity: String
    let fd: Int32
    let size: Int
    let readOnly: Bool
    let isShared: Bool
    let coordSocketPath: String?
    let memory: UnsafeMutableRawPointer
    let coordFd: Int32
    let rpcShmFd: Int32
    let evtReadFd: Int32
    let rpcWindow: UnsafeMutableRawPointer?
    var rpcSeq: UInt64 = 0
    private var evtInterrupt: (@Sendable (Bool) -> Void)?

    init(_ spec: MountSpec, address: UInt64, coordSocket: String? = nil, durable: Bool = false) {
        self.address = address
        isShared = coordSocket != nil
        coordSocketPath = coordSocket
        readOnly = !isShared && spec.readOnly
        let openFlags = (readOnly ? O_RDONLY : O_RDWR) | O_CLOEXEC
        publisher = durable ? DurableNanoFs(spec.source) : nil
        fd = publisher?.working ?? open(spec.source, openFlags)
        var info = stat()
        guard fd >= 0, fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG else {
            fail("nanofs needs an existing regular image file: " + spec.source)
        }
        identity = "\(info.st_dev):\(info.st_ino)"
        size = Int(info.st_size)
        guard size >= Self.blockSize, size <= Self.maxSize, size % Self.blockSize == 0 else {
            fail("nanofs image size must be a 32 MiB multiple up to 16 GiB: " + spec.source)
        }
        let prot: Int32 = PROT_READ | (readOnly ? 0 : PROT_WRITE)
        let mapFlags: Int32 = readOnly ? MAP_PRIVATE : MAP_SHARED
        let mapped = mmap(nil, size, prot, mapFlags, fd, 0)
        guard let mapped, mapped != MAP_FAILED else { fail("mmap nanofs image") }
        memory = mapped

        if let sockPath = coordSocket {
            let s = socket(AF_UNIX, SOCK_STREAM, 0)
            guard s >= 0 else { fail("nanofs-shared socket") }
            var addr = sockaddr_un()
            addr.sun_family = sa_family_t(AF_UNIX)
            let bytes = Array(sockPath.utf8)
            guard bytes.count < MemoryLayout.size(ofValue: addr.sun_path) else {
                fail("nanofs-shared socket path too long: " + sockPath)
            }
            withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
                ptr.withMemoryRebound(to: UInt8.self, capacity: bytes.count + 1) { dst in
                    for (i, b) in bytes.enumerated() { dst[i] = b }
                    dst[bytes.count] = 0
                }
            }
            let rc = withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    connect(s, sa, socklen_t(MemoryLayout<sockaddr_un>.size))
                }
            }
            guard rc == 0 else { fail("connect nanofs-coord failed: " + sockPath) }

            // Create 128 KiB unlinked shared-memory RPC window and send fd via SCM_RIGHTS.
            let shmPath = "/tmp/nanofs-rpc.\(getpid()).\(UInt64.random(in: 0...UInt64.max))"
            let sfd = open(shmPath, O_RDWR | O_CREAT | O_EXCL, 0o600)
            guard sfd >= 0 else { fail("open nanofs rpc shm") }
            unlink(shmPath)
            guard ftruncate(sfd, off_t(Self.rpcWindowSize)) == 0 else { fail("ftruncate nanofs rpc") }
            let win = mmap(nil, Self.rpcWindowSize, PROT_READ | PROT_WRITE, MAP_SHARED, sfd, 0)
            guard let win, win != MAP_FAILED else { fail("mmap nanofs rpc window") }
            memset(win, 0, Self.rpcWindowSize)

            // Create non-blocking event wakeup pipe; send [sfd, evtPipe[1]] via SCM_RIGHTS.
            var evtPipe: [Int32] = [-1, -1]
            guard pipe(&evtPipe) == 0 else { fail("pipe nanofs events") }
            _ = fcntl(evtPipe[1], F_SETFL, O_NONBLOCK)
            var byte: UInt8 = 1
            let ctrlSize = 32
            let ctrl = UnsafeMutableRawPointer.allocate(byteCount: ctrlSize, alignment: 8)
            defer { ctrl.deallocate() }
            memset(ctrl, 0, ctrlSize)
            ctrl.storeBytes(of: UInt32(20), toByteOffset: 0, as: UInt32.self)          // cmsg_len (12 + 8)
            ctrl.storeBytes(of: Int32(SOL_SOCKET), toByteOffset: 4, as: Int32.self)   // cmsg_level
            ctrl.storeBytes(of: Int32(SCM_RIGHTS), toByteOffset: 8, as: Int32.self)   // cmsg_type
            ctrl.storeBytes(of: sfd, toByteOffset: 12, as: Int32.self)
            ctrl.storeBytes(of: evtPipe[1], toByteOffset: 16, as: Int32.self)
            var msg = msghdr()
            withUnsafeMutableBytes(of: &byte) { byteBuf in
                var iov = iovec(iov_base: byteBuf.baseAddress, iov_len: 1)
                withUnsafeMutablePointer(to: &iov) { iovPtr in
                    msg.msg_iov = iovPtr
                    msg.msg_iovlen = 1
                    msg.msg_control = ctrl
                    msg.msg_controllen = socklen_t(20)
                    guard sendmsg(s, &msg, 0) == 1 else { fail("sendmsg nanofs rpc fds") }
                }
            }
            close(evtPipe[1])
            var ack: UInt8 = 0
            guard Darwin.read(s, &ack, 1) == 1, ack == 75 else { fail("nanofs-coord handshake failed") }

            coordFd = s
            rpcShmFd = sfd
            evtReadFd = evtPipe[0]
            rpcWindow = win
        } else {
            coordFd = -1
            rpcShmFd = -1
            evtReadFd = -1
            if durable {
                guard let win = mmap(nil, Self.rpcWindowSize, PROT_READ | PROT_WRITE,
                                     MAP_ANON | MAP_PRIVATE, -1, 0), win != MAP_FAILED else { fail("map flush reply") }
                rpcWindow = win
            } else { rpcWindow = nil }
        }
    }

    func map() {
        let flags = UInt64(HV_MEMORY_READ | ((readOnly || isShared) ? 0 : HV_MEMORY_WRITE))
        check(hv_vm_map(memory, address, size, flags), "map nanofs image")
        // Another VM can change a shared image's files at any time, so there
        // the VFS copies them for programs instead.
        if address == Self.base && !isShared {
            check(hv_vm_map(memory, Self.programs, size, UInt64(HV_MEMORY_READ | HV_MEMORY_EXEC)), "map nanofs programs")
        }
        if let rpcWindow {
            let rpcBase = BlockDevice.base + UInt64(pageSize)
            check(hv_vm_map(rpcWindow, rpcBase, Self.rpcWindowSize, UInt64(HV_MEMORY_READ | HV_MEMORY_WRITE)), "map nanofs rpc window")
        }
    }

    // Reads the rest of a stretch of the image into macOS's cache once the
    // guest has used some of it. macOS stops a vCPU at every page of a
    // mapped file that is not cached, even when it is read in order, and a
    // clone starts with none of its pages there, whatever its original has.
    func prefetch() {
        // The data in use, by the superblock. macOS does not tell the holes
        // of a file that is mapped for writing.
        let superblock = memory + activeSuperblockOffset()
        let stretch = Self.prefetchBytes
        let first = Int(min(superblock.load(fromByteOffset: 48, as: UInt64.self), UInt64(size))) / stretch * stretch
        let blocks = Int(min(superblock.load(fromByteOffset: 64, as: UInt64.self), UInt64(size / 4096)))
        let count = (min(blocks * 4096, size - first)) / stretch
        let thread = Thread { [self] in
            let buffer = UnsafeMutableRawPointer.allocate(byteCount: stretch, alignment: pageSize)
            defer { buffer.deallocate() }
            let pages = stretch / pageSize
            var resident = [CChar](repeating: 0, count: count * pages)
            var done = [Bool](repeating: false, count: count)
            var pause = Self.prefetchPollMs
            var last = 0
            while true {
                usleep(UInt32(pause * 1000))
                var usage = rusage()
                guard getrusage(RUSAGE_SELF, &usage) == 0 else { return }
                if usage.ru_majflt - last < Self.prefetchFaults {
                    pause = min(pause * 2, Self.prefetchIdleMs)
                    continue
                }
                last = usage.ru_majflt
                pause = Self.prefetchPollMs
                if Self.shortOfMemory() { continue }
                let start = clock_gettime_nsec_np(CLOCK_MONOTONIC)
                guard mincore(memory + first, count * stretch, &resident) == 0 else { return }
                for i in 0 ..< count where !done[i] {
                    let used = resident[i * pages ..< (i + 1) * pages].reduce(0) { $0 + Int($1 & 1) }
                    if used < Self.prefetchPages { continue }
                    done[i] = true
                    if used < pages, pread(fd, buffer, stretch, off_t(first + i * stretch)) < 0 { return }
                }
                // Many VMs may be looking at once.
                pause = max(pause, Int(clock_gettime_nsec_np(CLOCK_MONOTONIC) - start) / 1_000_000 * Self.prefetchShare)
            }
        }
        thread.qualityOfService = .userInitiated
        thread.start()
    }

    private static func shortOfMemory() -> Bool {
        var level: Int32 = 1 // Normal. Warning is 2, critical 4.
        var length = MemoryLayout<Int32>.size
        return sysctlbyname("kern.memorystatus_vm_pressure_level", &level, &length, nil, 0) == 0 && level > 2
    }

    func rpcDoorbell() {
        guard let rpcWindow else { return }
        if let publisher {
            let clean = rpcWindow.load(fromByteOffset: 8, as: Int64.self) == 0
            let writebackOK = rpcWindow.load(fromByteOffset: 16, as: Int64.self) == 0
            let ok = writebackOK && publisher.publish(memory, size)
            rpcWindow.storeBytes(of: ok ? Int64(0) : Int64(-5), as: Int64.self)
            if !ok && clean { fail("durable NanoFS exit commit failed") }
            return
        }
        guard coordFd >= 0 else { return }
        rpcSeq &+= 1
        let target = rpcSeq
        let reqPtr = rpcWindow.advanced(by: Self.shmReqSeqOff).assumingMemoryBound(to: UInt64.self)
        let repPtr = rpcWindow.advanced(by: Self.shmRepSeqOff).assumingMemoryBound(to: UInt64.self)
        let coordSleepPtr = rpcWindow.advanced(by: Self.shmCoordSleepOff).assumingMemoryBound(to: UInt32.self)
        let runnerSleepPtr = rpcWindow.advanced(by: Self.shmRunnerSleepOff).assumingMemoryBound(to: UInt32.self)

        OSMemoryBarrier()
        reqPtr.pointee = target
        OSMemoryBarrier()
        if coordSleepPtr.pointee != 0 {
            var b: UInt8 = 1
            _ = send(coordFd, &b, 1, MSG_DONTWAIT)
        }

        // Brief spin catches coordinator reply in ~1 us with 0 syscalls.
        var spins = 0
        while true {
            OSMemoryBarrier()
            if repPtr.pointee == target { break }
            spins += 1
            if spins > 4000 {
                runnerSleepPtr.pointee = 1
                OSMemoryBarrier()
                if repPtr.pointee != target {
                    var wakeBuf: (UInt64, UInt64, UInt64, UInt64) = (0, 0, 0, 0)
                    let n = withUnsafeMutableBytes(of: &wakeBuf) { buf in
                        Darwin.read(coordFd, buf.baseAddress!, buf.count)
                    }
                    runnerSleepPtr.pointee = 0
                    OSMemoryBarrier()
                    if n <= 0 {
                        rpcWindow.storeBytes(of: Int64(-5), toByteOffset: 0, as: Int64.self)
                        return
                    }
                    spins = 0
                } else {
                    runnerSleepPtr.pointee = 0
                    OSMemoryBarrier()
                    break
                }
            }
        }
        OSMemoryBarrier()
    }

    func startEvents(interrupt: @escaping @Sendable (Bool) -> Void) {
        guard isShared, evtReadFd >= 0 else { return }
        evtInterrupt = interrupt
        let fd = evtReadFd
        DispatchQueue.global(qos: .userInteractive).async {
            var buf = [UInt8](repeating: 0, count: 64)
            while Darwin.read(fd, &buf, buf.count) > 0 {
                interrupt(true)
            }
        }
    }

    func ackEvents() {
        evtInterrupt?(false)
    }

    private func activeSuperblockOffset() -> Int {
        let g0 = memory.load(fromByteOffset: 16, as: UInt64.self)
        let g1 = memory.load(fromByteOffset: 4096 + 16, as: UInt64.self)
        let m1 = memory.load(fromByteOffset: 4096, as: UInt64.self)
        let m0 = memory.load(fromByteOffset: 0, as: UInt64.self)
        return (m1 == m0 && g1 > g0) ? 4096 : 0
    }

    var hasAutoCheckpointFlag: Bool {
        let off = activeSuperblockOffset()
        let flags = memory.load(fromByteOffset: off + 12, as: UInt32.self)
        return (flags & 2) != 0
    }

    func enableCowFlag() {
        guard !readOnly, !isShared else { return }
        let off = activeSuperblockOffset()
        let flags = memory.load(fromByteOffset: off + 12, as: UInt32.self)
        memory.storeBytes(of: flags | 1, toByteOffset: off + 12, as: UInt32.self)
    }

    func takeCheckpoint(trigger: UInt16, label: String) {
        guard !readOnly else { return }
        let metaBytes = Array(label.utf8.prefix(86))
        if isShared, let sockPath = coordSocketPath {
            let s = socket(AF_UNIX, SOCK_STREAM, 0)
            guard s >= 0 else { return }
            defer { close(s) }
            var addr = sockaddr_un()
            addr.sun_family = sa_family_t(AF_UNIX)
            let bytes = Array(sockPath.utf8)
            guard bytes.count < MemoryLayout.size(ofValue: addr.sun_path) else { return }
            withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
                ptr.withMemoryRebound(to: UInt8.self, capacity: bytes.count + 1) { dst in
                    for (i, b) in bytes.enumerated() { dst[i] = b }
                    dst[bytes.count] = 0
                }
            }
            let rc = withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    connect(s, sa, socklen_t(MemoryLayout<sockaddr_un>.size))
                }
            }
            guard rc == 0 else { return }
            var pkt = [UInt8]()
            pkt.append(UInt8(ascii: "C"))
            pkt.append(UInt8(trigger & 0xff))
            pkt.append(UInt8((trigger >> 8) & 0xff))
            let mlen = UInt16(metaBytes.count)
            pkt.append(UInt8(mlen & 0xff))
            pkt.append(UInt8((mlen >> 8) & 0xff))
            pkt.append(contentsOf: metaBytes)
            _ = pkt.withUnsafeBytes { buf in Darwin.write(s, buf.baseAddress!, buf.count) }
            var rep: UInt32 = 0
            _ = Darwin.read(s, &rep, 4)
            return
        }
        // Exclusive RW mode: update ping-pong superblock + inline 30-entry checkpoint table directly.
        let oldOff = activeSuperblockOffset()
        let gen = memory.load(fromByteOffset: oldOff + 16, as: UInt64.self) &+ 1
        let newOff = Int(gen & 1) * 4096
        memcpy(memory.advanced(by: newOff), memory.advanced(by: oldOff), 4096)

        let flags = memory.load(fromByteOffset: newOff + 12, as: UInt32.self)
        let nextIno = memory.load(fromByteOffset: newOff + 56, as: UInt64.self)
        let nextPage = memory.load(fromByteOffset: newOff + 64, as: UInt64.self)
        let curId = memory.load(fromByteOffset: newOff + 104, as: UInt32.self)
        let count = min(Int(memory.load(fromByteOffset: newOff + 108, as: UInt32.self)), 30)
        let undoHead = memory.load(fromByteOffset: newOff + 128, as: UInt64.self)
        let newId = (curId &+ 1 == 0) ? 1 : (curId &+ 1)

        var ts = timespec()
        clock_gettime(CLOCK_REALTIME, &ts)
        let nowNs = Int64(ts.tv_sec) * 1_000_000_000 + Int64(ts.tv_nsec)

        let slotIdx: Int
        if count < 30 {
            slotIdx = count
            memory.storeBytes(of: UInt32(count + 1), toByteOffset: newOff + 108, as: UInt32.self)
        } else {
            memmove(memory.advanced(by: newOff + 256), memory.advanced(by: newOff + 256 + 128), 29 * 128)
            slotIdx = 29
        }
        let eOff = newOff + 256 + slotIdx * 128
        memset(memory.advanced(by: eOff), 0, 128)
        memory.storeBytes(of: newId, toByteOffset: eOff + 0, as: UInt32.self)
        memory.storeBytes(of: trigger, toByteOffset: eOff + 4, as: UInt16.self)
        memory.storeBytes(of: UInt16((flags & 1) != 0 ? 1 : 0), toByteOffset: eOff + 6, as: UInt16.self)
        memory.storeBytes(of: nowNs, toByteOffset: eOff + 8, as: Int64.self)
        memory.storeBytes(of: nextIno, toByteOffset: eOff + 16, as: UInt64.self)
        memory.storeBytes(of: nextPage, toByteOffset: eOff + 24, as: UInt64.self)
        memory.storeBytes(of: undoHead, toByteOffset: eOff + 32, as: UInt64.self)
        memory.storeBytes(of: UInt16(metaBytes.count), toByteOffset: eOff + 40, as: UInt16.self)
        if !metaBytes.isEmpty {
            metaBytes.withUnsafeBytes { src in
                _ = memcpy(memory.advanced(by: eOff + 42), src.baseAddress!, metaBytes.count)
            }
        }
        memory.storeBytes(of: newId, toByteOffset: newOff + 104, as: UInt32.self)
        memory.storeBytes(of: nextIno, toByteOffset: newOff + 112, as: UInt64.self)
        memory.storeBytes(of: nextPage, toByteOffset: newOff + 120, as: UInt64.self)
        memory.storeBytes(of: UInt64(0), toByteOffset: newOff + 128, as: UInt64.self)
        memory.storeBytes(of: UInt32(0), toByteOffset: newOff + 136, as: UInt32.self)
        if (flags & 1) != 0 {
            memory.storeBytes(of: UInt64(0), toByteOffset: newOff + 72, as: UInt64.self)
            memory.storeBytes(of: UInt64(0), toByteOffset: newOff + 80, as: UInt64.self)
        }
        OSMemoryBarrier()
        memory.storeBytes(of: gen, toByteOffset: newOff + 16, as: UInt64.self)
        OSMemoryBarrier()
    }

    deinit {
        if let rpcWindow { munmap(rpcWindow, Self.rpcWindowSize) }
        if evtReadFd >= 0 { close(evtReadFd) }
        if rpcShmFd >= 0 { close(rpcShmFd) }
        if coordFd >= 0 { close(coordFd) }
        munmap(memory, size)
        close(fd)
    }
}
