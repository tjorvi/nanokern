import Darwin
import Foundation
import Hypervisor

// Single-file mmap-backed NanoFS image mapped directly into files.nano's
// address space (32 MiB L2 blocks at 0x4_0000_0000..0x8_0000_0000).
// macOS's unified buffer cache backs the file; zero guest RAM cache is used.
//
// In shared mode (--nanofs-shared image:path:socket), the image is mapped
// MAP_SHARED on the host and HV_MEMORY_READ (hardware read-only) in the guest
// so concurrent VMs read live coordinator updates with zero VM exits, while
// mutations go through a 128 KiB RPC window at BlockDevice.base + 258*pageSize
// (doorbell at BlockDevice.base) to nanofs-coord over a Unix stream socket.
final class NanoFsImage {
    static let base: UInt64 = 0x4_0000_0000
    static let maxSize: Int = 16 * 1024 * 1024 * 1024 // 16 GiB
    static let blockSize: Int = 32 * 1024 * 1024     // 32 MiB L2 block
    static let rpcWindowSize: Int = 8 * pageSize     // 128 KiB
    static let maxPayload: Int = 120 * 1024

    let fd: Int32
    let size: Int
    let readOnly: Bool
    let isShared: Bool
    let memory: UnsafeMutableRawPointer
    let coordFd: Int32
    let rpcWindow: UnsafeMutableRawPointer?

    init(_ spec: MountSpec, coordSocket: String? = nil) {
        isShared = coordSocket != nil
        readOnly = !isShared && spec.readOnly
        // Shared mode opens O_RDWR + MAP_SHARED so macOS reflects coordinator
        // writes live, while hv_vm_map enforces HV_MEMORY_READ in the guest.
        let openFlags = (readOnly ? O_RDONLY : O_RDWR) | O_CLOEXEC
        fd = open(spec.source, openFlags)
        var info = stat()
        guard fd >= 0, fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG else {
            fail("nanofs needs an existing regular image file: " + spec.source)
        }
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
            coordFd = s
            let win = mmap(nil, Self.rpcWindowSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0)
            guard let win, win != MAP_FAILED else { fail("mmap nanofs rpc window") }
            rpcWindow = win
        } else {
            coordFd = -1
            rpcWindow = nil
        }
    }

    func map() {
        let flags = UInt64(HV_MEMORY_READ | ((readOnly || isShared) ? 0 : HV_MEMORY_WRITE))
        check(hv_vm_map(memory, Self.base, size, flags), "map nanofs image")
        if let rpcWindow {
            let rpcBase = BlockDevice.base + UInt64(pageSize)
            check(hv_vm_map(rpcWindow, rpcBase, Self.rpcWindowSize, UInt64(HV_MEMORY_READ | HV_MEMORY_WRITE)), "map nanofs rpc window")
        }
    }

    private func writeAll(_ ptr: UnsafeRawPointer, _ count: Int) -> Bool {
        var sent = 0
        while sent < count {
            let n = Darwin.write(coordFd, ptr.advanced(by: sent), count - sent)
            if n <= 0 {
                if n < 0 && errno == EINTR { continue }
                return false
            }
            sent += n
        }
        return true
    }

    private func readAll(_ ptr: UnsafeMutableRawPointer, _ count: Int) -> Bool {
        var got = 0
        while got < count {
            let n = Darwin.read(coordFd, ptr.advanced(by: got), count - got)
            if n <= 0 {
                if n < 0 && errno == EINTR { continue }
                return false
            }
            got += n
        }
        return true
    }

    func rpcDoorbell() {
        guard let rpcWindow, coordFd >= 0 else { return }
        let plenRaw = rpcWindow.load(fromByteOffset: 56, as: Int64.self)
        let plen = max(0, min(Int(plenRaw), Self.maxPayload))
        var reply: Int64 = -5 // EIO
        if writeAll(rpcWindow, 64 + plen) {
            _ = withUnsafeMutableBytes(of: &reply) { buf in
                readAll(buf.baseAddress!, 8)
            }
        }
        rpcWindow.storeBytes(of: reply, toByteOffset: 0, as: Int64.self)
    }

    deinit {
        if let rpcWindow { munmap(rpcWindow, Self.rpcWindowSize) }
        if coordFd >= 0 { close(coordFd) }
        munmap(memory, size)
        close(fd)
    }
}
