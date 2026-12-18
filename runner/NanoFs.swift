import Darwin
import Foundation
import Hypervisor

// Single-file mmap-backed NanoFS image mapped directly into files.nano's
// address space (32 MiB L2 blocks at 0x4_0000_0000..0x8_0000_0000).
// macOS's unified buffer cache backs the file; zero guest RAM cache is used.
final class NanoFsImage {
    static let base: UInt64 = 0x4_0000_0000
    static let maxSize: Int = 16 * 1024 * 1024 * 1024 // 16 GiB
    static let blockSize: Int = 32 * 1024 * 1024     // 32 MiB L2 block

    let fd: Int32
    let size: Int
    let readOnly: Bool
    let memory: UnsafeMutableRawPointer

    init(_ spec: MountSpec) {
        readOnly = spec.readOnly
        fd = open(spec.source, (readOnly ? O_RDONLY : O_RDWR) | O_CLOEXEC)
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
    }

    func map() {
        let flags = UInt64(HV_MEMORY_READ | (readOnly ? 0 : HV_MEMORY_WRITE))
        check(hv_vm_map(memory, Self.base, size, flags), "map nanofs image")
    }

    deinit {
        munmap(memory, size)
        close(fd)
    }
}
