import Darwin
import Foundation

// The VM thread snapshots every request. Workers never retain guest RAM.
final class LinuxService: @unchecked Sendable {
    private let lock = NSLock()
    private var completed: [(UInt64, Int64)] = []

    func submit(_ page: UnsafeRawPointer, _ count: UInt32) {
        let words = (0..<9).map { page.load(fromByteOffset: $0 * 8, as: UInt64.self) }
        let id = words[0], pid = words[1], number = words[2]
        guard count == UInt32.max || count <= 4096 - 72 else { fail("invalid syscall payload") }
        let data = count == UInt32.max ? nil : Data(bytes: page + 72, count: Int(count))
        DispatchQueue.global().async {
            let result: Int64
            let name: String
            switch number {
            case 64:
                name = "write"
                if words[3] != 1 && words[3] != 2 { result = -9 } // EBADF
                else if let data {
                    let n = data.withUnsafeBytes { Darwin.write(Int32(words[3]), $0.baseAddress, $0.count) }
                    if n >= 0 { result = Int64(n) }
                    else {
                        switch errno {
                        case EINTR: result = -4
                        case EAGAIN: result = -11
                        case EPIPE: result = -32
                        default: result = -5
                        }
                    }
                } else { result = -14 } // EFAULT
            case 93, 94:
                name = number == 93 ? "exit" : "exit_group"
                result = 0
            default:
                name = "unknown"
                result = -38 // ENOSYS
            }
            let args = words[3...8].map(String.init).joined(separator: ",")
            let line = "linux pid=\(pid) req=\(id) \(name)[\(number)](\(args)) -> \(result)\n"
            FileHandle.standardError.write(Data(line.utf8))
            self.lock.lock()
            self.completed.append((id, result))
            self.lock.unlock()
        }
    }

    func poll(_ page: UnsafeMutableRawPointer) {
        lock.lock()
        let reply = completed.popLast()
        lock.unlock()
        page.storeBytes(of: reply?.0 ?? 0, as: UInt64.self)
        page.storeBytes(of: reply?.1 ?? 0, toByteOffset: 8, as: Int64.self)
    }
}
