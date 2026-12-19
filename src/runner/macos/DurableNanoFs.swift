import Darwin
import Foundation

// The public name always refers to a committed generation. Only the private,
// unlinked working clone is writable through the VM mapping. Readers holding
// old descriptors must reopen the path to see a later generation.
final class DurableNanoFs {
    private let path: String
    private let parent: Int32
    private var committed: Int32
    let working: Int32

    init(_ path: String) {
        self.path = path
        let directory = URL(fileURLWithPath: path).deletingLastPathComponent().path
        parent = open(directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        committed = open(path, O_RDWR | O_NOFOLLOW | O_EXLOCK | O_NONBLOCK | O_CLOEXEC)
        var st = stat()
        guard parent >= 0, committed >= 0, fstat(committed, &st) == 0,
              st.st_mode & S_IFMT == S_IFREG, st.st_nlink == 1, st.st_uid == geteuid() else {
            fail("durable NanoFS needs an exclusively owned, single-link regular image")
        }
        let tmp = ".nanofs-" + UUID().uuidString
        guard nano_clone_at(committed, parent, tmp) == 0 else {
            fail("durable NanoFS requires a writable clone-capable directory")
        }
        working = nano_open_clone(parent, tmp)
        guard unlinkat(parent, tmp, 0) == 0, working >= 0 else { fail("open durable working copy") }
    }

    // Called under mmioLock while the sole VFS writer waits for the reply.
    func publish(_ memory: UnsafeMutableRawPointer, _ size: Int) -> Bool {
        let tmp = ".nanofs-" + UUID().uuidString
        guard msync(memory, size, MS_SYNC) == 0, nano_clone_at(working, parent, tmp) == 0 else { return false }
        var renamed = false
        defer { if !renamed { unlinkat(parent, tmp, 0) } }
        let next = nano_open_clone(parent, tmp)
        guard next >= 0 else { return false }
        defer { if !renamed { close(next) } }
        var old = stat(), current = stat()
        guard fcntl(next, F_FULLFSYNC) == 0,
              fstat(committed, &old) == 0, lstat(path, &current) == 0,
              current.st_dev == old.st_dev, current.st_ino == old.st_ino, current.st_nlink == 1,
              renameat(parent, tmp, AT_FDCWD, path) == 0 else { return false }
        renamed = true
        close(committed)
        committed = next
        // A late barrier failure leaves publication uncertain. Report it.
        return fsync(parent) == 0 && fcntl(next, F_FULLFSYNC) == 0
    }

    deinit { close(committed); close(parent) }
}
