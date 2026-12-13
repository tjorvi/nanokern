"""Run one program under the Python dispatcher inside --no-linux-service.

The Rust supervisor boots this interpreter and continues to handle its
own syscalls. Selected calls from the entire child tree reach this loop.
"""
import ctypes
import errno
import os
import stat
import sys
import time
from types import SimpleNamespace

import main as service


# linux/supervisor/delegate.rs. syscall takes machine words, including
# pointers and negative Linux return values sent back to the child.
_syscall = ctypes.CDLL(None, use_errno=True).syscall
_syscall.restype = ctypes.c_long
TIMER_SIGNAL, SIGNAL_STATE, METADATA = 10, 11, 12
PR_NANO = 0x4e414e4f
BIND, RECEIVE, REPLY, READ, WRITE, BIND_TREE, BIND_ASYNC, BIND_LIFECYCLE, BIND_SERVICE = range(1, 10)
CALL, FORK, EXIT, CANCEL, TIMEOUT, THREAD, THREAD_EXIT, EXEC, INTERRUPT, IO_READY, IO_INTERRUPTED = range(1, 12)


def control(op, pid, *args):
    result = _syscall(167, PR_NANO, op, pid, *(ctypes.c_long(x) for x in args))
    if result == -1:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    return result


class CallMemory:
    """Select a declared argument for calls with multiple buffers.

    Rust selects the child's buffer from the original arguments. Copy
    immediately so handlers can check for faults before changing state.
    """

    def __init__(self, pid):
        self.pid = pid

    def copy(self, op, root, address, buffer):
        sequence, number, args = root
        size = len(buffer)
        if number in (95, 260):
            index = (2 if number == 95 else 1) + (2 if size == 144 else 0)
            if args[index] != address:
                return False
            size |= (index + 1) << 56
        if number in (148, 150):
            size |= (1 + args[:3].index(address)) << 56
        try:
            control(op, self.pid, sequence, ctypes.addressof(buffer), size)
        except OSError as error:
            if error.errno not in (service.EFAULT, service.ESRCH):
                raise
            return False
        return True

    def read(self, root, address, length, partial=False):
        buffer = ctypes.create_string_buffer(length)
        if self.copy(READ, root, address, buffer):
            return buffer.raw
        # The supervisor pads a terminated PR_SET_NAME input. A fault
        # before the terminator leaves no usable prefix.
        return b"" if partial else None

    def write(self, root, address, data):
        return self.copy(WRITE, root, address, ctypes.create_string_buffer(data, len(data)))


class GuestCall(service.Call):
    def __init__(self, pid, sequence, tid, number, args, tgid):
        root = sequence, number, args
        super().__init__(sequence, tid, number, args, root, tgid, 0, 0)
        self.pid = pid

    def reply(self, result):
        if self.done:
            return
        self.done = True
        thread = service.threads.get(self.tid)
        if thread and thread.call is self:
            thread.call = thread.cancel = None
        try:
            extra = getattr(self, "reaped", 0)
            if self.number in (134, 135) and result == 0 and self.args[1]:
                signals = thread.signals
                if self.number == 134:
                    action = ctypes.create_string_buffer(signals.actions[self.args[0]], 32)
                    extra = ctypes.addressof(action)
                else:
                    extra = signals.mask
            control(REPLY, self.pid, self.request, result, extra)
        except OSError as error:
            if self.number in (154, 157):
                # The supervisor checks session membership against processes
                # outside the binding too. Roll back a rejected change.
                target, pgid, sid, ctty = self.before
                target.pgid, target.sid, target.ctty = pgid, sid, ctty
            elif error.errno != errno.ESRCH:
                raise


class GuestTimers:
    """Run sleep callbacks on the dispatcher thread. At most 256 calls
    can be pending, so scan the live timers and drop cancellations eagerly."""

    def __init__(self):
        self.pending = {}

    def add(self, deadline, action):
        self.pending[self.call.request] = (deadline, self.call.tgid, action)

    def schedule(self, timer, deadline):
        # Scan live process timers below. Rearm and deletion leave no
        # stale heap entries, even for distant deadlines.
        pass

    def signal(self, timer, group, info):
        data = ctypes.create_string_buffer(bytes(info[:32]), 32)
        try:
            control(TIMER_SIGNAL, service.memory.pid, group.tgid, timer.tid or 0, ctypes.addressof(data))
        except ProcessLookupError:
            pass  # An exit notice may already be on its way.
        return []

    def next_deadline(self):
        now = time.monotonic_ns()
        for sequence, (deadline, _, action) in list(self.pending.items()):
            if deadline <= now:
                del self.pending[sequence]
                action()
        deadlines = [entry[0] for entry in self.pending.values()]
        for group in service.groups.values():
            for timer in group.timers.values():
                if timer.deadline and timer.deadline <= now:
                    timer.expire(timer.deadline)
                if timer.deadline:
                    deadlines.append(timer.deadline)
        # Zero disables the receive timeout. Saturate very distant sleeps.
        return min(min(deadlines, default=0), (1 << 63) - 1)

    def exited(self, tgid):
        for sequence, (_, owner, _) in list(self.pending.items()):
            if owner == tgid:
                del self.pending[sequence]


def process_exit(group, status):
    # The supervisor already posted SIGCHLD and adopted orphans. An
    # auto-reaped child carries the same sentinel as a failed fork.
    for child in group.children.values():
        child.parent = 1
    parent = service.groups.get(group.parent)
    if parent is None or group.tgid not in parent.children:
        return
    if status == (1 << 64) - 1:
        del parent.children[group.tgid]
    else:
        group.status = service.lifecycle.wait_status(status)
    for waiter in list(parent.waiters):
        result = service.reap(parent, waiter)
        if result is not None:
            parent.waiters.remove(waiter)
            waiter.call.reply(result)


def file_stat(call, group):
    # Read only the immutable inode fields captured for this request.
    # Both path and fd calls use the ordinary service ABI packers.
    fields = (ctypes.c_uint64 * 13)()
    try:
        control(METADATA, call.pid, call.request, ctypes.addressof(fields))
    except ProcessLookupError:
        return -errno.ESRCH
    dev, rdev, page, ino, mode, uid, gid, links, size, atime, mtime, ctime, pages = fields
    info = SimpleNamespace(st_dev=dev, st_rdev=rdev, linux_rdev=True, st_blksize=page,
                           st_ino=ino, st_mode=mode, guest_uid=uid, guest_gid=gid, st_nlink=links,
                           st_size=0 if stat.S_ISCHR(mode) else size, st_blocks=pages * (page // 512),
                           st_atime_ns=atime, st_mtime_ns=mtime, st_ctime_ns=ctime)
    if call.number == 291:
        files = service.linux_files.Calls(call, group.files, ns=group.ns)
        return files.put_statx(info, call.args[4])
    address = call.args[1 if call.number == 80 else 2]
    return 0 if service.memory.write(call.root, address, service.linux_files.pack_stat(info)) else -errno.EFAULT


def dispatch(call):
    group = service.threads[call.tid].group
    if call.number in (79, 80, 291) and call.args[5]:
        return file_stat(call, group)
    if call.number == 166:
        # File creation and mask replacement are serialized by the VFS.
        group.files.umask = call.args[5]
        return service.linux_files.handle(call, group.files, ns=group.ns)
    if call.number == 25:
        flags = call.args[5]
        if call.args[1] == service.linux_files.F_GETFD:
            return flags >> 32
        return (flags & 0xffffffff) & ~0o2001700
    # The VFS passes through only console descriptions here.
    if call.number == 29:
        return -errno.ENOTTY
    if call.number == 62:
        return -errno.ESPIPE
    if call.number == 80:
        data = service.linux_files.STAT.pack(0, 0, 0o20620, 1, 0, 0, 0x501, 0, 0, 1024, 0,
                                             0, 0, 0, 0, 0, 0, 0, 0, 0)
        return 0 if service.memory.write(call.root, call.args[1], data) else -errno.EFAULT
    if call.number in (134, 135):
        state = ctypes.create_string_buffer(32 if call.number == 134 else 8)
        try:
            control(SIGNAL_STATE, call.pid, call.request, ctypes.addressof(state))
        except ProcessLookupError:
            return -errno.ESRCH
        signals = service.threads[call.tid].signals
        if call.number == 134:
            if 1 <= call.args[0] <= 64:
                signals.actions[call.args[0]] = state.raw
        else:
            signals.mask = int.from_bytes(state.raw, "little")
    if call.number == 173:
        return group.parent
    if call.number in (154, 155, 156, 157):
        target = call.args[0] & 0xffffffff or group.tgid
        if call.number in (155, 156) and target not in service.groups:
            # An external relative or a zombie still in the process table.
            try:
                return (os.getpgid if call.number == 155 else os.getsid)(ctypes.c_int(target).value)
            except OSError as error:
                return -error.errno
        member = service.groups.get(target, group)
        call.before = member, member.pgid, member.sid, member.ctty
    return service.dispatch(call)


def serve(pid):
    service.root_ns = service.linux_ns.Namespaces()
    root = service.groups[pid] = service.Group(pid)
    root.parent = os.getpid()
    root.pgid, root.sid = os.getpgid(pid), os.getsid(pid)
    service.threads[pid] = service.Thread(pid, service.groups[pid])
    service.memory = service.linux_files.memory = CallMemory(pid)
    timers = service.timers = GuestTimers()
    status = None
    packet = (ctypes.c_ulong * 10)()
    while True:
        try:
            kind = control(RECEIVE, pid, ctypes.addressof(packet), timers.next_deadline())
        except InterruptedError:
            continue
        except ProcessLookupError:
            return status  # The last exit notice closed the binding.
        if kind == TIMEOUT:
            continue
        if kind in (CANCEL, INTERRUPT):
            timers.pending.pop(packet[0], None)
            thread = service.threads.get(packet[1])
            if thread and thread.call and thread.call.request == packet[0]:
                if kind == INTERRUPT:
                    thread.cancel()
                else:
                    thread.group.waiters[:] = [w for w in thread.group.waiters if w.call is not thread.call]
                    thread.call = thread.cancel = None
            continue
        if kind == FORK:
            child, parent, creator = packet[1:4]
            group = service.groups[child] = service.Group(child, service.groups[parent], creator)
            service.groups[parent].children[child] = group
            service.threads[child] = service.lifecycle.inherit_thread(service.threads[creator], child, group)
            continue
        if kind == THREAD:
            tid, creator = packet[1:3]
            service.threads[tid] = service.lifecycle.inherit_thread(
                service.threads[creator], tid, service.groups[packet[9]])
            continue
        if kind == THREAD_EXIT:
            service.threads.pop(packet[1]).dead = True
            continue
        if kind == EXEC:
            thread = service.threads[packet[2]]
            timers.exited(thread.group.tgid)
            thread.group.waiters.clear()
            service.lifecycle.exec_threads(thread)
            # The guest dispatcher is single-threaded. Rust owns the image
            # and mappings, so only reset the Python bookkeeping here.
            intervals = {k: v for k, v in thread.group.timers.items() if k < 0}
            service.lifecycle.exec_state(thread, bytes(packet)[24:40].rstrip(b"\0"))
            thread.group.timers.update(intervals)
            continue
        if kind == EXIT:
            group = service.groups.pop(packet[1])
            timers.exited(group.tgid)
            for thread in service.members(group):
                del service.threads[thread.tid]
            group.files.close_all()
            group.waiters.clear()
            group.timers.clear()
            process_exit(group, packet[3])
            group.children.clear()
            # PID 1 can adopt children that were already zombies at
            # their parent's exit. Drain all waitable statuses each time.
            while True:
                try:
                    child, result = os.waitpid(-1, os.WNOHANG)
                except ChildProcessError:
                    break
                if not child:
                    break
                if child == pid:
                    status = result
            continue
        if kind in (IO_READY, IO_INTERRUPTED):
            sequence, tid, number, value = packet[:4]
            if kind == IO_INTERRUPTED:
                # Poll/select never restart under SA_RESTART.
                value = -errno.EINTR if number in (22, 72, 73, 441) else -service.ERESTARTSYS
            try:
                control(REPLY, pid, sequence, value)
            except ProcessLookupError:
                pass
            continue
        if kind != CALL:
            raise RuntimeError(f"unexpected supervisor message {kind}")
        sequence, tid, number, *args, tgid = packet
        call = timers.call = GuestCall(pid, sequence, tid, number, args, tgid)
        service.threads[tid].call = call
        result = dispatch(call)
        if result is not None:
            call.reply(result)


def run(argv):
    # Hold the child until BIND so even its loader sees the same chain.
    read, write = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(write)
        if not os.read(read, 1):
            os._exit(1)
        os.close(read)
        os.execvp(argv[0], argv)
    os.close(read)
    try:
        control(BIND_SERVICE, pid)
        os.write(write, b'!')
    finally:
        os.close(write)
    result = serve(pid)
    status = os.waitstatus_to_exitcode(result if result is not None else os.waitpid(pid, 0)[1])
    return status if status >= 0 else 128 - status


if __name__ == '__main__':
    sys.exit(run(sys.argv[1:]))
