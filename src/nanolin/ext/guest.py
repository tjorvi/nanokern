"""Run one program under the Python dispatcher inside --no-linux-service.

The Rust supervisor boots this interpreter and continues to handle its
own syscalls. Calls left by the Rust endpoints reach this loop for the entire child tree.
"""
import ctypes
import errno
import os
import signal
import stat
import struct
import sys
import time
from types import SimpleNamespace

import main as service
import limits
from core.uts import FixedNames
from fs import guest_cgroups, guest_nodes
from net import guest_nat, guest_netlink
from process import guest_namespaces


# linux/supervisor/delegate.rs. syscall takes machine words, including
# pointers and negative Linux return values sent back to the child.
_syscall = ctypes.CDLL(None, use_errno=True).syscall
_syscall.restype = ctypes.c_long
TIMER_SIGNAL, SIGNAL_STATE, METADATA, RECEIVE_IMAGE, AREAS = 10, 11, 12, 13, 14
ADOPT, MOURN, SECCOMP, CGROUP, SET_IDS, LIMITS = 16, 17, 18, 19, 20, 21
DROP_NAMESPACES = 22
SERVICE_MESSAGE = 14
PR_NANO = 0x4e414e4f
BIND, RECEIVE, REPLY, READ, WRITE, BIND_TREE, BIND_ASYNC, BIND_LIFECYCLE, BIND_SERVICE = range(1, 10)
CALL, FORK, EXIT, CANCEL, TIMEOUT, THREAD, THREAD_EXIT, EXEC, INTERRUPT, IO_READY, IO_INTERRUPTED, JOB_CHANGE, REAPED = range(1, 14)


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

    syscall = staticmethod(_syscall)
    guest_fds = staticmethod(guest_nodes.guest_fds)

    def areas(self, tgid):
        """What a process maps, from the supervisor's records: (start, end,
        offset, flags, device, inode, resident bytes, name) in order. The flags are Linux's
        protection bits, 8 for shared and 16 for backed."""
        size = 16384
        while True:
            buffer = ctypes.create_string_buffer(size)
            try:
                length = control(AREAS, self.pid, tgid, ctypes.addressof(buffer), size)
            except ProcessLookupError:
                return []
            if length <= size:
                break
            size = length
        found, at, data = [], 0, buffer.raw
        while at < length:
            *words, count = struct.unpack_from("<8Q", data, at)
            at += 64
            found.append((*words, os.fsdecode(data[at:at + count])))
            at += count + 7 & ~7
        return found

    sockets = staticmethod(guest_nodes.sockets)
    internet_sockets = staticmethod(guest_nodes.internet_sockets)
    terminal = staticmethod(guest_nodes.terminal)

    def used_memory(self):
        """Bytes of private memory in use, as the supervisor's own sysinfo has it."""
        info = (ctypes.c_uint64 * 14)()
        if _syscall(179, info):
            raise OSError(ctypes.get_errno(), "sysinfo")
        return info[4] - info[5]

    def signal_sets(self, tid):
        """A thread's (pending, shared pending, blocked, ignored, caught), from
        the supervisor, which keeps them."""
        sets = (ctypes.c_uint64 * 5)()
        try:
            control(SIGNAL_STATE, self.pid, tid, ctypes.addressof(sets))
        except ProcessLookupError:
            pass  # A zombie has none.
        return tuple(sets)

    def limits(self, tgid):
        """A process's (soft, hard) resource limits, which the supervisor keeps."""
        words = (ctypes.c_uint64 * 32)()
        control(LIMITS, self.pid, tgid, ctypes.addressof(words))
        return dict(enumerate(zip(words[::2], words[1::2])))

    def waiting_call(self, thread):
        # Only delegated waits are visible to the dispatcher.
        return None

    def cpu_usec(self, tgid):
        try:
            return control(CGROUP, self.pid, 10, tgid, 0)
        except OSError:
            return 0

    def copy(self, op, root, address, buffer):
        sequence, number, args = root
        size = len(buffer)
        if number == 95:
            index = 4 if size == 144 else 2
            if args[index] != address:
                return False
            size |= (index + 1) << 56
        if number == 169:
            size |= (1 if size == 16 else 2) << 56
        # A filter's instructions are where its struct sock_fprog says.
        if number in (167, 277) and op == READ and size % 8 == 0 and (size != 16 or address != args[2]):
            size |= 4 << 56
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


SYSV_WAITS = (188, 189, 192, 193)


class GuestCall(service.Call):
    def __init__(self, pid, sequence, tid, number, args, tgid):
        root = sequence, number, args
        super().__init__(sequence, tid, number, args, root, tgid, 0, 0)
        self.pid = pid

    def reply(self, result, _ops=()):
        # The supervisor knows what goes with a reply.
        if self.done:
            return
        self.done = True
        service.timers.pending.pop(self.request, None)
        # Linux interrupts SysV waits even with SA_RESTART.
        if self.number in SYSV_WAITS and result in (-service.ERESTARTSYS, -service.ERESTARTNOHAND):
            result = -errno.EINTR
        thread = service.threads.get(self.tid)
        if thread and thread.call is self:
            thread.call = thread.cancel = None
        try:
            extra = getattr(self, "reaped", 0)
            if self.number in (143, 144, 145, 146, 147, 149, 151, 152) and result >= 0:
                group = thread.group
                ids = (ctypes.c_uint * 6)(group.ruid, group.euid, group.suid, group.fsuid,
                                           group.rgid, group.fsgid)
                extra = ctypes.addressof(ids)
                _syscall(25, group.tgid, 0x4e434150, ctypes.c_uint64(thread.caps[0]))
            if self.number in (91, 167) and result >= 0 and thread is not None:
                _syscall(25, thread.group.tgid, 0x4e434150, ctypes.c_uint64(thread.caps[0]))
            control(REPLY, self.pid, self.request, result, extra)
        except OSError as error:
            if self.number == 95 and error.errno == errno.ECHILD:
                self.wait_again()
                return
            if self.number in (154, 157):
                # The supervisor checks session membership against processes
                # outside the binding too. Roll back a rejected change.
                target, pgid, sid, ctty = self.before
                target.pgid, target.sid, target.ctty = pgid, sid, ctty
            elif error.errno != errno.ESRCH:
                raise


    def wait_again(self):
        # The supervisor gave this child, or its stop, to a wait4 whose
        # notice is still on its way. The call is as before it was tried.
        group = service.groups[self.tgid]
        tgid, transition = self.reaped & 0xffffffff, self.reaped >> 32
        self.done, self.reaped = False, 0
        if not transition:
            zombies.pop(tgid, None)
        service.threads[self.tid].call = self
        result = service.waitid(self, group)
        if result is not None:
            self.reply(result)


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
        if console.active:
            if now >= console.next_poll:
                console.pump()
                console.next_poll = now + 10_000_000
            deadlines.append(console.next_poll)
        # Zero disables the receive timeout. Saturate very distant sleeps.
        return min(min(deadlines, default=0), (1 << 63) - 1)

    def exited(self, tgid):
        for sequence, (_, owner, _) in list(self.pending.items()):
            if owner == tgid:
                del self.pending[sequence]


# Exited processes that their parents have yet to collect, by PID.
zombies = {}


def process_exit(group, status, heir):
    # The supervisor already posted SIGCHLD and chose who adopts orphans.
    # An auto-reaped child carries the same sentinel as a failed fork.
    guest_cgroups.move(group.tgid, None)
    if group.ns.pid.init_tgid == group.tgid:
        group.ns.pid.dead = True
    adopter = service.groups.get(heir)
    for tgid, child in group.children.items():
        child.parent = heir
        if adopter:
            adopter.children[tgid] = child
        else:
            zombies.pop(tgid, None)
    if adopter:
        wake_waiters(adopter)
    parent = service.groups.get(group.parent)
    if parent is None or group.tgid not in parent.children:
        group.ns.pid.unregister(group.tgid)
        return
    if status == (1 << 64) - 1:
        del parent.children[group.tgid]
        group.ns.pid.unregister(group.tgid)
    else:
        group.status = service.lifecycle.wait_status(status)
        zombies[group.tgid] = group
    wake_waiters(parent)


def wake_waiters(parent):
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


class Console(service.linux_tty.Pty):
    """Reuse the guest line discipline. The VFS waits for processed
    bytes while this dispatcher continues to serve timers and signals."""
    def __init__(self, root):
        super().__init__(0, locked=False, host_out=1)
        self.sid, self.foreground = root.sid, root.pgid
        self.buffer = ctypes.create_string_buffer(4096)
        self.next_poll = 0
        self.host_size = self.transfer(0)
        self.active = self.host_size > 0
        if self.active:
            self.winsize = (self.host_size & 65535, self.host_size >> 16, 0, 0)
            self.publish_job()
        self.eof = False

    def transfer(self, op, size=0):
        result = _syscall(25, op, 0x4e545459, ctypes.byref(self.buffer), size)
        if op == 0 and result == -1:
            return 0  # A nested dispatcher does not own the input mailbox.
        if result == -1 and ctypes.get_errno() != errno.EAGAIN:
            raise OSError(ctypes.get_errno(), "console transfer")
        return result

    def publish_job(self):
        foreground = self.sid << 32 | self.foreground
        tostop = bool(self.lflag & service.linux_tty.TOSTOP)
        if _syscall(25, 4, 0x4e545459, ctypes.c_ulong(foreground), int(tostop)) == -1:
            raise OSError(ctypes.get_errno(), "console foreground")

    def background(self, call, sig):
        # The supervisor checked the live thread mask before forwarding.
        return 0

    def resize(self, size):
        if size and self.host_size and self.host_size != size:
            self.host_size = size
            self.set_winsize(size & 65535, size >> 16, 0, 0)

    def send_foreground(self, sig):
        for group in list(service.groups.values()):
            if group.sid == self.sid and group.pgid == self.foreground:
                try:
                    os.kill(group.tgid, sig)
                except ProcessLookupError:
                    pass

    def pump(self):
        self.resize(self.transfer(0))
        if not self.eof and len(self.ready_input) < 1024 and self._ready_bytes() < 65536:
            n = self.transfer(1, len(self.buffer))
            if n > len(self.buffer):
                self.eof = True
            elif n > 0:
                self.feed_input(self.buffer.raw[:n])
        if self.ready_input:
            chunk = self.ready_input[0]
            part = chunk[:len(self.buffer)]
            self.buffer.raw = part
            if self.transfer(2, len(part)) == 0:
                self.ready_input.popleft()
                if len(part) < len(chunk):
                    self.ready_input.appendleft(chunk[len(part):])
        elif self.eof and self.transfer(3) == 0:
            self.active = False


def guest_backend(call, thread):
    """Handle VFS snapshots using guest state and the Rust descriptor table."""
    group = thread.group
    if call.number in (79, 80, 291) and call.args[5]:
        return file_stat(call, group)
    if call.number == 166:
        # File creation and mask replacement are serialized by the VFS.
        group.files.umask = call.args[5]
        return service.linux_files.handle(call, group.files, ns=group.ns)
    if call.number in (48, 439):
        requested = call.args[2] & 0xffffffff
        if requested & ~7 or call.number == 439 and call.args[3] & ~0x1300:
            return -errno.EINVAL
        mode = call.args[5] & 0xffffffff
        if requested & os.W_OK and call.args[5] >> 32:
            return -errno.EROFS
        if requested & os.X_OK and not stat.S_ISDIR(mode) and not mode & 0o111:
            return -errno.EACCES
        return 0
    # The VFS passes through only console descriptions here.
    if call.number == 29:
        tty = service.linux_tty
        size = call.args[5] & 0xffffffff
        if not size or call.args[1] not in (tty.TCGETS, tty.TCSETS, tty.TCSETSW, tty.TCSETSF,
                                            tty.TIOCGPGRP, tty.TIOCSPGRP, tty.TIOCGSID,
                                            tty.TIOCGWINSZ, tty.TIOCSWINSZ):
            return -errno.ENOTTY
        console.resize(size)
        result = console.ioctl(call, call.args[1], call.args[2], False)
        if console.active and result == 0 and call.args[1] in (tty.TIOCSPGRP, tty.TCSETS, tty.TCSETSW, tty.TCSETSF):
            console.publish_job()
        return result
    if call.number == 62:
        return -errno.ESPIPE
    if call.number == 80:
        data = service.linux_files.STAT.pack(0, 0, 0o20620, 1, 0, 0, 0x501, 0, 0, 1024, 0,
                                             0, 0, 0, 0, 0, 0, 0, 0, 0)
        return 0 if service.memory.write(call.root, call.args[1], data) else -errno.EFAULT
    # Never interpret a client descriptor as one of the interpreter's own
    # descriptors or try to issue host runner operations.
    return -errno.ENOSYS


def discard_wait(thread):
    """Unlink a revoked waiter without replying to a dead token."""
    if thread.call:
        thread.call.done = True
        service.timers.pending.pop(thread.call.request, None)
        if thread.cancel and thread.call.number in SYSV_WAITS:
            thread.cancel()
        thread.group.waiters[:] = [w for w in thread.group.waiters if w.call is not thread.call]
        thread.call = thread.cancel = None


def install_filter(call, instructions, everyone):
    """Has the supervisor check the thread's calls from its next one on."""
    program = b"".join(service.linux_seccomp.SOCK_FILTER.pack(*i) for i in instructions)
    buffer = ctypes.create_string_buffer(program, len(program))
    try:
        control(SECCOMP, call.pid, call.request, ctypes.addressof(buffer), len(instructions) | everyone << 32)
    except OSError as error:
        return -error.errno


def dispatch(call):
    group = service.threads[call.tid].group
    if call.args[5] & guest_nodes.SYNTHETIC and call.number in guest_nodes.CALLS:
        return guest_nodes.handle(call, group)
    if call.number == 159:
        previous = group.groups
        result = service.dispatch(call, guest_backend)
        if result == 0:
            groups = (ctypes.c_uint * len(group.groups))(*group.groups)
            if _syscall(25, group.tgid, 0x4e475250, len(groups), groups) == -1:
                group.groups = previous
                return -ctypes.get_errno()
        return result
    if call.number == 173:
        return group.ns.pid.to_local(group.parent)
    if call.number in (154, 155, 156, 157):
        pns = group.ns.pid
        target = pns.to_global(call.args[0] & 0xffffffff) or group.tgid
        if call.number in (155, 156) and target not in service.groups and pns.parent is None:
            # An external relative or a zombie still in the process table.
            try:
                return (os.getpgid if call.number == 155 else os.getsid)(ctypes.c_int(target).value)
            except OSError as error:
                return -error.errno
        member = service.groups.get(target, group)
        call.before = member, member.pgid, member.sid, member.ctty
    if call.number == 167:
        # These options need hooks in Rust before their effects can be enforced.
        ctl = service.control
        if call.args[0] in (ctl.PR_SET_PDEATHSIG, ctl.PR_SET_CHILD_SUBREAPER):
            result = service.dispatch(call, guest_backend)
            if result == 0:
                control(MOURN if call.args[0] == ctl.PR_SET_PDEATHSIG else ADOPT,
                        call.pid, group.tgid, call.args[1])
            return result
    if call.number == 97:
        return guest_namespaces.unshare(call, service.threads[call.tid], guest_backend)
    if call.number == 268:
        try:
            path = guest_nodes.path(group.tgid, 18, call.args[0] & 0xffffffff)
        except OSError as error:
            return -error.errno
        return guest_namespaces.setns(call, service.threads[call.tid], guest_backend, path)
    return service.dispatch(call, guest_backend)


def serve(pid, root_ns):
    guest_namespaces.service, guest_namespaces.control = service, control
    guest_namespaces.networks = guest_netlink
    guest_cgroups.service, guest_cgroups.notify = service, guest_nodes.notify
    guest_cgroups.enforce = lambda sub, a, b: control(CGROUP, pid, sub, a, b)
    guest_cgroups.move(pid, guest_cgroups.root)
    service.control.install = install_filter
    service.root_ns = root_ns
    guest_netlink.serve(service)
    me = os.getpid()
    root = service.groups[pid] = service.Group(pid)
    root.parent = me
    root.pgid, root.sid = os.getpgid(pid), os.getsid(pid)
    global console
    service.init_shared(service)
    console = guest_nodes.console = Console(root)
    service.threads[pid] = service.Thread(pid, service.groups[pid])
    service.memory = service.linux_files.memory = CallMemory(pid)
    timers = service.timers = GuestTimers()
    status = None
    packet = (ctypes.c_ulong * 10)()
    image = ctypes.create_string_buffer(limits.EXEC_RECORD_BYTES)
    executable = ctypes.create_string_buffer(36)
    while True:
        try:
            kind = control(RECEIVE_IMAGE, pid, ctypes.addressof(packet), timers.next_deadline(), ctypes.addressof(image))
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
                    discard_wait(thread)
            continue
        if kind == JOB_CHANGE:
            group = service.groups[packet[1]]
            group.transition = packet[3]
            group.stopped = group.transition != 0xffff
            if packet[4]:
                group.transition = None  # A wait4 has taken it.
            parent = service.groups.get(group.parent)
            if parent:
                wake_waiters(parent)
            continue
        if kind == REAPED:
            group = zombies.pop(packet[1], None)
            parent = group and service.groups.get(group.parent)
            if parent and parent.children.pop(group.tgid, None):
                group.ns.pid.unregister(group.tgid)
                wake_waiters(parent)  # One may have no children left.
            continue
        if kind == FORK:
            guest_namespaces.forked(packet[:])
            continue
        if kind == THREAD:
            tid, creator = packet[1:3]
            service.threads[tid] = service.lifecycle.inherit_thread(
                service.threads[creator], tid, service.groups[packet[9]])
            guest_namespaces.number(service.groups[packet[9]].ns.pid, tid, guest_namespaces.unpack(packet))
            thread = service.threads[tid]
            if thread.ns.net is not thread.group.ns.net:
                guest_netlink.enter(thread, thread.ns.net)
            continue
        if kind == THREAD_EXIT:
            thread = service.threads.pop(packet[1])
            discard_wait(thread)
            thread.dead = True
            if thread.tid != thread.group.tgid:
                thread.group.ns.pid.unregister(thread.tid)
            if thread.files is not thread.group.files or thread.ns.net is not thread.group.ns.net:
                guest_namespaces.edit(thread.group, guest_namespaces.GONE, thread.tid)
            continue
        if kind == EXEC:
            thread = service.threads[packet[2]]
            timers.exited(thread.group.tgid)
            thread.group.waiters.clear()
            for member in service.members(thread.group):
                discard_wait(member)
            if thread.ns.net is not thread.group.ns.net:
                for other in service.members(thread.group):
                    other.ns = thread.ns
                thread.group.ns = thread.ns
                moved = thread.tid
            else:
                moved = None
            service.lifecycle.exec_threads(thread)
            if moved:
                guest_namespaces.edit(thread.group, guest_namespaces.NETWORK, moved, guest_netlink.number(thread.ns.net))
            # The guest dispatcher is single-threaded. Rust owns the image
            # and mappings, so only reset the Python bookkeeping here.
            intervals = {k: v for k, v in thread.group.timers.items() if k < 0}
            expected = service.lifecycle.exec_caps(thread)
            size = _syscall(25, thread.group.tgid, 0x4e434152, executable, len(executable), ctypes.c_uint64(expected))
            exe_meta = struct.unpack_from("<3I", executable) if size >= 12 else None
            file_caps = executable.raw[12:size] if size > 12 else b""
            old_ids = (thread.group.euid, thread.group.egid)
            service.lifecycle.exec_state(thread, bytes(packet)[24:40].rstrip(b"\0"), file_caps=file_caps, exe_meta=exe_meta)
            if (thread.group.euid, thread.group.egid) != old_ids:
                g = thread.group
                ids = (ctypes.c_uint * 6)(g.ruid, g.euid, g.suid, g.fsuid, g.rgid, g.fsgid)
                control(SET_IDS, pid, g.tgid, ctypes.addressof(ids))
            if thread.caps[0] != expected:
                _syscall(25, thread.group.tgid, 0x4e434150, ctypes.c_uint64(thread.caps[0]))
            path, *items = image.raw[:packet[5]].split(b"\0")
            thread.group.exe = os.fsdecode(path)
            thread.group.argv = items[:packet[6]]
            thread.group.envp = items[packet[6]:-1]
            thread.group.timers.update(intervals)
            continue
        if kind == EXIT:
            group = service.groups.pop(packet[1])
            timers.exited(group.tgid)
            for thread in service.members(group):
                discard_wait(thread)
                del service.threads[thread.tid]
            service.linux_sysv.forget(group.ns.ipc, group.tgid)
            group.files.close_all()
            group.waiters.clear()
            group.timers.clear()
            # Whether it, or a child it leaves, is now the dispatcher's to collect.
            mine = group.parent == me or packet[4] == me and group.children
            process_exit(group, packet[3], packet[4])
            if service.groups and group.ns.net is not service.root_ns.net:
                guest_netlink.sweep()
                guest_netlink.publish()
            group.children.clear()
            # PID 1 can adopt children that were already zombies at
            # their parent's exit. Drain all waitable statuses each time.
            while mine:
                try:
                    child, result = os.waitpid(-1, os.WNOHANG)
                except ChildProcessError:
                    break
                if not child:
                    break
                if child == pid:
                    status = result
            continue
        if kind == SERVICE_MESSAGE:
            # The provider retained the original ticket and can continue
            # processing other calls. A cancelled client needs no answer.
            group = service.groups.get(packet[9])
            if group is not None:
                try:
                    guest_nat.decide(group, packet[3])
                except OSError as error:
                    # The VFS may have retired the binding (EPERM) before
                    # this dispatcher's ordered EXIT notice arrived.
                    if error.errno not in (errno.ENOENT, errno.ESRCH, errno.EPERM):
                        raise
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


def run(argv, *, uts=None, private_network=False, require_network=False):
    # Hold the child until BIND so even its loader sees the same chain.
    read, write = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(write)
        if not os.read(read, 1):
            os._exit(1)
        os.close(read)
        signal.signal(signal.SIGPIPE, signal.SIG_DFL)  # Python ignores it, and that would pass on.
        os.execvp(argv[0], argv)
    os.close(read)
    try:
        control(BIND_SERVICE, pid)
        root_ns = guest_namespaces.provision(_syscall, pid, uts, private_network)
        if not private_network:
            guest_netlink.attach(_syscall, pid, require_network)
        if root_ns.fixed_flags:
            control(DROP_NAMESPACES, pid, root_ns.fixed_flags)
        os.write(write, b'!')
    finally:
        os.close(write)
    result = serve(pid, root_ns)
    status = os.waitstatus_to_exitcode(result if result is not None else os.waitpid(pid, 0)[1])
    return status if status >= 0 else 128 - status


if __name__ == '__main__':
    argv = sys.argv[1:]
    uts = None
    private = False
    while argv:
        if argv[0] == "--private-network":
            private, argv = True, argv[1:]
        elif argv[0] == "--fixed-hostname":
            if len(argv) < 2 or not 0 < len(os.fsencode(argv[1])) <= 64 or "\n" in argv[1]:
                sys.exit("--fixed-hostname requires a name of 1-64 bytes")
            uts, argv = FixedNames(argv[1]), argv[2:]
        else:
            break
    if not argv:
        sys.exit("usage: guest.py [--private-network] [--fixed-hostname NAME] PROGRAM [ARG ...]")
    sys.exit(run(argv, uts=uts, private_network=private))
