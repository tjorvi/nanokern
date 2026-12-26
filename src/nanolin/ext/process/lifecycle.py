"""Process lifecycle: fork, clone, vfork, unshare and setns, execve, exit, wait
and reaping, orphans, process groups and sessions."""
import os
import struct

from abi import (
    CONTEXT, EAGAIN, EBADF, ECHILD, EFAULT, EINVAL, ENOMEM, ENOSYS, EPERM, ESRCH,
    FAULT_STATUS, FORK, NOT_STARTED, SET_TLS, SPAWN, VFORK_WAIT)
from fs import files as linux_files
from fs import locks as linux_locks
from fs import proc as linux_proc
from fs import tmpfs as linux_tmpfs
from ipc import events as linux_events
from ipc import sysv as linux_sysv
from core import shared as linux_shared
from mm.memory import AddressSpace
from process import loader as linux_exec
from core import namespaces as linux_ns
from process.signals import (
    CLD_CONTINUED, CLD_EXITED, CLD_KILLED, CLD_STOPPED, ERESTARTSYS, SA_NOCLDWAIT,
    SIGACTION, SIGCHLD, SIGCONT, SIGKILL, SIGSEGV, SIG_DFL, SIG_IGN, SI_USER, SS_DISABLE,
    STACK_T, send_group, send_thread, siginfo)

service = None  # The service's main module, set before it serves.


CLONE_VM, CLONE_FS, CLONE_FILES, CLONE_SIGHAND = 0x100, 0x200, 0x400, 0x800
CLONE_THREAD, CLONE_SYSVSEM, CLONE_SETTLS = 0x10000, 0x40000, 0x80000
CLONE_PARENT_SETTID, CLONE_CHILD_CLEARTID, CLONE_DETACHED = 0x100000, 0x200000, 0x400000
CLONE_CHILD_SETTID = 0x1000000
CLONE_VFORK, CLONE_PARENT = 0x4000, 0x8000
CLONE_NEWNS = linux_ns.CLONE_NEWNS
CLONE_NEWUTS = linux_ns.CLONE_NEWUTS
CLONE_NEWIPC = linux_ns.CLONE_NEWIPC
CLONE_NEWUSER = linux_ns.CLONE_NEWUSER
CLONE_NEWPID = linux_ns.CLONE_NEWPID
CLONE_NEWNET = linux_ns.CLONE_NEWNET
CLONE_NEWCGROUP = linux_ns.CLONE_NEWCGROUP
CLONE_NS_SUPPORTED = (CLONE_NEWNS | CLONE_NEWCGROUP | CLONE_NEWUTS | CLONE_NEWIPC |
                      CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET)

THREAD_FLAGS = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD
CLONE_KNOWN = (THREAD_FLAGS | CLONE_SYSVSEM | CLONE_SETTLS | CLONE_PARENT_SETTID
               | CLONE_CHILD_CLEARTID | CLONE_DETACHED | CLONE_CHILD_SETTID)


def release_vfork(group):
    """Wakes the parent thread waiting on a CLONE_VFORK child. Holds records_lock."""
    parent_tid = group.vfork_parent
    if parent_tid is None:
        return []
    group.vfork_parent = None
    parent_thread = service.threads.get(parent_tid)
    if parent_thread is None or parent_thread.vfork_child != group.tgid:
        return []
    parent_thread.vfork_child = None
    resume, parent_thread.vfork_resume = parent_thread.vfork_resume, None
    return [resume] if resume is not None else []


def fork(call, thread, flags, stack, tls, parent_tid=0, child_tid=0):
    """Starts a child process on a copy of the caller's memory and state.
    With CLONE_VFORK the parent thread parks on CHECK until the child
    calls execve or exits."""
    pid = call.reserved
    if pid == 0:
        return -EAGAIN
    parent = thread.group
    owner = parent
    owner_tid = thread.tid
    if flags & CLONE_PARENT:
        with service.records_lock:
            real_parent = service.groups.get(parent.parent)
        if real_parent is None:
            return -EINVAL
        owner = real_parent
        owner_tid = real_parent.tgid
    child = service.Group(pid, parent, parent_tid=owner_tid)
    child.parent = owner.tgid
    ns_flags = flags & CLONE_NS_SUPPORTED
    child_ns = thread.ns.clone(
        new_mnt=bool(ns_flags & CLONE_NEWNS),
        new_net=bool(ns_flags & CLONE_NEWNET),
        new_ipc=bool(ns_flags & CLONE_NEWIPC),
        new_uts=bool(ns_flags & CLONE_NEWUTS),
        new_user=bool(ns_flags & CLONE_NEWUSER),
        owner_uid=parent.euid,
        owner_gid=parent.egid,
        new_pid=bool(ns_flags & CLONE_NEWPID),
        pid_for_children_only=False,
        for_child=True,
        new_cgroup=bool(ns_flags & CLONE_NEWCGROUP),
    )
    child.ns = child_ns
    if linux_files.descriptor_client and child_ns.mnt is not thread.ns.mnt:
        linux_files.descriptor_client.note_ns(call, pid, child_ns.mnt)
    with service.records_lock:
        if not child_ns.pid.register(pid, is_leader=True):
            return -ENOMEM
        ret_pid = parent.ns.pid.to_local(pid)
    if flags & CLONE_PARENT_SETTID and not service.memory.write(call.root, parent_tid, struct.pack("<i", ret_pid)):
        with service.records_lock:
            child_ns.pid.unregister(pid)
        return -EFAULT
    if child_ns.pid.parent is not None and child_ns.pid.init_tgid == pid:
        child.unkillable = True
    leader = inherit_thread(thread, pid, child)
    if ns_flags & CLONE_NEWUSER:
        leader.caps = (ALL_CAPS, ALL_CAPS, 0)
        leader.cap_bset = ALL_CAPS
        leader.cap_ambient = 0
        leader.keepcaps = False
        leader.securebits = 0
    if flags & CLONE_CHILD_CLEARTID:
        leader.clear_child_tid = child_tid
    child.dumpable = parent.dumpable
    child.personality = parent.personality
    with service.records_lock:
        service.groups[pid] = child
        service.threads[pid] = leader
        owner.children[pid] = child
        if flags & CLONE_VFORK:
            child.vfork_parent = thread.tid
            thread.vfork_child = pid
    linux_tmpfs.cgroup2_process_fork(parent.tgid, pid)
    op_flags = (SET_TLS if flags & CLONE_SETTLS else 0) | (VFORK_WAIT if flags & CLONE_VFORK else 0)
    local_pid = child_ns.pid.to_local(pid)
    call.reply(ret_pid, [(FORK, op_flags, stack, tls), (CONTEXT, 0, pid, local_pid)])
    return None


def clone(call, thread):
    flags, stack, parent_tid, tls, child_tid = call.args[:5]
    if not flags & CLONE_THREAD:
        if flags & CLONE_NEWUTS and not thread.ns.uts.managed:
            return -ENOSYS
        # The exit signal is accepted; children always send SIGCHLD.
        allowed = (CLONE_VFORK | CLONE_PARENT | CLONE_SETTLS | CLONE_PARENT_SETTID |
                   CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID |
                   CLONE_NS_SUPPORTED |
                   (CLONE_VM if flags & CLONE_VFORK else 0))
        if flags & ~0xFF & ~allowed:
            return -ENOSYS
        # CLONE_NEWUSER is allowed unprivileged and grants CAP_SYS_ADMIN in the
        # child for any other namespaces created in the same clone() call.
        if (flags & (CLONE_NS_SUPPORTED & ~CLONE_NEWUSER)) and not (flags & CLONE_NEWUSER) and not service.has_sys_admin(thread):
            return -EPERM
        return fork(call, thread, flags, stack, tls, parent_tid, child_tid)
    if flags & 0xFF or flags & ~CLONE_KNOWN & ~0xFF:
        return -EINVAL if flags & 0xFF and flags & CLONE_THREAD else -ENOSYS
    if flags & THREAD_FLAGS != THREAD_FLAGS:
        return -ENOSYS
    tid = call.reserved
    if tid == 0:
        return -EAGAIN
    with service.records_lock:
        if not thread.group.ns.pid.register(tid, is_leader=False):
            return -ENOMEM
        local_tid = thread.group.ns.pid.to_local(tid)
    packed = struct.pack("<i", local_tid)
    if flags & CLONE_PARENT_SETTID and not service.memory.write(call.root, parent_tid, packed):
        with service.records_lock:
            thread.group.ns.pid.unregister(tid)
        return -EFAULT
    if flags & CLONE_CHILD_SETTID and not service.memory.write(call.root, child_tid, packed):
        with service.records_lock:
            thread.group.ns.pid.unregister(tid)
        return -EFAULT
    child = inherit_thread(thread, tid, thread.group)
    if flags & CLONE_CHILD_CLEARTID:
        child.clear_child_tid = child_tid
    with service.records_lock:
        service.threads[tid] = child
    call.reply(local_tid, [(SPAWN, SET_TLS if flags & CLONE_SETTLS else 0, stack, tls)])
    return None


def unshare_call(thread, flags):
    flags &= 0xFFFFFFFF
    allowed = CLONE_NS_SUPPORTED | CLONE_FS | CLONE_FILES | CLONE_SYSVSEM
    if flags & ~allowed:
        return -EINVAL
    ns_flags = flags & CLONE_NS_SUPPORTED
    if ns_flags & CLONE_NEWUTS and not thread.ns.uts.managed:
        return -ENOSYS
    group = thread.group
    if (flags & (CLONE_FS | CLONE_NEWNS)) and not ns_flags:
        with service.records_lock:
            if len(service.members(group)) > 1 and thread.files is group.files:
                thread.files = thread.files.detach_fs()
                if linux_files.descriptor_client:
                    linux_files.descriptor_client.detach_fs(linux_proc.caller.call, thread.files, thread.tid)
        return 0
    if not ns_flags:
        return 0
    new_user = bool(ns_flags & CLONE_NEWUSER)
    if (ns_flags & ~CLONE_NEWUSER) and not new_user and not service.has_sys_admin(thread):
        return -EPERM
    with service.records_lock:
        if new_user and len(service.members(group)) > 1:
            return -EINVAL
        if (flags & (CLONE_FS | CLONE_NEWNS)) and len(service.members(group)) > 1 and thread.files is group.files:
            thread.files = thread.files.detach_fs()
            if linux_files.descriptor_client:
                linux_files.descriptor_client.detach_fs(linux_proc.caller.call, thread.files, thread.tid)
        new_ns = thread.ns.clone(
            new_mnt=bool(ns_flags & CLONE_NEWNS),
            new_net=bool(ns_flags & CLONE_NEWNET),
            new_ipc=bool(ns_flags & CLONE_NEWIPC),
            new_uts=bool(ns_flags & CLONE_NEWUTS),
            new_user=new_user,
            owner_uid=group.euid,
            owner_gid=group.egid,
            new_pid=bool(ns_flags & CLONE_NEWPID),
            pid_for_children_only=True,
            new_cgroup=bool(ns_flags & CLONE_NEWCGROUP),
        )
        if linux_files.descriptor_client and new_ns.mnt is not thread.ns.mnt:
            linux_files.descriptor_client.note_ns(linux_proc.caller.call,
                                                  linux_files.descriptor_client.fs_key(thread.files), new_ns.mnt)
        thread.ns = new_ns
        if len(service.members(group)) <= 1:
            group.ns = new_ns
        if new_user:
            thread.caps = (ALL_CAPS, ALL_CAPS, 0)
            thread.cap_bset = ALL_CAPS
            thread.cap_ambient = 0
    return 0


def setns_call(thread, fd, nstype):
    nstype &= 0xFFFFFFFF
    valid_types = (CLONE_NEWNS, CLONE_NEWCGROUP, CLONE_NEWUTS, CLONE_NEWIPC, CLONE_NEWUSER, CLONE_NEWPID, CLONE_NEWNET)
    if nstype and nstype not in valid_types:
        return -EINVAL
    group = thread.group
    with linux_files.described(group.files, fd) as description:
        if description is None:
            return -EBADF
        handle = description.anon
        if not isinstance(handle, linux_ns.NsHandle):
            return -EINVAL
        if handle.flag == CLONE_NEWUTS and not thread.ns.uts.managed:
            return -ENOSYS
        if nstype and nstype != handle.flag:
            return -EINVAL
        with service.records_lock:
            if handle.flag == CLONE_NEWUSER:
                if len(service.members(group)) > 1:
                    return -EINVAL
                if not service.has_sys_admin(thread) and not thread.ns.user.is_ancestor_of(handle.ns):
                    return -EPERM
                new_ns = thread.ns.with_ns("user", handle.ns)
                thread.ns = group.ns = new_ns
                if group.euid == handle.ns.owner_uid or handle.ns.view_uid(group.euid) == 0:
                    thread.caps = (ALL_CAPS, ALL_CAPS, 0)
                else:
                    thread.caps = (0, 0, thread.caps[2])
            elif handle.flag == CLONE_NEWPID:
                if not service.has_sys_admin(thread):
                    return -EPERM
                if not thread.ns.pid.is_ancestor_of(handle.ns):
                    return -EINVAL
                new_ns = thread.ns.with_ns("pid", handle.ns)
                thread.ns = new_ns
                if len(service.members(group)) <= 1:
                    group.ns = new_ns
            else:
                if not service.has_sys_admin(thread):
                    return -EPERM
                new_ns = thread.ns.with_ns(handle.kind, handle.ns)
                if linux_files.descriptor_client and handle.kind == "mnt":
                    linux_files.descriptor_client.note_ns(linux_proc.caller.call,
                                                          linux_files.descriptor_client.fs_key(thread.files), handle.ns)
                thread.ns = new_ns
                if len(service.members(group)) <= 1:
                    group.ns = new_ns
    return 0


def exit_thread(call, thread):
    # Linux clears the registered word and wakes one waiter, which is how
    # pthread_join learns the thread is gone.
    address = thread.clear_child_tid
    if address and service.memory.write(call.root, address, bytes(4)):
        service.futexes.wake(call, address, 1)
    actions = []
    with service.records_lock:
        group = thread.group
        for child in group.children.values():
            if child.parent_tid == call.tid:
                child.parent_tid = 0
                for member in service.members(child):
                    if member.pdeathsig:
                        actions += send_thread(member, member.pdeathsig,
                                               siginfo(member.pdeathsig, SI_USER,
                                                       child.ns.pid.to_local(group.tgid), 0))
        service.threads.pop(call.tid, None)
        if linux_files.descriptor_client:
            linux_files.descriptor_client.drop_fs(call, thread.files, call.tid)
        if call.tid != group.tgid:
            group.ns.pid.unregister(call.tid)
    service.run(actions)
    return 0


def inherit_thread(thread, tid, group):
    child = service.Thread(tid, group, thread.signals.mask, thread.name)
    if group is thread.group:
        child.ns = thread.ns
    else:
        child.signals.altstack = thread.signals.altstack
    child.no_new_privs = thread.no_new_privs
    child.seccomp_mode = thread.seccomp_mode
    child.seccomp_filters = list(thread.seccomp_filters)
    child.caps = thread.caps
    child.cap_bset = thread.cap_bset
    child.cap_ambient = thread.cap_ambient
    child.keepcaps = thread.keepcaps
    child.securebits = thread.securebits
    return child


def exec_threads(thread, call=None):
    group = thread.group
    # Past this point the old program is gone, as on Linux. The kernel ends
    # the group's other threads, and the caller takes over the leader's PID.
    with service.records_lock:
        for tid in [t for t, other in service.threads.items() if other.group is group and t != thread.tid]:
            other = service.threads.pop(tid)
            other.dead = True
            if tid != group.tgid:
                group.ns.pid.unregister(tid)
            if other.wake:
                other.wake.ring()
        if thread.tid != group.tgid:
            service.threads.pop(thread.tid, None)
            group.ns.pid.unregister(thread.tid)
            thread.tid = group.tgid
            service.threads[group.tgid] = thread
        if thread.call is call:
            thread.call = thread.cancel = None


def exec_caps(thread):
    """The capabilities a program without its own starts with."""
    if thread.group.ns.user.view_uid(thread.group.euid) == 0:
        return thread.cap_bset & ALL_CAPS
    return thread.cap_ambient & thread.caps[2]


def exec_state(thread, path_bytes, file_caps=b"", exe_meta=None):
    """Reset image-specific state with the group, shared memory and records locked."""
    group = thread.group
    group.space.release()
    linux_shared.settle()
    group.space = AddressSpace()
    # Handlers point into the old image; ignored signals stay ignored.
    for sig in [sig for sig, action in group.actions.items() if SIGACTION.unpack(action)[0] != SIG_IGN]:
        del group.actions[sig]
    group.files.exec()
    group.timers.clear()
    thread.signals.altstack = STACK_T.pack(0, SS_DISABLE, 0, 0)
    thread.signals.saved_mask = None
    thread.clear_child_tid = 0
    thread.name = path_bytes.rsplit(b"/", 1)[-1][:15]
    if exe_meta is not None and not thread.no_new_privs:
        exe_mode, exe_uid, exe_gid = exe_meta
        if exe_mode & 0o4000:
            group.euid = group.suid = group.fsuid = exe_uid
        if (exe_mode & 0o2000) and (exe_mode & 0o0010):
            group.egid = group.sgid = group.fsgid = exe_gid
    applied_file_caps = False
    if len(file_caps) >= 20:
        magic_etc, perm_lo, inh_lo, perm_hi, inh_hi = struct.unpack_from("<5I", file_caps, 0)
        if (magic_etc & 0xFF000000) in (0x02000000, 0x03000000):
            f_eff = bool(magic_etc & 1)
            f_perm = (perm_lo | (perm_hi << 32)) & ALL_CAPS
            f_inh = (inh_lo | (inh_hi << 32)) & ALL_CAPS
            p_perm = ((thread.cap_bset & f_perm) | (thread.caps[2] & f_inh)) & ALL_CAPS
            if thread.no_new_privs:
                p_perm &= thread.caps[1]
            p_eff = p_perm if f_eff else 0
            thread.caps = (p_eff, p_perm, thread.caps[2])
            thread.cap_ambient = 0
            applied_file_caps = True
    if not applied_file_caps:
        kept = exec_caps(thread)
        thread.caps = (kept, kept, thread.caps[2])
    thread.keepcaps = False
    group.dumpable = 0 if (group.euid != group.ruid or group.egid != group.rgid) else 1
    group.ns = thread.ns


def _finish_execve(call, thread, path_bytes, program, exe_desc=None):
    """Commits a prepared Program, replacing the caller's address space and threads."""
    group = thread.group
    exec_threads(thread, call)
    with group.lock, linux_shared.LOCK, service.records_lock:
        exec_state(thread, path_bytes)
        old_exe_desc = group.exe_desc
        group.exe_desc = exe_desc
        record(group, program)
        vfork_actions = release_vfork(group)
        call.reply(0, program.ops)
    if old_exe_desc is not None:
        old_exe_desc.put()
    service.run(vfork_actions)
    return None


def execve(call, thread):
    """Replaces the caller's program. If a non-leader thread calls execve,
    it takes over the thread group leader's PID, as on Linux."""
    group = thread.group
    files = thread.files
    path = linux_files.Calls(call, files, ns=thread.ns).path(call.args[0])
    if isinstance(path, int):
        return path
    argv = linux_exec.strings(service.memory, call.root, call.args[1])
    if isinstance(argv, int):
        return argv
    envp = linux_exec.strings(service.memory, call.root, call.args[2])
    if isinstance(envp, int):
        return envp
    call.resolved = [(call.args[0], None)]  # A redirect names the program's path.
    named = own_exe(os.fsencode(path), thread)
    raw = service.memory.string(call.root, call.args[0], linux_files.PATH_MAX)
    how = linux_exec.resume(call.tid, raw)
    mounts = linux_files.mounts_of(files, thread.ns)
    try:
        if how is None:
            # Linux names a script by the caller's string, not the file a
            # symlink leads to: iptables-wrapper re-execs "$0" as iptables.
            name = raw if named == os.fsencode(path) and isinstance(raw, bytes) else None
            program = linux_exec.prepare(files.cwd, named, argv, envp, mounts=mounts, chroot=files.chroot, name=name)
        else:
            program = linux_exec.continued(files.cwd, named, argv, envp, how, mounts=mounts, chroot=files.chroot)
            if how[0] == "loader":  # The program, not its loader, is what ran.
                named = os.fsencode(how[1][1])
    except Exception as error:
        linux_exec.remember(call.tid, raw, error)
        raise
    if isinstance(program, int):
        return program
    return _finish_execve(call, thread, named, program)


def own_exe(path, thread):
    """A program run through /proc/self/exe keeps its name, as Linux names
    the file the link leads to. The guest VFS stages it under the link."""
    if path == b"/proc/self/exe" and thread.group.exe:
        return os.fsencode(thread.group.exe)
    return path


def execveat(call, thread):
    """execveat(dirfd, pathname, argv, envp, flags)."""
    group = thread.group
    dirfd = linux_files.signed(call.args[0], 32)
    flags = call.args[4] & 0xFFFFFFFF
    AT_EMPTY_PATH, AT_SYMLINK_NOFOLLOW = 0x1000, 0x100
    if flags & ~(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW):
        return -EINVAL
    files = thread.files
    calls = linux_files.Calls(call, files, ns=thread.ns)
    path = calls.path(call.args[1])
    if isinstance(path, int):
        return path
    argv = linux_exec.strings(service.memory, call.root, call.args[2])
    if isinstance(argv, int):
        return argv
    envp = linux_exec.strings(service.memory, call.root, call.args[3])
    if isinstance(envp, int):
        return envp
    exe_desc = None
    client = linux_files.descriptor_client
    staged = client.staged_path(call, call.args[1]) if client else None
    # The caller's own string: path may be one the VFS staged for it.
    raw = service.memory.string(call.root, call.args[1], linux_files.PATH_MAX)
    empty = raw == b"" and bool(flags & AT_EMPTY_PATH)
    mounts = linux_files.mounts_of(files, thread.ns)
    # A loader or interpreter on a guest mount restarts the call, as for
    # execve; an empty path is told apart by its descriptor.
    if empty:
        raw = b"\0fd%d" % dirfd
    how = linux_exec.resume(call.tid, raw)
    call.resolved = [(call.args[1], None)]
    try:
        if how is not None:
            name = os.fsencode(staged[0] if isinstance(staged, tuple) else path)
            program = linux_exec.continued(files.cwd, name, argv, envp, how, mounts=mounts, chroot=files.chroot)
            if how[0] == "loader":  # The program, not its loader, is what ran.
                name = os.fsencode(how[1][1])
        elif empty and isinstance(staged, tuple) and getattr(call, "guest_program", None) is not None:
            # The VFS staged its descriptor's file, named by where it was opened.
            name = os.fsencode(staged[0])
            program = linux_exec.prepare(files.cwd, name, argv, envp, mounts=mounts, chroot=files.chroot)
        elif empty:
            with linux_files.described(files, dirfd) as description:
                if description is None:
                    return -EBADF
                name = os.fsencode(description.path or f"/dev/fd/{dirfd}")
                program = linux_exec.prepare_description(
                    files.cwd, description, name, argv, envp, mounts=mounts, chroot=files.chroot)
                if not isinstance(program, int):
                    exe_desc = description.get()
        else:
            if path == "":
                return -linux_files.ENOENT
            if path.startswith("/") or dirfd == linux_files.AT_FDCWD:
                base_cwd = files.cwd
            else:
                with linux_files.described(files, dirfd) as description:
                    if description is None:
                        return -EBADF
                    if not description.directory:
                        return -linux_files.ENOTDIR
                    base_cwd = description.path
            name = own_exe(os.fsencode(path), thread)
            program = linux_exec.prepare(
                base_cwd, name, argv, envp, mounts=mounts, chroot=files.chroot,
                follow=not (flags & AT_SYMLINK_NOFOLLOW),
            )
    except Exception as error:
        linux_exec.remember(call.tid, raw, error)
        raise
    if isinstance(program, int):
        if exe_desc is not None:
            exe_desc.put()
        return program
    return _finish_execve(call, thread, name, program, exe_desc=exe_desc)


WNOHANG, WUNTRACED, WEXITED, WCONTINUED, WNOWAIT = 1, 2, 4, 8, 0x01000000
WAIT_OPTIONS = WNOHANG | WUNTRACED | WCONTINUED | 0x20000000 | 0x40000000 | 0x80000000
WAITID_OPTIONS = WNOHANG | WUNTRACED | WEXITED | WCONTINUED | WNOWAIT | 0x20000000 | 0x40000000 | 0x80000000
P_ALL, P_PID, P_PGID, P_PIDFD = 0, 1, 2, 3
RUSAGE_SIZE = 144


def wait_status(status):
    """A kernel exit status as a wait status: an exit code, a death by the
    signal FAULT_STATUS above, or a bare fault as SIGSEGV."""
    if status < FAULT_STATUS:
        return (status & 0xFF) << 8
    return status - FAULT_STATUS if status > FAULT_STATUS else SIGSEGV


class Waiter:
    def __init__(self, call, pid, status, rusage, is_waitid=False, options=0):
        self.call, self.pid, self.status, self.rusage = call, pid, status, rusage
        self.is_waitid, self.options = is_waitid, options


def matches(group, child, pid):
    if pid is None:
        return False
    if pid > 0:
        return child.tgid == pid
    if pid == -1:
        return True
    return child.pgid == (group.pgid if pid == 0 else -pid)


def reap(group, waiter):
    """Collects a child state change for waiter: its PID (or 0 for waitid),
    -ECHILD when nothing can match, or None to keep waiting. Hold records_lock."""
    candidates = [child for child in group.children.values() if matches(group, child, waiter.pid)]
    if not candidates:
        return -ECHILD
    root = waiter.call.root
    if waiter.is_waitid:
        opts = waiter.options
        for child in candidates:
            if child.status is not None:
                if not (opts & WEXITED):
                    continue
                killed = (child.status & 0x7F) != 0
                code = CLD_KILLED if killed else CLD_EXITED
                si_status = (child.status & 0x7F) if killed else (child.status >> 8)
            else:
                tr = child.transition
                if tr is None:
                    continue
                stopped = tr != 0xffff
                if stopped and not (opts & WUNTRACED):
                    continue
                if not stopped and not (opts & WCONTINUED):
                    continue
                code = CLD_STOPPED if stopped else CLD_CONTINUED
                si_status = (tr >> 8) if stopped else SIGCONT
            if waiter.status:
                local_pid = group.ns.pid.to_local(child.tgid)
                local_uid = group.ns.user.view_uid(child.ruid)
                info = siginfo(SIGCHLD, code, local_pid, local_uid, si_status, form="<iIi")
                if not service.memory.write(root, waiter.status, info):
                    return -EFAULT
            if waiter.rusage and not service.memory.write(root, waiter.rusage, bytes(RUSAGE_SIZE)):
                return -EFAULT
            if not (opts & WNOWAIT):
                if child.status is None:
                    waiter.call.reaped = child.tgid | child.transition << 32
                    child.transition = None
                else:
                    waiter.call.reaped = child.tgid
                    del group.children[child.tgid]
                    child.ns.pid.unregister(child.tgid)
            return 0
        return None
    for child in candidates:
        status = child.status
        if status is None:
            status = child.transition
            option = WCONTINUED if status == 0xffff else WUNTRACED
            if status is None or not waiter.call.args[2] & option:
                continue
        if waiter.status and not service.memory.write(root, waiter.status, struct.pack("<i", status)):
            return -EFAULT
        if waiter.rusage and not service.memory.write(root, waiter.rusage, bytes(RUSAGE_SIZE)):
            return -EFAULT
        local_pid = group.ns.pid.to_local(child.tgid)
        if child.status is None:
            child.transition = None
        else:
            waiter.call.reaped = child.tgid
            del group.children[child.tgid]
            child.ns.pid.unregister(child.tgid)
        return local_pid
    return None


def wait4(call, group):
    local_pid = linux_files.signed(call.args[0], 32)
    status, options, rusage = call.args[1], call.args[2] & 0xFFFFFFFF, call.args[3]
    if options & ~WAIT_OPTIONS:
        return -EINVAL
    with service.records_lock:
        if local_pid > 0:
            pid = group.ns.pid.to_global(local_pid)
        elif local_pid < -1:
            g = group.ns.pid.to_global(-local_pid)
            pid = -g if g is not None else None
        else:
            pid = local_pid
        waiter = Waiter(call, pid, status, rusage)
        result = reap(group, waiter)
        if result is None:
            if options & WNOHANG:
                return 0
            group.waiters.append(waiter)
    if result is None:
        def cancel():
            with service.records_lock:
                if waiter not in group.waiters:
                    return
                group.waiters.remove(waiter)
            call.reply(-ERESTARTSYS)
        service.block(call, cancel)
    return result


def waitid(call, group):
    which = linux_files.signed(call.args[0], 32)
    ident = linux_files.signed(call.args[1], 32)
    infop, options, rusage = call.args[2], call.args[3] & 0xFFFFFFFF, call.args[4]
    if options & ~WAITID_OPTIONS or not (options & (WEXITED | WUNTRACED | WCONTINUED)):
        return -EINVAL
    pidfd_nonblock = False
    if which == P_ALL:
        pid = -1
    elif which == P_PID:
        if ident <= 0:
            return -EINVAL
        with service.records_lock:
            pid = group.ns.pid.to_global(ident)
    elif which == P_PGID:
        if ident < 0:
            return -EINVAL
        if ident == 0:
            pid = 0
        else:
            with service.records_lock:
                g = group.ns.pid.to_global(ident)
                pid = -g if g is not None else None
    elif which == P_PIDFD:
        with linux_files.described(group.files, ident) as desc:
            if desc is None:
                return -EBADF
            if not isinstance(desc.anon, linux_events.PidFd):
                return -EINVAL
            pid = desc.anon.pid
            pidfd_nonblock = bool(desc.flags & linux_files.O_NONBLOCK)
    else:
        return -EINVAL
    waiter = Waiter(call, pid, infop, rusage, is_waitid=True, options=options)
    with service.records_lock:
        result = reap(group, waiter)
        if result is None:
            if options & WNOHANG:
                if infop and not service.memory.write(call.root, infop, bytes(128)):
                    return -EFAULT
                return 0
            if pidfd_nonblock:
                return -EAGAIN
            group.waiters.append(waiter)
    if result is None:
        def cancel():
            with service.records_lock:
                if waiter not in group.waiters:
                    return
                group.waiters.remove(waiter)
            call.reply(-ERESTARTSYS)
        service.block(call, cancel)
    return result


def exited(tgid, status):
    """The kernel tore down tgid's address space after it exited with status."""
    replies, actions = [], []
    with service.records_lock:
        group = service.groups.pop(tgid, None)
        for gone in [t for t, thread in service.threads.items() if thread.group is group]:
            # End any poll the thread was in, now that nobody gets the reply.
            thread = service.threads.pop(gone)
            thread.dead = True
            if group and gone != tgid:
                group.ns.pid.unregister(gone)
            if thread.wake:
                thread.wake.ring()
        if group:
            # If PID 1 of a non-root PID namespace exits, mark the namespace dead
            # and send SIGKILL to every remaining process inside it.
            if group.ns.pid.parent is not None and group.ns.pid.init_tgid == tgid:
                group.ns.pid.dead = True
                for other in list(service.groups.values()):
                    if group.ns.pid.is_ancestor_of(other.ns.pid):
                        other.unkillable = False
                        actions += send_group(other, SIGKILL, siginfo(SIGKILL, SI_USER, 0, 0))
            parent = service.groups.get(group.parent)
            kept_zombie = False
            if status == NOT_STARTED:
                if parent:
                    parent.children.pop(tgid, None)
            elif parent and tgid in parent.children:
                group.status = wait_status(status)
                killed = status >= FAULT_STATUS
                code = group.status if killed else status & 0xFF
                local_pid = parent.ns.pid.to_local(tgid)
                local_uid = parent.ns.user.view_uid(group.ruid)
                actions += send_group(parent, SIGCHLD, siginfo(
                    SIGCHLD, CLD_KILLED if killed else CLD_EXITED, local_pid, local_uid, code, form="<iIi"))
                # A parent ignoring SIGCHLD leaves no zombies to collect.
                action = parent.actions.get(SIGCHLD)
                handler, flags = SIGACTION.unpack(action)[:2] if action else (SIG_DFL, 0)
                if handler == SIG_IGN or flags & SA_NOCLDWAIT:
                    del parent.children[tgid]
                else:
                    kept_zombie = True
                for waiter in list(parent.waiters):
                    result = reap(parent, waiter)
                    if result is not None:
                        parent.waiters.remove(waiter)
                        replies.append((waiter.call, result))
                        if tgid not in parent.children:
                            kept_zombie = False
            if not kept_zombie:
                group.ns.pid.unregister(tgid)
            actions += orphan(group)
            actions += release_vfork(group)
            actions += linux_events.pidfd_exited(tgid)
            group.waiters.clear()
    service.futexes.forget(tgid)
    linux_locks.forget(tgid)
    if group:
        linux_sysv.forget(group.ns.ipc, tgid)
        linux_tmpfs.cgroup2_process_exit(tgid)
        with group.lock, linux_shared.LOCK:
            group.space.release()
            linux_shared.settle()
        group.files.close_all()
        if group.ctty and group.ctty.sid == group.tgid:
            group.ctty.detach_session(group.tgid, hangup=True)
    for call, result in replies:
        call.reply(result)
    service.run(actions)


def _find_reaper(group):
    """Finds the nearest live subreaper ancestor in group's PID namespace,
    else the live PID 1 reaper for group's PID namespace (or an ancestor)."""
    ns = group.ns.pid
    seen = {group.tgid}
    cur = service.groups.get(group.parent)
    while cur is not None and cur.tgid not in seen:
        seen.add(cur.tgid)
        if cur.status is None and cur.ns.pid is ns and cur.child_subreaper:
            return cur
        if ns.init_tgid == cur.tgid:
            break
        cur = service.groups.get(cur.parent)
    while ns is not None:
        init = service.groups.get(ns.init_tgid) if ns.init_tgid is not None else None
        if init is not None and init is not group and init.status is None:
            return init
        ns = ns.parent
    return None


def orphan(group):
    """Hands an exiting group's children to its PID namespace's PID 1, as
    Linux does, after sending each its parent-death signal. PID 1 is told of
    children that have already exited. Holds records_lock; returns the
    follow-up actions."""
    actions = []
    init = _find_reaper(group)
    action = init and init.actions.get(SIGCHLD)
    handler, flags = SIGACTION.unpack(action)[:2] if action else (SIG_DFL, 0)
    reaps = handler == SIG_IGN or flags & SA_NOCLDWAIT
    for pid, child in group.children.items():
        if child.parent_tid:
            child.parent_tid = 0
            for thread in service.members(child):
                if thread.pdeathsig:
                    actions += send_thread(thread, thread.pdeathsig,
                                           siginfo(thread.pdeathsig, SI_USER,
                                                   child.ns.pid.to_local(group.tgid), 0))
        child.parent = init.tgid if init else 0
        if init is None or child.status is not None and reaps:
            if child.status is not None:
                child.ns.pid.unregister(pid)
            continue
        init.children[pid] = child
        if child.status is not None:
            killed = child.status & 0x7F != 0
            code = child.status & 0x7F if killed else child.status >> 8
            local_pid = init.ns.pid.to_local(pid)
            local_uid = init.ns.user.view_uid(child.ruid)
            actions += send_group(init, SIGCHLD, siginfo(
                SIGCHLD, CLD_KILLED if killed else CLD_EXITED, local_pid, local_uid, code, form="<iIi"))
    group.children.clear()
    if init:
        for waiter in list(init.waiters):
            result = reap(init, waiter)
            if result is not None:
                init.waiters.remove(waiter)
                actions.append(lambda waiter=waiter, result=result: waiter.call.reply(result))
    return actions


def processes(call, group):
    """getppid, process groups, and sessions."""
    number, args = call.number, call.args
    if number == 173:
        with service.records_lock:
            return group.ns.pid.to_local(group.parent) if group.parent in service.groups else 0
    if number == 157:
        with service.records_lock:
            if group.pgid == group.tgid:
                return -EPERM
            group.pgid = group.sid = group.tgid
            group.ctty = None
            return group.ns.pid.to_local(group.tgid)
    local_pid = linux_files.signed(args[0], 32)
    with service.records_lock:
        pns = group.ns.pid
        if local_pid == 0:
            target = group
        else:
            global_pid = pns.to_global(local_pid)
            target = service.groups.get(global_pid) if global_pid is not None else None
        if number == 154:
            local_pgid = linux_files.signed(args[1], 32)
            if local_pgid < 0:
                return -EINVAL
            if target is None or target is not group and target.tgid not in group.children:
                return -ESRCH
            if local_pgid == 0:
                target.pgid = target.tgid
            else:
                global_pgid = pns.to_global(local_pgid)
                target.pgid = global_pgid if global_pgid is not None else local_pgid
            return 0
        if target is None:
            return -ESRCH
        return pns.to_local(target.pgid) if number == 155 else pns.to_local(target.sid)

ALL_CAPS = (1 << 41) - 1  # Through CAP_CHECKPOINT_RESTORE (40); uid 0 holds them all.


def record(group, program):
    """Keeps what /proc reports about a group's new program."""
    group.exe, group.argv, group.envp, group.images, group.auxv = (
        program.exe, program.argv, program.envp, program.images, program.auxv)
