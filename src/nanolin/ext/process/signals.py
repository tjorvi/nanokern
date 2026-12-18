"""Signals: dispositions, masks and queues, delivery on Linux signal frames,
sigreturn, faults raised as signals, and the signal system calls."""
import struct
import time

import limits
from abi import (
    CHECK, EAGAIN, EFAULT, EINTR, EINVAL, ENOMEM, EPERM, ESRCH, EXEC, FORK, KILL, NUDGE,
    REPLY, SECCOMP_HANDOFF, SPAWN)
from fs import files as linux_files
from fs import proc as linux_proc
from ipc import events as linux_events
from core import shared as linux_shared
from process import loader as linux_exec

service = None  # The service's main module, set before it serves.


# Signal state. Each thread has a mask, pending set, and alternate stack;
# its group shares actions and a pending set of its own. Signals are
# delivered when the service replies to a thread's call, so a thread that is
# running gets a CHECK call from the kernel first (see kick).
SIGHUP, SIGINT, SIGQUIT, SIGILL, SIGTRAP, SIGABRT, SIGBUS, SIGFPE = 1, 2, 3, 4, 5, 6, 7, 8
SIGKILL, SIGUSR1, SIGSEGV, SIGUSR2, SIGPIPE, SIGALRM, SIGTERM = 9, 10, 11, 12, 13, 14, 15
SIGCHLD, SIGCONT, SIGSTOP, SIGSYS = 17, 18, 19, 31
SIGRTMIN = 32
MAX_QUEUED_SIGNALS = limits.QUEUED_SIGNALS
SIG_DFL, SIG_IGN = 0, 1
SIG_BLOCK, SIG_UNBLOCK, SIG_SETMASK = 0, 1, 2
SA_NOCLDWAIT, SA_SIGINFO, SA_RESTORER, SA_ONSTACK = 2, 4, 0x04000000, 0x08000000
SA_RESTART, SA_NODEFER, SA_RESETHAND = 0x10000000, 0x40000000, 0x80000000
SI_USER, SI_TKILL, CLD_EXITED, CLD_KILLED = 0, -6, 1, 2
ERESTARTSYS, ERESTARTNOHAND = linux_files.ERESTARTSYS, linux_files.ERESTARTNOHAND
STOP_SIGNALS = {SIGSTOP, 20, 21, 22}
DEFAULT_IGNORE = {SIGCHLD, SIGCONT, 23, 28}
SA_NOCLDSTOP, CLD_STOPPED, CLD_CONTINUED = 1, 5, 6
# Taken before others, so a fault is handled before a queued signal.
URGENT = [SIGKILL, SIGSEGV, SIGBUS, SIGILL, SIGTRAP, SIGFPE, SIGSYS]
SS_ONSTACK, SS_DISABLE = 1, 2
MINSIGSTKSZ = 5120
SIGACTION = struct.Struct("<QQQQ")  # handler, flags, restorer, mask
STACK_T = struct.Struct("<QiiQ")     # sp, flags, padding, size
UNBLOCKABLE = (1 << (SIGKILL - 1)) | (1 << (SIGSTOP - 1))


def bit(sig):
    return 1 << (sig - 1)


def siginfo(sig, code, *fields, form="<iI"):
    """A 128-byte siginfo: number, errno, code, then the union's fields."""
    info = bytearray(128)
    struct.pack_into("<iii", info, 0, sig, 0, code)
    struct.pack_into(form, info, 16, *fields)
    return bytes(info)


class Signals:
    """One thread's mask, pending signals, and alternate stack, plus its
    group's actions. saved_mask holds the mask that rt_sigsuspend or ppoll
    replaced for the length of the call."""

    def __init__(self, actions, mask=0):
        self.mask = mask
        self.actions = actions  # signal number -> packed sigaction, shared
        self.altstack = STACK_T.pack(0, SS_DISABLE, 0, 0)
        self.pending = 0
        self.info = {}  # signal number -> siginfo, while pending
        self.saved_mask = None
        # The mask before rt_sigtimedwait unblocked its set, as Linux's
        # real_blocked: ignored signals in it stay pending for the wait.
        self.real_blocked = 0

    def sigaction(self, memory, root, sig, act, oact, size):
        if size != 8 or not 1 <= sig <= 64:
            return -EINVAL
        new = None
        if act:
            if sig in (SIGKILL, SIGSTOP):
                return -EINVAL
            new = memory.read(root, act, SIGACTION.size)
            if new is None:
                return -EFAULT
        if oact and not memory.write(root, oact, self.actions.get(sig, bytes(SIGACTION.size))):
            return -EFAULT
        if new is not None:
            handler, flags, restorer, mask = SIGACTION.unpack(new)
            self.actions[sig] = SIGACTION.pack(handler, flags, restorer, mask & ~UNBLOCKABLE)
        return 0

    def handler(self, sig):
        action = self.actions.get(sig)
        return SIGACTION.unpack(action)[0] if action else SIG_DFL

    def sigprocmask(self, memory, root, how, set_, oldset, size):
        if size != 8:
            return -EINVAL
        change = None
        if set_:
            data = memory.read(root, set_, 8)
            if data is None:
                return -EFAULT
            change = struct.unpack("<Q", data)[0]
            if how not in (SIG_BLOCK, SIG_UNBLOCK, SIG_SETMASK):
                return -EINVAL
        if oldset and not memory.write(root, oldset, struct.pack("<Q", self.mask)):
            return -EFAULT
        if change is not None:
            mask = {SIG_BLOCK: self.mask | change, SIG_UNBLOCK: self.mask & ~change,
                    SIG_SETMASK: change}[how]
            self.mask = mask & ~UNBLOCKABLE
        return 0

    def sigaltstack(self, memory, root, ss, old):
        new = None
        if ss:
            data = memory.read(root, ss, STACK_T.size)
            if data is None:
                return -EFAULT
            sp, flags, _, size = STACK_T.unpack(data)
            if flags & ~(SS_DISABLE | SS_ONSTACK) or flags & SS_DISABLE and flags & SS_ONSTACK:
                return -EINVAL
            if flags & SS_DISABLE:
                new = STACK_T.pack(0, SS_DISABLE, 0, 0)
            elif size < MINSIGSTKSZ:
                return -ENOMEM
            else:
                new = STACK_T.pack(sp, 0, 0, size)
        if old and not memory.write(root, old, self.altstack):
            return -EFAULT
        if new is not None:
            self.altstack = new
        return 0


def ignored(group, sig):
    """Whether sig would be thrown away on arrival. Holds records_lock."""
    action = group.actions.get(sig)
    handler = SIGACTION.unpack(action)[0] if action else SIG_DFL
    if handler == SIG_DFL and group.unkillable:
        return True
    if sig == SIGKILL:
        return False
    return handler == SIG_IGN or handler == SIG_DFL and sig in DEFAULT_IGNORE


def deliverable(thread):
    """Whether a reply to this thread would act on a signal now, or its
    process has gone. Holds records_lock."""
    if thread.dead:
        return True
    if thread.group.stopped:
        return False
    s = thread.signals
    bits = (s.pending | thread.group.pending) & ~s.mask
    return any(bits & bit(sig) and not ignored(thread.group, sig) for sig in range(1, 65))


def enqueue_sig(holder, sig, info):
    """Queues sig on holder (Signals or Group). Standard signals (< 32)
    coalesce; real-time signals (32..64) queue FIFO up to MAX_QUEUED_SIGNALS."""
    if sig < SIGRTMIN:
        if holder.pending & bit(sig):
            return False
        holder.pending |= bit(sig)
        holder.info[sig] = [info]
        return True
    queue = holder.info.setdefault(sig, [])
    if len(queue) >= MAX_QUEUED_SIGNALS:
        return False
    queue.append(info)
    holder.pending |= bit(sig)
    return True


def dequeue_sig(holder, sig):
    """Removes and returns the next siginfo for sig from holder."""
    queue = holder.info.get(sig)
    if not queue:
        holder.pending &= ~bit(sig)
        return b"\0" * 128
    info = queue.pop(0)
    if not queue:
        holder.info.pop(sig, None)
        holder.pending &= ~bit(sig)
    return info


def take(thread):
    """Removes the next signal for the thread to act on: (sig, siginfo) or
    None. Signals that became ignored while blocked are dropped."""
    s, group = thread.signals, thread.group
    while True:
        bits = (s.pending | group.pending) & ~s.mask
        if not bits:
            return None
        sig = next((n for n in URGENT if bits & bit(n)), (bits & -bits).bit_length())
        info = dequeue_sig(s if s.pending & bit(sig) else group, sig)
        if not ignored(group, sig):
            return sig, info


def nudge(thread_id, tgid):
    service.Call.send(REPLY.pack(NUDGE, thread_id, tgid, 0))


def kick(thread):
    """Gets the thread to act on a signal soon. Returns what to run once
    records_lock is released."""
    if thread.cancel:
        cancel, thread.cancel = thread.cancel, None
        return [cancel]
    if thread.call is None:
        # Running, or about to: the kernel will hand it over in a CHECK.
        return [lambda: nudge(thread.tid, thread.group.tgid)]
    return [thread.wake.ring] if thread.wake else []


def job_change(group, sig):
    """Change the whole job's state under records_lock. A nudge forces
    each sibling through CHECK before it can return to user space, even
    when its current syscall has yet to finish."""
    group.stopped = sig in STOP_SIGNALS
    actions = []
    if group.stopped:
        actions = [lambda t=t: nudge(t.tid, group.tgid) for t in service.members(group)]
    else:
        actions, group.parked = group.parked, []
        if sig == SIGKILL:
            return actions
    group.transition = (sig << 8 | 0x7f) if group.stopped else 0xffff
    parent = service.groups.get(group.parent)
    if parent:
        for waiter in list(parent.waiters):
            result = service.reap(parent, waiter)
            if result is not None:
                parent.waiters.remove(waiter)
                actions.append(lambda w=waiter, r=result: w.call.reply(r))
        action = parent.actions.get(SIGCHLD)
        if not action or not SIGACTION.unpack(action)[1] & SA_NOCLDSTOP:
            code = CLD_STOPPED if group.stopped else CLD_CONTINUED
            actions += send_group(parent, SIGCHLD, siginfo(
                SIGCHLD, code, group.tgid, 0, sig, form="<iIi"))
    return actions


def job_signal(group, sig):
    # Generation cancels opposing pending signals, even for blocked CONT.
    if sig in STOP_SIGNALS or sig == SIGCONT:
        discard = STOP_SIGNALS if sig == SIGCONT else {SIGCONT}
        for target in [group] + [t.signals for t in service.members(group)]:
            for other in discard:
                target.pending &= ~bit(other)
                target.info.pop(other, None)
    if group.stopped and sig in (SIGCONT, SIGKILL):
        return job_change(group, sig)
    return []


def send_thread(thread, sig, info):
    return job_signal(thread.group, sig) + queue_thread(thread, sig, info)


def queue_thread(thread, sig, info):
    """Queues a thread-directed signal. Holds records_lock; returns the
    follow-up actions."""
    s = thread.signals
    if sig == 0:
        return []
    if ignored(thread.group, sig) and not (s.mask | s.real_blocked) & bit(sig):
        return []
    if not enqueue_sig(s, sig, info):
        return []
    return linux_events.signal_actions(sig) + ([] if s.mask & bit(sig) else kick(thread))


def send_group(group, sig, info):
    return job_signal(group, sig) + queue_group(group, sig, info)


def queue_group(group, sig, info):
    """Queues a process-directed signal for the first thread that does not
    block it. Holds records_lock; returns the follow-up actions."""
    if sig == 0:
        return []
    found = service.members(group)
    open_to = [thread for thread in found if not thread.signals.mask & bit(sig)]
    # A thread in rt_sigtimedwait for sig takes it first, even when ignored.
    open_to.sort(key=lambda thread: not thread.signals.real_blocked & bit(sig))
    if ignored(group, sig) and (open_to or not found) \
            and not (open_to and open_to[0].signals.real_blocked & bit(sig)):
        return []
    if not enqueue_sig(group, sig, info):
        return []
    return linux_events.signal_actions(sig) + (kick(open_to[0]) if open_to else [])

SIGFRAME_SIZE = 128 + 4560  # siginfo, then ucontext with 4096 reserved bytes
UC_MCONTEXT = 176   # Within the ucontext: fault address, x0-x30, sp, pc, pstate
UC_RESERVED = 464   # The reserved area, holding the FP record
FPSIMD_MAGIC, FPSIMD_SIZE = 0x46508001, 528
MASK64 = (1 << 64) - 1


def deliver(call, thread, result, sig, info, saved_mask):
    """Builds a Linux rt_sigframe on the thread's stack and points its saved
    registers at the handler. Returns the reply's result and operations.
    Holds records_lock."""
    s = thread.signals
    handler, flags, restorer, action_mask = SIGACTION.unpack(s.actions[sig])
    frame, fp = service.memory.frame(call.base), service.memory.fp(call.base)
    regs, sp, pc, pstate = frame[:31], frame[31], frame[32], frame[33]
    if result in (-ERESTARTSYS, -ERESTARTNOHAND):
        # A VFS redirect continues a lookup with no side effects. A signal
        # handler may reuse its staging slot, so resume from the original
        # arguments even if the handler did not request SA_RESTART.
        if result == -ERESTARTSYS and (flags & SA_RESTART or getattr(call, "redirected", 0)):
            result, pc = linux_files.signed(call.args[0]), pc - 4
        else:
            result = -EINTR
    regs[0] = result & MASK64
    alt_sp, alt_flags, _, alt_size = STACK_T.unpack(s.altstack)
    enabled = not alt_flags & SS_DISABLE
    on_alt = enabled and alt_sp < sp <= alt_sp + alt_size
    top = alt_sp + alt_size if flags & SA_ONSTACK and enabled and not on_alt else sp
    base = (top - SIGFRAME_SIZE - 16) & ~15
    fault_address = struct.unpack_from("<Q", info, 16)[0] if sig in URGENT[1:] else 0
    uc = bytearray(4560)
    struct.pack_into("<QQ", uc, 0, 0, 0)
    uc[16:40] = STACK_T.pack(alt_sp, (SS_ONSTACK if on_alt else 0) | (alt_flags & SS_DISABLE), 0, alt_size)
    struct.pack_into("<Q", uc, 40, s.mask if saved_mask is None else saved_mask)
    struct.pack_into("<Q31QQQQ", uc, UC_MCONTEXT, fault_address, *regs, sp, pc, pstate)
    struct.pack_into("<IIII64Q", uc, UC_RESERVED, FPSIMD_MAGIC, FPSIMD_SIZE, fp[65] & 0xFFFFFFFF,
                     fp[64] & 0xFFFFFFFF, *fp[:64])
    record = struct.pack("<QQ", regs[29], regs[30])
    if not service.memory.write(call.root, base, info + bytes(uc) + record):
        return result, [(KILL, 0, SIGSEGV, 0)]  # No room for the frame.
    regs[0], regs[1], regs[2] = sig, base, base + 128
    regs[29], regs[30] = base + SIGFRAME_SIZE, restorer if flags & SA_RESTORER else linux_exec.TRAMPOLINE
    service.memory.set_frame(call.base, regs + [base, handler, pstate, frame[34]])
    s.mask = (s.mask | action_mask | (0 if flags & SA_NODEFER else bit(sig))) & ~UNBLOCKABLE
    if flags & SA_RESETHAND:
        del s.actions[sig]
    return sig, []


def on_return(call, result, ops):
    """Acts on a pending signal as the call returns: a handler frame, a
    restart, or the end of the process. Returns the result and operations."""
    with service.records_lock:
        thread = service.threads.get(call.tid)
        if thread is None or thread.group.tgid != call.tgid:
            return result, ops
        if thread.call is call:
            thread.call = thread.cancel = None
        if (call.number == 94 and call.continuation != SECCOMP_HANDOFF) or any(op[0] in (EXEC, KILL) for op in ops):
            return result, ops
        if any(op[0] in (FORK, SPAWN) for op in ops):
            if deliverable(thread):
                call.actions = list(call.actions) + [lambda: nudge(thread.tid, thread.group.tgid)]
            return result, ops
        s = thread.signals
        picked = None if thread.group.stopped else take(thread)
        if picked and picked[0] in STOP_SIGNALS and s.handler(picked[0]) == SIG_DFL:
            call.actions = job_change(thread.group, picked[0])
            picked = None
        saved_mask, s.saved_mask = s.saved_mask, None
        if picked is None:
            if saved_mask is not None:
                s.mask = saved_mask
            if result in (-ERESTARTSYS, -ERESTARTNOHAND) and call.number < CHECK and call.number != 139:
                # Nothing to handle: run the call again.
                frame = service.memory.frame(call.base)
                frame[32] -= 4
                service.memory.set_frame(call.base, frame)
                result = linux_files.signed(call.args[0])
            return result, ops
        sig, info = picked
        if s.handler(sig) == SIG_DFL:
            return result, list(ops) + [(KILL, 0, sig, 0)]
        result, extra = deliver(call, thread, result, sig, info, saved_mask)
        return result, list(ops) + extra


def sigreturn(call, thread):
    """Restores the registers, FP state, and mask a handler's frame saved."""
    frame = service.memory.frame(call.base)
    sp = frame[31]
    data = service.memory.read(call.root, sp, SIGFRAME_SIZE) if sp % 16 == 0 else None
    if data is None:
        call.reply(0, [(KILL, 0, SIGSEGV, 0)])
        return None
    uc = data[128:]
    mask = struct.unpack_from("<Q", uc, 40)[0]
    values = struct.unpack_from("<31QQQQ", uc, UC_MCONTEXT + 8)
    # Only the condition flags come from the frame; EL0 cannot raise its level.
    pstate = values[33] & 0xF000_0000 | frame[33] & ~0xF000_0000 & MASK64
    service.memory.set_frame(call.base, list(values[:33]) + [pstate, frame[34]])
    magic, size, fpsr, fpcr = struct.unpack_from("<IIII", uc, UC_RESERVED)
    if magic == FPSIMD_MAGIC and size == FPSIMD_SIZE:
        vregs = struct.unpack_from("<64Q", uc, UC_RESERVED + 16)
        service.memory.set_fp(call.base, list(vregs) + [fpcr, fpsr])
    with service.records_lock:
        thread.signals.mask = mask & ~UNBLOCKABLE
    return linux_files.signed(values[0])


def lazy_flags(root, va, write):
    """Page flags for filling va on behalf of the call this worker handles,
    if va is an untouched page of a demand-paged area of its own process."""
    call = getattr(linux_proc.caller, "call", None)
    if call is None or call.root != root:
        return None
    group = service.groups.get(call.tgid)
    return group.space.lazy_flags(va, write) if group is not None else None


def fault(call, thread):
    """A synchronous exception: queues the matching signal, which a handler
    may catch. Like Linux, a blocked or ignored one takes its default action."""
    esr, address = call.args[0], call.args[1]
    frame = service.memory.frame(call.base)
    kind = esr >> 26
    if kind in (0x20, 0x24) and esr & 0x3C == 0x04:
        # A translation fault below the mapped stack grows it, or demand-maps
        # a page of a lazy MAP_SHARED area, and the instruction runs again.
        group = thread.group
        is_write = bool(kind == 0x24 and (esr & (1 << 6)))
        with group.lock, linux_shared.LOCK:
            space = group.space
            space.ops = []
            if (kind == 0x24 and space.grow_stack(address)) or space.fault_shared(address, is_write):
                call.reply(linux_files.signed(frame[0]), space.ops)
                return None
            flags = space.lazy_flags(address, is_write, execute=kind == 0x20)
        # Fill outside the locks: the vCPU answers while others may wait on them.
        if flags and service.memory.populate(call.root, address, flags):
            call.reply(linux_files.signed(frame[0]), [])
            return None
    if kind in (0x20, 0x21, 0x24, 0x25):
        sig, code = SIGSEGV, 2 if esr & 0x3C == 0x0C else 1  # SEGV_ACCERR or SEGV_MAPERR
    elif kind in (0x22, 0x26):
        sig, code, address = SIGBUS, 1, frame[32] if kind == 0x22 else frame[31]
    elif kind == 0x3C:
        sig, code, address = SIGTRAP, 1, frame[32]
    elif kind == 0x2C:
        sig, code, address = SIGFPE, 0, frame[32]
    else:
        sig, code, address = SIGILL, 1, frame[32]
    with service.records_lock:
        s = thread.signals
        if s.mask & bit(sig) or s.handler(sig) == SIG_IGN:
            s.actions.pop(sig, None)
            s.mask &= ~bit(sig)
        if s.handler(sig) == SIG_DFL:
            thread.group.unkillable = False  # Even PID 1 dies of an unhandled fault.
        s.pending |= bit(sig)
        s.info[sig] = [siginfo(sig, code, address, form="<Q")]
    return linux_files.signed(frame[0])


def suspend(call, thread):
    """rt_sigsuspend: waits under a temporary mask until a signal is acted on."""
    if call.args[1] != 8:
        return -EINVAL
    data = service.memory.read(call.root, call.args[0], 8)
    if data is None:
        return -EFAULT
    with service.records_lock:
        s = thread.signals
        s.saved_mask, s.mask = s.mask, struct.unpack("<Q", data)[0] & ~UNBLOCKABLE
    service.block(call, lambda: call.reply(-ERESTARTNOHAND))
    return None


def timed_wait(call, thread):
    """rt_sigtimedwait: takes a pending signal from the set, or waits for one.
    As on Linux, the set is unblocked for the wait, so a signal in it wakes
    the thread and is taken here instead of being handled. Any other signal
    ends the wait with -EINTR, and its handler runs on return."""
    set_, info_at, timeout, size = call.args[:4]
    if size != 8:
        return -EINVAL
    data = service.memory.read(call.root, set_, 8)
    if data is None:
        return -EFAULT
    wanted = struct.unpack("<Q", data)[0] & ~UNBLOCKABLE
    nanoseconds = service.read_timespec(call.root, timeout) if timeout else None
    if nanoseconds is not None and nanoseconds < 0:
        return nanoseconds

    def taken():
        """The first pending signal in the set, dequeued. Holds records_lock."""
        s, group = thread.signals, thread.group
        for holder in (s, group):
            bits = holder.pending & wanted
            if bits:
                sig = (bits & -bits).bit_length()
                return sig, dequeue_sig(holder, sig)
        return None

    def answer(picked):
        if picked is None:
            return -EAGAIN
        sig, info = picked
        if info_at and not service.memory.write(call.root, info_at, info):
            return -EFAULT
        return sig

    with service.records_lock:
        picked = taken()
        if picked is not None or nanoseconds == 0:
            return answer(picked)
        s = thread.signals
        s.saved_mask, s.mask = s.mask, s.mask & ~wanted
        s.real_blocked = s.saved_mask & wanted
    done = []

    def finish(timed_out):
        with service.records_lock:
            if done:
                return
            done.append(True)
            s.real_blocked = 0
            if thread.cancel is woken:
                thread.cancel = None
            picked = None if timed_out else taken()
            if timed_out or picked is not None:
                s.mask, s.saved_mask = s.saved_mask, None
        if timed_out or picked is not None:
            call.reply(answer(picked))
        else:
            call.reply(-EINTR)  # on_return runs the handler and restores the mask.

    def woken():
        finish(False)
    if nanoseconds is not None:
        service.timers.add(time.monotonic_ns() + nanoseconds, lambda: finish(True))
    service.block(call, woken)
    return None


def may_signal(sender, target, sig):
    """Linux's kill permission: root (or userns root over a descendant userns),
    a matching real or effective uid against the target's real or saved uid,
    or SIGCONT within a session. Holds records_lock."""
    if sender.euid == 0 or sig == SIGCONT and sender.sid == target.sid:
        return True
    if sender.ns.user.view_uid(sender.euid) == 0 and sender.ns.user.is_ancestor_of(target.ns.user):
        return True
    return bool({sender.ruid, sender.euid} & {target.ruid, target.suid})


def _can_force_init_signal(sender, target, sig):
    """Whether a signal from sender to a non-root PID 1 target forces delivery
    (SIGKILL/SIGSTOP from an ancestor PID namespace)."""
    if not target.unkillable or target.ns.pid.parent is None:
        return False
    if sig not in (SIGKILL, SIGSTOP):
        return False
    return sender.ns.pid is not target.ns.pid and sender.ns.pid.is_ancestor_of(target.ns.pid)


def signal_calls(call, thread):
    """kill, tkill, tgkill, rt_sigpending, rt_sigqueueinfo, and rt_tgsigqueueinfo."""
    number, args = call.number, call.args
    if number == 136:
        if args[1] > 8:
            return -EINVAL
        with service.records_lock:
            s = thread.signals
            pending = (s.pending | thread.group.pending) & s.mask
        return 0 if service.memory.write(call.root, args[0], struct.pack("<Q", pending)[:args[1]]) else -EFAULT
    if number in (138, 240):
        sig = args[1 if number == 138 else 2] & 0xFFFFFFFF
        uinfo_addr = args[2 if number == 138 else 3]
        if sig > 64:
            return -EINVAL
        raw = service.memory.read(call.root, uinfo_addr, 128)
        if raw is None:
            return -EFAULT
        si_code = struct.unpack_from("<i", raw, 8)[0]
        info = struct.pack("<i", sig) + raw[4:]
        actions = []
        with service.records_lock:
            pns = thread.group.ns.pid
            if number == 138:
                local_tgid = linux_files.signed(args[0], 32)
                if local_tgid <= 0:
                    return -ESRCH
                tgid = pns.to_global(local_tgid)
                if tgid is None:
                    return -ESRCH
                target = service.groups.get(tgid)
                if target is None:
                    zombies = [c for g in service.groups.values() for c in g.children.values()
                               if c.status is not None and c.tgid == tgid]
                    return 0 if zombies else -ESRCH
                if (si_code >= 0 or si_code == SI_TKILL) and tgid != call.tgid:
                    return -EPERM
                if not may_signal(thread.group, target, sig):
                    return -EPERM
                if sig:
                    if sig >= SIGRTMIN and len(target.info.get(sig, ())) >= MAX_QUEUED_SIGNALS:
                        return -EAGAIN
                    if _can_force_init_signal(thread.group, target, sig):
                        target.unkillable = False
                    actions = send_group(target, sig, info)
            else:
                local_tgid = linux_files.signed(args[0], 32)
                local_tid = linux_files.signed(args[1], 32)
                if local_tgid <= 0 or local_tid <= 0:
                    return -EINVAL
                tgid = pns.to_global(local_tgid)
                tid = pns.to_global(local_tid)
                target = service.threads.get(tid) if tid is not None else None
                if target is None or target.group.tgid != tgid:
                    return -ESRCH
                if (si_code >= 0 or si_code == SI_TKILL) and tid != call.tid:
                    return -EPERM
                if not may_signal(thread.group, target.group, sig):
                    return -EPERM
                if sig:
                    if sig >= SIGRTMIN and len(target.signals.info.get(sig, ())) >= MAX_QUEUED_SIGNALS:
                        return -EAGAIN
                    if _can_force_init_signal(thread.group, target.group, sig):
                        target.group.unkillable = False
                    actions = send_thread(target, sig, info)
        service.run(actions)
        return 0
    sig = args[{129: 1, 130: 1, 131: 2}[number]] & 0xFFFFFFFF
    if sig > 64:
        return -EINVAL
    actions = []
    with service.records_lock:
        group = thread.group
        pns = group.ns.pid
        if number == 129:
            pid = linux_files.signed(args[0], 32)
            if pid > 0:
                tgid = pns.to_global(pid)
                targets = [service.groups[tgid]] if (tgid is not None and tgid in service.groups) else []
            elif pid == -1:
                targets = [g for g in service.groups.values()
                           if pns.to_local(g.tgid) > 1 and g is not group]
            else:
                pgid = group.pgid if pid == 0 else pns.to_global(-pid)
                targets = ([g for g in service.groups.values() if g.pgid == pgid and pns.to_local(g.tgid) > 0]
                           if pgid is not None else [])
            if not targets:
                # A zombie keeps its PID and process group until it is
                # reaped: signalling it succeeds and does nothing.
                zombies = [c for g in service.groups.values() for c in g.children.values()
                           if c.status is not None and pns.to_local(c.tgid) > 0]
                if pid > 0:
                    zombies = [c for c in zombies if c.tgid == tgid]
                elif pid == -1:
                    zombies = []
                else:
                    zombies = [c for c in zombies if pgid is not None and c.pgid == pgid]
                return 0 if zombies else -ESRCH
            targets = [target for target in targets if may_signal(group, target, sig)]
            if not targets:
                return -EPERM
            for target in targets:
                if _can_force_init_signal(group, target, sig):
                    target.unkillable = False
                sender_local = target.ns.pid.to_local(call.tgid)
                info = siginfo(sig, SI_USER, sender_local, target.ns.user.view_uid(group.ruid))
                actions += send_group(target, sig, info)
        else:
            local_tid = linux_files.signed(args[1 if number == 131 else 0], 32)
            local_tgid = linux_files.signed(args[0], 32) if number == 131 else 0
            if local_tid <= 0 or number == 131 and local_tgid <= 0:
                return -EINVAL
            tid = pns.to_global(local_tid)
            tgid = pns.to_global(local_tgid) if number == 131 else None
            target = service.threads.get(tid) if tid is not None else None
            if target is None or number == 131 and target.group.tgid != tgid:
                return -ESRCH
            if not may_signal(group, target.group, sig):
                return -EPERM
            if _can_force_init_signal(group, target.group, sig):
                target.group.unkillable = False
            sender_local = target.group.ns.pid.to_local(call.tgid)
            actions = send_thread(target, sig, siginfo(sig, SI_TKILL, sender_local,
                                                       target.group.ns.user.view_uid(group.ruid)))
    service.run(actions)
    return 0
