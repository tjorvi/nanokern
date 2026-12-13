"""System V semaphores (semget, semctl, semop, semtimedop) and message queues
(msgget, msgctl, msgsnd, msgrcv).
"""
import struct
import threading
import time

from fs import files as linux_files

EPERM, ENOENT, E2BIG, EAGAIN, EFAULT, EEXIST, EINVAL, ENOSPC, ERANGE = 1, 2, 7, 11, 14, 17, 22, 28, 34
ENOMSG, EIDRM = 42, 43
ERESTARTSYS, ERESTARTNOHAND = linux_files.ERESTARTSYS, linux_files.ERESTARTNOHAND

IPC_PRIVATE, IPC_CREAT, IPC_EXCL, IPC_NOWAIT = 0, 0o1000, 0o2000, 0o4000
IPC_RMID, IPC_SET, IPC_STAT, IPC_INFO, IPC_64 = 0, 1, 2, 3, 0x100

# Semaphore commands and flags.
GETPID, GETVAL, GETALL, GETNCNT, GETZCNT, SETVAL, SETALL = 11, 12, 13, 14, 15, 16, 17
SEM_STAT, SEM_INFO, SEM_STAT_ANY = 18, 19, 20
SEM_UNDO = 0o10000
SEMVMX = 32767
SEMMSL = 32000

# Message queue commands and flags.
MSG_STAT, MSG_INFO, MSG_STAT_ANY = 11, 12, 13
MSG_NOERROR, MSG_EXCEPT = 0o10000, 0o20000
MSGMAX = 8192
MSGMNB = 16384

SEMBUF = struct.Struct("<Hhh")
SEMID_DS = struct.Struct("<i5IH6x16xqqQQQ")
SEMINFO = struct.Struct("<10i")
MSQID_DS = struct.Struct("<i5IH6x16x3q3Q2i2Q")
MSGINFO = struct.Struct("<8i")

service = None


def init(svc):
    global service
    service = svc


class SemSet:
    def __init__(self, semid, key, nsems, mode, now):
        self.semid = semid
        self.key = key
        self.nsems = nsems
        self.mode = mode & 0o777
        self.uid = self.gid = 0
        self.otime = 0
        self.ctime = now
        self.vals = [0] * nsems
        self.pids = [0] * nsems
        self.waiters = []  # [SemWaiter]
        self.removed = False


class SemWaiter:
    def __init__(self, call, semset, ops, has_timeout):
        self.call = call
        self.semset = semset
        self.ops = ops
        self.has_timeout = has_timeout
        self.done = False


def _try_semops(ipc, semset, ops, tgid, now):
    """Attempts to apply ops atomically under ipc.sysv_lock. Returns 0 on success,
    None if must wait, or a negative errno."""
    deltas = {}
    for sem_num, sem_op, sem_flg in ops:
        if sem_num >= semset.nsems:
            return -EINVAL
        cur = semset.vals[sem_num] + deltas.get(sem_num, 0)
        if sem_op > 0:
            if cur + sem_op > SEMVMX:
                return -ERANGE
            deltas[sem_num] = deltas.get(sem_num, 0) + sem_op
        elif sem_op < 0:
            if cur + sem_op < 0:
                return -EAGAIN if (sem_flg & IPC_NOWAIT) else None
            deltas[sem_num] = deltas.get(sem_num, 0) + sem_op
        else:
            if cur != 0:
                return -EAGAIN if (sem_flg & IPC_NOWAIT) else None
    # Commit all operations atomically.
    for sem_num, delta in deltas.items():
        semset.vals[sem_num] += delta
    for sem_num, sem_op, sem_flg in ops:
        semset.pids[sem_num] = tgid
        if (sem_flg & SEM_UNDO) and sem_op != 0:
            per_proc = ipc.sem_undos.setdefault(tgid, {})
            key = (semset.semid, sem_num)
            new_adj = per_proc.get(key, 0) - sem_op
            if new_adj:
                per_proc[key] = new_adj
            else:
                per_proc.pop(key, None)
    semset.otime = now
    return 0


def _wake_sem_waiters(ipc, semset, now):
    """Retries waiting semop callers under ipc.sysv_lock; returns [(call, result)] to reply."""
    replies = []
    progress = True
    while progress and semset.waiters:
        progress = False
        for waiter in list(semset.waiters):
            if waiter.done:
                semset.waiters.remove(waiter)
                continue
            res = _try_semops(ipc, semset, waiter.ops, waiter.call.tgid, now)
            if res is not None:
                waiter.done = True
                semset.waiters.remove(waiter)
                replies.append((waiter.call, res))
                if res == 0:
                    progress = True
    return replies


def semget(ipc, call, key, nsems, flags):
    key = linux_files.signed(key, 32)
    nsems = linux_files.signed(nsems, 32)
    flags &= 0xFFFFFFFF
    now = int(time.time())
    with ipc.sysv_lock:
        if key != IPC_PRIVATE:
            for semid, ss in ipc.sem_sets.items():
                if ss.key == key:
                    if (flags & IPC_CREAT) and (flags & IPC_EXCL):
                        return -EEXIST
                    if nsems < 0 or nsems > ss.nsems:
                        return -EINVAL
                    return semid
            if not (flags & IPC_CREAT):
                return -ENOENT
        if not 1 <= nsems <= SEMMSL:
            return -EINVAL
        semid = ipc.next_semid
        ipc.next_semid += 1
        ipc.sem_sets[semid] = SemSet(semid, key, nsems, flags, now)
        return semid


def semctl(ipc, call, semid, semnum, cmd, arg):
    semid = linux_files.signed(semid, 32)
    semnum = linux_files.signed(semnum, 32)
    cmd = (cmd & 0xFFFFFFFF) & ~IPC_64
    now = int(time.time())
    replies = []
    with ipc.sysv_lock:
        if cmd in (IPC_INFO, SEM_INFO):
            if not arg:
                return -EFAULT
            total_sems = sum(ss.nsems for ss in ipc.sem_sets.values())
            data = SEMINFO.pack(0, 32000, 32000, 32000, SEMMSL, 500, 32000, 32000, SEMVMX, SEMVMX)
            if cmd == SEM_INFO:
                data = SEMINFO.pack(0, 32000, 32000, len(ipc.sem_sets), SEMMSL, 500, 32000, total_sems, SEMVMX, SEMVMX)
            if not service.memory.write(call.root, arg, data):
                return -EFAULT
            return max(ipc.sem_sets, default=0)
        ss = ipc.sem_sets.get(semid)
        if ss is None:
            return -EINVAL
        if cmd in (IPC_STAT, SEM_STAT, SEM_STAT_ANY):
            if not arg:
                return -EFAULT
            data = SEMID_DS.pack(ss.key, ss.uid, ss.gid, 0, 0, ss.mode, 0,
                                 ss.otime, ss.ctime, ss.nsems, 0, 0)
            if not service.memory.write(call.root, arg, data):
                return -EFAULT
            return semid if cmd in (SEM_STAT, SEM_STAT_ANY) else 0
        if cmd == IPC_SET:
            if not arg:
                return -EFAULT
            raw = service.memory.read(call.root, arg, SEMID_DS.size)
            if raw is None:
                return -EFAULT
            _, uid, gid, _, _, mode = struct.unpack_from("<i5I", raw)
            ss.uid, ss.gid, ss.mode, ss.ctime = uid, gid, mode & 0o777, now
            return 0
        if cmd == IPC_RMID:
            del ipc.sem_sets[semid]
            ss.removed = True
            for waiter in ss.waiters:
                if not waiter.done:
                    waiter.done = True
                    replies.append((waiter.call, -EIDRM))
            ss.waiters.clear()
            for per_proc in ipc.sem_undos.values():
                for k in [k for k in per_proc if k[0] == semid]:
                    del per_proc[k]
            result = 0
        elif cmd == GETALL:
            if not arg:
                return -EFAULT
            data = struct.pack(f"<{ss.nsems}H", *ss.vals)
            return 0 if service.memory.write(call.root, arg, data) else -EFAULT
        elif cmd == SETALL:
            if not arg:
                return -EFAULT
            raw = service.memory.read(call.root, arg, 2 * ss.nsems)
            if raw is None:
                return -EFAULT
            vals = list(struct.unpack(f"<{ss.nsems}H", raw))
            if any(v > SEMVMX for v in vals):
                return -ERANGE
            ss.vals = vals
            ss.ctime = now
            for per_proc in ipc.sem_undos.values():
                for k in [k for k in per_proc if k[0] == semid]:
                    del per_proc[k]
            replies = _wake_sem_waiters(ipc, ss, now)
            result = 0
        elif cmd in (GETVAL, SETVAL, GETPID, GETNCNT, GETZCNT):
            if not 0 <= semnum < ss.nsems:
                return -EINVAL
            if cmd == GETVAL:
                return ss.vals[semnum]
            if cmd == GETPID:
                return ss.pids[semnum]
            if cmd == GETNCNT:
                return sum(1 for w in ss.waiters if any(n == semnum and op < 0 for n, op, _ in w.ops))
            if cmd == GETZCNT:
                return sum(1 for w in ss.waiters if any(n == semnum and op == 0 for n, op, _ in w.ops))
            val = linux_files.signed(arg, 32)
            if not 0 <= val <= SEMVMX:
                return -ERANGE
            ss.vals[semnum] = val
            ss.ctime = now
            for per_proc in ipc.sem_undos.values():
                per_proc.pop((semid, semnum), None)
            replies = _wake_sem_waiters(ipc, ss, now)
            result = 0
        else:
            return -EINVAL
    for c, r in replies:
        c.reply(r)
    return result


def semtimedop(ipc, call, semid, sops_addr, nsops, timeout_addr=0):
    semid = linux_files.signed(semid, 32)
    if nsops == 0 or nsops > 500:
        return -EINVAL if nsops == 0 else -E2BIG
    raw = service.memory.read(call.root, sops_addr, SEMBUF.size * nsops)
    if raw is None:
        return -EFAULT
    ops = [SEMBUF.unpack_from(raw, i * SEMBUF.size) for i in range(nsops)]
    deadline = None
    if timeout_addr:
        ns = service.read_timespec(call.root, timeout_addr)
        if ns < 0:
            return ns
        deadline = time.monotonic_ns() + ns
    now = int(time.time())
    replies = []
    with ipc.sysv_lock:
        ss = ipc.sem_sets.get(semid)
        if ss is None:
            return -EINVAL
        res = _try_semops(ipc, ss, ops, call.tgid, now)
        if res is not None:
            if res == 0:
                replies = _wake_sem_waiters(ipc, ss, now)
            result = res
        elif deadline is not None and deadline <= time.monotonic_ns():
            return -EAGAIN
        else:
            waiter = SemWaiter(call, ss, ops, deadline is not None)
            ss.waiters.append(waiter)
            result = None
    for c, r in replies:
        c.reply(r)
    if result is not None:
        return result

    def cancel(code):
        with ipc.sysv_lock:
            if waiter.done:
                return
            waiter.done = True
            if waiter in ss.waiters:
                ss.waiters.remove(waiter)
        call.reply(code)

    if deadline is not None:
        service.timers.add(deadline, lambda: cancel(-EAGAIN))
    service.block(call, lambda: cancel(-ERESTARTNOHAND if deadline is not None else -ERESTARTSYS))
    return None


class MsgQueue:
    def __init__(self, msqid, key, mode, now):
        self.msqid = msqid
        self.key = key
        self.mode = mode & 0o777
        self.uid = self.gid = 0
        self.stime = self.rtime = 0
        self.ctime = now
        self.qbytes = MSGMNB
        self.cbytes = 0
        self.lspid = self.lrpid = 0
        self.messages = []   # [(mtype, bytes)]
        self.senders = []    # [MsgSendWaiter]
        self.receivers = []  # [MsgRecvWaiter]
        self.removed = False


class MsgSendWaiter:
    def __init__(self, call, mq, mtype, payload):
        self.call, self.mq, self.mtype, self.payload = call, mq, mtype, payload
        self.done = False


class MsgRecvWaiter:
    def __init__(self, call, mq, msgp, msgsz, msgtyp, flags):
        self.call, self.mq, self.msgp, self.msgsz, self.msgtyp, self.flags = (
            call, mq, msgp, msgsz, msgtyp, flags)
        self.done = False


def _match_msg(messages, msgtyp, flags):
    if not messages:
        return None
    if msgtyp == 0:
        return 0
    if msgtyp > 0:
        want_except = bool(flags & MSG_EXCEPT)
        for i, (mtype, _) in enumerate(messages):
            if (mtype != msgtyp) if want_except else (mtype == msgtyp):
                return i
        return None
    limit = -msgtyp
    best_i = best_t = None
    for i, (mtype, _) in enumerate(messages):
        if mtype <= limit and (best_t is None or mtype < best_t):
            best_i, best_t = i, mtype
    return best_i


def _try_recv(mq, call, msgp, msgsz, msgtyp, flags, now):
    idx = _match_msg(mq.messages, msgtyp, flags)
    if idx is None:
        return None
    mtype, payload = mq.messages[idx]
    if len(payload) > msgsz and not (flags & MSG_NOERROR):
        return -E2BIG
    out = payload[:msgsz]
    if not service.memory.write(call.root, msgp, struct.pack("<q", mtype) + out):
        return -EFAULT
    mq.messages.pop(idx)
    mq.cbytes -= len(payload)
    mq.rtime = now
    mq.lrpid = call.tgid
    return len(out)


def _wake_msg_waiters(mq, now):
    replies = []
    progress = True
    while progress:
        progress = False
        for sw in list(mq.senders):
            if sw.done:
                mq.senders.remove(sw)
                continue
            if mq.cbytes + len(sw.payload) <= mq.qbytes or (not mq.messages and len(sw.payload) <= mq.qbytes):
                mq.messages.append((sw.mtype, sw.payload))
                mq.cbytes += len(sw.payload)
                mq.stime = now
                mq.lspid = sw.call.tgid
                sw.done = True
                mq.senders.remove(sw)
                replies.append((sw.call, 0))
                progress = True
        for rw in list(mq.receivers):
            if rw.done:
                mq.receivers.remove(rw)
                continue
            res = _try_recv(mq, rw.call, rw.msgp, rw.msgsz, rw.msgtyp, rw.flags, now)
            if res is not None:
                rw.done = True
                mq.receivers.remove(rw)
                replies.append((rw.call, res))
                if res >= 0:
                    progress = True
    return replies


def msgget(ipc, call, key, flags):
    key = linux_files.signed(key, 32)
    flags &= 0xFFFFFFFF
    now = int(time.time())
    with ipc.sysv_lock:
        if key != IPC_PRIVATE:
            for msqid, mq in ipc.msg_queues.items():
                if mq.key == key:
                    if (flags & IPC_CREAT) and (flags & IPC_EXCL):
                        return -EEXIST
                    return msqid
            if not (flags & IPC_CREAT):
                return -ENOENT
        msqid = ipc.next_msqid
        ipc.next_msqid += 1
        ipc.msg_queues[msqid] = MsgQueue(msqid, key, flags, now)
        return msqid


def msgctl(ipc, call, msqid, cmd, buf):
    msqid = linux_files.signed(msqid, 32)
    cmd = (cmd & 0xFFFFFFFF) & ~IPC_64
    now = int(time.time())
    replies = []
    with ipc.sysv_lock:
        if cmd in (IPC_INFO, MSG_INFO):
            if not buf:
                return -EFAULT
            if cmd == MSG_INFO:
                total_msgs = sum(len(q.messages) for q in ipc.msg_queues.values())
                total_bytes = sum(q.cbytes for q in ipc.msg_queues.values())
                data = MSGINFO.pack(len(ipc.msg_queues), total_msgs, MSGMAX, MSGMNB, 32000, 0, total_bytes, 16)
            else:
                data = MSGINFO.pack(2048, 2048, MSGMAX, MSGMNB, 32000, 16, 16384, 16)
            if not service.memory.write(call.root, buf, data):
                return -EFAULT
            return max(ipc.msg_queues, default=0)
        mq = ipc.msg_queues.get(msqid)
        if mq is None:
            return -EINVAL
        if cmd in (IPC_STAT, MSG_STAT, MSG_STAT_ANY):
            if not buf:
                return -EFAULT
            data = MSQID_DS.pack(mq.key, mq.uid, mq.gid, 0, 0, mq.mode, 0,
                                 mq.stime, mq.rtime, mq.ctime, mq.cbytes, len(mq.messages),
                                 mq.qbytes, mq.lspid, mq.lrpid, 0, 0)
            if not service.memory.write(call.root, buf, data):
                return -EFAULT
            return msqid if cmd in (MSG_STAT, MSG_STAT_ANY) else 0
        if cmd == IPC_SET:
            if not buf:
                return -EFAULT
            raw = service.memory.read(call.root, buf, MSQID_DS.size)
            if raw is None:
                return -EFAULT
            fields = MSQID_DS.unpack(raw)
            mq.uid, mq.gid, mq.mode, mq.qbytes, mq.ctime = fields[1], fields[2], fields[5] & 0o777, fields[12], now
            replies = _wake_msg_waiters(mq, now)
            result = 0
        elif cmd == IPC_RMID:
            del ipc.msg_queues[msqid]
            mq.removed = True
            for w in mq.senders + mq.receivers:
                if not w.done:
                    w.done = True
                    replies.append((w.call, -EIDRM))
            mq.senders.clear()
            mq.receivers.clear()
            result = 0
        else:
            return -EINVAL
    for c, r in replies:
        c.reply(r)
    return result


def msgsnd(ipc, call, msqid, msgp, msgsz, flags):
    msqid = linux_files.signed(msqid, 32)
    flags &= 0xFFFFFFFF
    if msgsz > MSGMAX:
        return -EINVAL
    raw = service.memory.read(call.root, msgp, 8 + msgsz)
    if raw is None:
        return -EFAULT
    mtype = struct.unpack_from("<q", raw, 0)[0]
    if mtype <= 0:
        return -EINVAL
    payload = raw[8:]
    now = int(time.time())
    replies = []
    with ipc.sysv_lock:
        mq = ipc.msg_queues.get(msqid)
        if mq is None:
            return -EINVAL
        if mq.cbytes + msgsz <= mq.qbytes or (not mq.messages and msgsz <= mq.qbytes):
            mq.messages.append((mtype, payload))
            mq.cbytes += msgsz
            mq.stime = now
            mq.lspid = call.tgid
            replies = _wake_msg_waiters(mq, now)
            result = 0
        elif flags & IPC_NOWAIT:
            return -EAGAIN
        else:
            waiter = MsgSendWaiter(call, mq, mtype, payload)
            mq.senders.append(waiter)
            result = None
    for c, r in replies:
        c.reply(r)
    if result is not None:
        return result

    def cancel():
        with ipc.sysv_lock:
            if waiter.done:
                return
            waiter.done = True
            if waiter in mq.senders:
                mq.senders.remove(waiter)
        call.reply(-ERESTARTSYS)

    service.block(call, cancel)
    return None


def msgrcv(ipc, call, msqid, msgp, msgsz, msgtyp, flags):
    msqid = linux_files.signed(msqid, 32)
    msgtyp = linux_files.signed(msgtyp, 64)
    flags &= 0xFFFFFFFF
    now = int(time.time())
    replies = []
    with ipc.sysv_lock:
        mq = ipc.msg_queues.get(msqid)
        if mq is None:
            return -EINVAL
        res = _try_recv(mq, call, msgp, msgsz, msgtyp, flags, now)
        if res is not None:
            if res >= 0:
                replies = _wake_msg_waiters(mq, now)
            result = res
        elif flags & IPC_NOWAIT:
            return -ENOMSG
        else:
            waiter = MsgRecvWaiter(call, mq, msgp, msgsz, msgtyp, flags)
            mq.receivers.append(waiter)
            result = None
    for c, r in replies:
        c.reply(r)
    if result is not None:
        return result

    def cancel():
        with ipc.sysv_lock:
            if waiter.done:
                return
            waiter.done = True
            if waiter in mq.receivers:
                mq.receivers.remove(waiter)
        call.reply(-ERESTARTSYS)

    service.block(call, cancel)
    return None


def forget(ipc, tgid):
    """Applies SEM_UNDO adjustments when a process exits."""
    now = int(time.time())
    replies = []
    with ipc.sysv_lock:
        per_proc = ipc.sem_undos.pop(tgid, None)
        if not per_proc:
            return
        touched = set()
        for (semid, semnum), adj in per_proc.items():
            ss = ipc.sem_sets.get(semid)
            if ss is None or semnum >= ss.nsems:
                continue
            ss.vals[semnum] = max(0, min(SEMVMX, ss.vals[semnum] + adj))
            ss.otime = now
            touched.add(ss)
        for ss in touched:
            replies += _wake_sem_waiters(ipc, ss, now)
    for c, r in replies:
        c.reply(r)
