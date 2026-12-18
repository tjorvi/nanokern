"""Credentials and capabilities: user and group IDs, supplementary groups,
capget and capset."""
import struct

from abi import EFAULT, EINVAL, ENOSYS, EPERM, ESRCH
from fs import files as linux_files
from process.lifecycle import ALL_CAPS

service = None  # The service's main module, set before it serves.


CAP_SETGID, CAP_SETUID, CAP_SYS_ADMIN = 6, 7, 21


def has_cap(thread, cap):
    return bool(thread.caps[0] & (1 << cap))


def has_sys_admin(thread):
    return has_cap(thread, CAP_SYS_ADMIN)

CAP_VERSIONS = {0x19980330: 1, 0x20071026: 2, 0x20080522: 2}  # -> 32-bit words per set


def capget(call):
    header, data = call.args[:2]
    raw = service.memory.read(call.root, header, 8)
    if raw is None:
        return -EFAULT
    version, pid = struct.unpack("<Ii", raw)
    words = CAP_VERSIONS.get(version)
    if words is None:
        if not service.memory.write(call.root, header, struct.pack("<I", 0x20080522)):
            return -EFAULT
        return 0 if not data else -EINVAL
    if pid < 0:
        return -EINVAL
    with service.records_lock:
        caller_thread = service.thread_for(call)
        if pid == 0:
            target = caller_thread
        else:
            global_tid = caller_thread.group.ns.pid.to_global(pid)
            target = service.threads.get(global_tid) if global_tid is not None else None
        if target is None:
            return -ESRCH
        eff, perm, inh = target.caps
    if not data:
        return 0
    sets = b"".join(struct.pack("<III",
                                (eff >> (32 * word)) & 0xFFFFFFFF,
                                (perm >> (32 * word)) & 0xFFFFFFFF,
                                (inh >> (32 * word)) & 0xFFFFFFFF) for word in range(words))
    return 0 if service.memory.write(call.root, data, sets) else -EFAULT


def capset(call):
    header, data = call.args[:2]
    raw = service.memory.read(call.root, header, 8)
    if raw is None:
        return -EFAULT
    version, pid = struct.unpack("<Ii", raw)
    words = CAP_VERSIONS.get(version)
    if words is None:
        if not service.memory.write(call.root, header, struct.pack("<I", 0x20080522)):
            return -EFAULT
        return -EINVAL
    if not data:
        return -EFAULT
    raw_data = service.memory.read(call.root, data, 12 * words)
    if raw_data is None:
        return -EFAULT
    eff = perm = inh = 0
    for word in range(words):
        e, p, i = struct.unpack_from("<III", raw_data, 12 * word)
        eff |= e << (32 * word)
        perm |= p << (32 * word)
        inh |= i << (32 * word)
    eff &= ALL_CAPS
    perm &= ALL_CAPS
    inh &= ALL_CAPS
    if eff & ~perm:
        return -EPERM
    with service.records_lock:
        target = service.threads.get(call.tid)
        if target is None:
            return -ESRCH
        local_self = target.group.ns.pid.to_local(call.tid)
        if pid not in (0, local_self):
            return -EPERM
        _, cur_perm, _ = target.caps
        if (perm & ~cur_perm) and target.group.ns.user.view_uid(target.group.euid) != 0:
            return -EPERM
        target.caps = (eff, perm, inh)
    return 0

NO_ID = 0xFFFFFFFF
NGROUPS_MAX = 65536


def _adjust_caps_on_uid_change(group, user, old_euid_zero):
    """Drops or restores capabilities when mapped UIDs transition across 0."""
    ruid_z = user.view_uid(group.ruid) == 0
    euid_z = user.view_uid(group.euid) == 0
    suid_z = user.view_uid(group.suid) == 0
    if not (ruid_z or euid_z or suid_z):
        for t in service.members(group):
            if t.keepcaps or (t.securebits & 0x10):
                t.caps = (0, t.caps[1], t.caps[2])
            else:
                t.caps = (0, 0, t.caps[2])
                t.cap_ambient = 0
    elif old_euid_zero and not euid_z:
        for t in service.members(group):
            t.caps = (0, t.caps[1], t.caps[2])
    elif not old_euid_zero and euid_z:
        for t in service.members(group):
            t.caps = (t.caps[1], t.caps[1], t.caps[2])


def credentials(call):
    number, args, root = call.number, call.args, call.root
    with service.records_lock:
        thread = service.thread_for(call)
        group = thread.group
        user = group.ns.user
        if number == 174:
            return user.view_uid(group.ruid)
        if number == 175:
            return user.view_uid(group.euid)
        if number == 176:
            return user.view_gid(group.rgid)
        if number == 177:
            return user.view_gid(group.egid)
        if number == 148:
            vals = (user.view_uid(group.ruid), user.view_uid(group.euid), user.view_uid(group.suid))
            return 0 if all(service.memory.write(root, addr, struct.pack("<I", v)) for addr, v in zip(args[:3], vals)) else -EFAULT
        if number == 150:
            vals = (user.view_gid(group.rgid), user.view_gid(group.egid), user.view_gid(group.sgid))
            return 0 if all(service.memory.write(root, addr, struct.pack("<I", v)) for addr, v in zip(args[:3], vals)) else -EFAULT
        if number == 158:
            size = linux_files.signed(args[0], 32)
            if size < 0:
                return -EINVAL
            count = len(group.groups)
            if size == 0:
                return count
            if size < count:
                return -EINVAL
            mapped = [user.view_gid(g) for g in group.groups]
            if count and not service.memory.write(root, args[1], struct.pack(f"<{count}I", *mapped)):
                return -EFAULT
            return count
        if number == 159:
            size = args[0]
            if size > NGROUPS_MAX:
                return -EINVAL
            if user.setgroups == "deny" or not has_cap(thread, CAP_SETGID):
                return -EPERM
            if size:
                raw = service.memory.read(root, args[1], size * 4)
                if raw is None:
                    return -EFAULT
                new_groups = []
                for g in struct.unpack(f"<{size}I", raw):
                    kg = user.to_global_gid(g)
                    if kg is None:
                        return -EINVAL
                    new_groups.append(kg)
                group.groups = new_groups
            else:
                group.groups = []
            return 0
        if number == 151:
            old, uid = user.view_uid(group.fsuid), args[0] & NO_ID
            if uid != NO_ID:
                kuid = user.to_global_uid(uid)
                if kuid is not None and (has_cap(thread, CAP_SETUID) or kuid in (group.ruid, group.euid, group.suid, group.fsuid)):
                    group.fsuid = kuid
            return old
        if number == 152:
            old, gid = user.view_gid(group.fsgid), args[0] & NO_ID
            if gid != NO_ID:
                kgid = user.to_global_gid(gid)
                if kgid is not None and (has_cap(thread, CAP_SETGID) or kgid in (group.rgid, group.egid, group.sgid, group.fsgid)):
                    group.fsgid = kgid
            return old
        if number == 146:  # setuid
            uid = args[0] & NO_ID
            if uid == NO_ID:
                return -EINVAL
            kuid = user.to_global_uid(uid)
            if kuid is None:
                return -EINVAL
            old_zero = user.view_uid(group.euid) == 0
            if has_cap(thread, CAP_SETUID):
                group.ruid = group.euid = group.suid = group.fsuid = kuid
                _adjust_caps_on_uid_change(group, user, old_zero)
                return 0
            if kuid in (group.ruid, group.euid, group.suid):
                group.euid = group.fsuid = kuid
                _adjust_caps_on_uid_change(group, user, old_zero)
                return 0
            return -EPERM
        if number == 144:  # setgid
            gid = args[0] & NO_ID
            if gid == NO_ID:
                return -EINVAL
            kgid = user.to_global_gid(gid)
            if kgid is None:
                return -EINVAL
            if has_cap(thread, CAP_SETGID):
                group.rgid = group.egid = group.sgid = group.fsgid = kgid
                return 0
            if kgid in (group.rgid, group.egid, group.sgid):
                group.egid = group.fsgid = kgid
                return 0
            return -EPERM
        if number == 145:  # setreuid
            ruid, euid = args[0] & NO_ID, args[1] & NO_ID
            kruid = user.to_global_uid(ruid) if ruid != NO_ID else NO_ID
            keuid = user.to_global_uid(euid) if euid != NO_ID else NO_ID
            if kruid is None or keuid is None:
                return -EINVAL
            if not has_cap(thread, CAP_SETUID):
                if kruid != NO_ID and kruid not in (group.ruid, group.euid):
                    return -EPERM
                if keuid != NO_ID and keuid not in (group.ruid, group.euid, group.suid):
                    return -EPERM
            old_zero = user.view_uid(group.euid) == 0
            old_ruid = group.ruid
            if kruid != NO_ID:
                group.ruid = kruid
            if keuid != NO_ID:
                group.euid = keuid
            if kruid != NO_ID or (keuid != NO_ID and keuid != old_ruid):
                group.suid = group.euid
            group.fsuid = group.euid
            _adjust_caps_on_uid_change(group, user, old_zero)
            return 0
        if number == 143:  # setregid
            rgid, egid = args[0] & NO_ID, args[1] & NO_ID
            krgid = user.to_global_gid(rgid) if rgid != NO_ID else NO_ID
            kegid = user.to_global_gid(egid) if egid != NO_ID else NO_ID
            if krgid is None or kegid is None:
                return -EINVAL
            if not has_cap(thread, CAP_SETGID):
                if krgid != NO_ID and krgid not in (group.rgid, group.egid):
                    return -EPERM
                if kegid != NO_ID and kegid not in (group.rgid, group.egid, group.sgid):
                    return -EPERM
            old_rgid = group.rgid
            if krgid != NO_ID:
                group.rgid = krgid
            if kegid != NO_ID:
                group.egid = kegid
            if krgid != NO_ID or (kegid != NO_ID and kegid != old_rgid):
                group.sgid = group.egid
            group.fsgid = group.egid
            return 0
        if number == 147:  # setresuid
            ruid, euid, suid = args[0] & NO_ID, args[1] & NO_ID, args[2] & NO_ID
            kruid = user.to_global_uid(ruid) if ruid != NO_ID else NO_ID
            keuid = user.to_global_uid(euid) if euid != NO_ID else NO_ID
            ksuid = user.to_global_uid(suid) if suid != NO_ID else NO_ID
            if kruid is None or keuid is None or ksuid is None:
                return -EINVAL
            if not has_cap(thread, CAP_SETUID):
                allowed = (group.ruid, group.euid, group.suid)
                if any(v != NO_ID and v not in allowed for v in (kruid, keuid, ksuid)):
                    return -EPERM
            old_zero = user.view_uid(group.euid) == 0
            if kruid != NO_ID:
                group.ruid = kruid
            if keuid != NO_ID:
                group.euid = keuid
            if ksuid != NO_ID:
                group.suid = ksuid
            group.fsuid = group.euid
            _adjust_caps_on_uid_change(group, user, old_zero)
            return 0
        if number == 149:  # setresgid
            rgid, egid, sgid = args[0] & NO_ID, args[1] & NO_ID, args[2] & NO_ID
            krgid = user.to_global_gid(rgid) if rgid != NO_ID else NO_ID
            kegid = user.to_global_gid(egid) if egid != NO_ID else NO_ID
            ksgid = user.to_global_gid(sgid) if sgid != NO_ID else NO_ID
            if krgid is None or kegid is None or ksgid is None:
                return -EINVAL
            if not has_cap(thread, CAP_SETGID):
                allowed = (group.rgid, group.egid, group.sgid)
                if any(v != NO_ID and v not in allowed for v in (krgid, kegid, ksgid)):
                    return -EPERM
            if krgid != NO_ID:
                group.rgid = krgid
            if kegid != NO_ID:
                group.egid = kegid
            if ksgid != NO_ID:
                group.sgid = ksgid
            group.fsgid = group.egid
            return 0
    return -ENOSYS


def current_creds(call):
    with service.records_lock:
        group = service.groups.get(call.tgid)
        return (group.fsuid, group.fsgid) if group is not None else (0, 0)
