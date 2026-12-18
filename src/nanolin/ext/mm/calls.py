"""Memory calls that need an address space and descriptors together: mmap of
files and shared memory, msync, and System V shmat and shmdt."""
import os
import time

from abi import EEXIST, EINVAL, ENOMEM, UNMAP
from fs import files as linux_files
from core import shared as linux_shared
from mm.memory import (
    MAP_ANONYMOUS, MAP_FIXED, MAP_FIXED_NOREPLACE, MAP_SHARED, PAGE, PROT_EXEC, PROT_READ,
    PROT_WRITE)


def map_call(call, space, files, args, ns=None):
    """mmap (222). A private file mapping copies the file's bytes through the
    descriptor; a shared one maps the file's object."""
    addr, length, prot, flags, fd, offset = args
    if flags & MAP_ANONYMOUS:
        return space.mmap(addr, length, prot, flags)
    if getattr(call, "guest_map", None):
        return linux_files.descriptor_client.map_guest(call, space, addr, length, prot, flags, offset)
    if length == 0 or offset % PAGE:
        return -EINVAL
    with linux_files.described(files, fd) as description:
        fake = description and description.anon
    if isinstance(fake, linux_files.DeviceFd):
        # Mapping /dev/zero is an anonymous mapping, shared or private.
        if fake.name != "zero":
            return -linux_files.ENODEV
        return space.mmap(addr, length, prot, flags | MAP_ANONYMOUS)
    source = linux_files.Calls(call, files, ns=ns).map_source(
        fd, offset, (length + PAGE - 1) & ~(PAGE - 1), prot, flags & 3 == MAP_SHARED)
    if isinstance(source, int):
        return source
    with linux_files.described(files, fd) as description:
        name = description.path or "" if description else ""
    if flags & 3 == MAP_SHARED:
        host, writable = source
        if isinstance(host, linux_shared.Object):
            found = host
        else:
            try:
                found = linux_shared.file_object(host, writable, name)
            except OSError as error:
                return -linux_files.linux_errno(error)
            finally:
                os.close(host)
        return space.mmap(addr, length, prot, flags, name=name, shared=(found, offset // PAGE, writable), file_offset=offset)
    return space.mmap(addr, length, prot, flags, source, name, file_offset=offset)


MS_ASYNC, MS_INVALIDATE, MS_SYNC = 1, 2, 4


def msync(group, addr, length, flags):
    """Writes back the file objects behind [addr, addr + length)."""
    if addr % PAGE or flags & ~7 or flags & MS_ASYNC and flags & MS_SYNC:
        return -EINVAL
    end = addr + ((length + PAGE - 1) & ~(PAGE - 1))
    with group.lock, linux_shared.LOCK:
        areas = [area for area in group.space.areas if area[0] < end and area[1] > addr]
        covered = sum(min(b, end) - max(a, addr) for a, b, *_ in areas)
        for *_, shared in areas:
            if shared and hasattr(shared[0], "flush"):
                error = shared[0].flush()
                if isinstance(error, int) and error < 0:
                    return error
    return 0 if covered == end - addr else -ENOMEM


SHMLBA = PAGE


def shmat(call, ipc, space, shmid, addr, flags):
    """Attaches a System V segment like a shared mapping of all of it."""
    segment = ipc.shm_segments.get(shmid)
    if segment is None:
        return -EINVAL
    if addr % SHMLBA:
        if not flags & linux_shared.SHM_RND:
            return -EINVAL
        addr -= addr % SHMLBA
    prot = PROT_READ | (0 if flags & linux_shared.SHM_RDONLY else PROT_WRITE)
    prot |= PROT_EXEC if flags & linux_shared.SHM_EXEC else 0
    map_flags = MAP_SHARED
    if addr:
        map_flags |= MAP_FIXED if flags & linux_shared.SHM_REMAP else MAP_FIXED_NOREPLACE
    result = space.mmap(addr, segment.size, prot, map_flags, name=segment.name,
                        shared=(segment, 0, not flags & linux_shared.SHM_RDONLY))
    if result == -EEXIST:
        return -EINVAL
    if result >= 0:
        segment.atime, segment.lpid = int(time.time()), call.tgid
    return result


def shmdt(space, addr):
    """Detaches the segment attached at addr: its areas from there on."""
    for a, b, *_, shared in space.areas:
        if a == addr and shared and isinstance(shared[0], linux_shared.Segment) and shared[1] == 0:
            segment = shared[0]
            end = addr + segment.pages_count() * PAGE
            for start, stop, *_, other in list(space.areas):
                if addr <= start < end and other and other[0] is segment:
                    space.carve(start, stop)
                    space.emit(UNMAP, start, stop)
            segment.dtime = int(time.time())
            return 0
    return -EINVAL
