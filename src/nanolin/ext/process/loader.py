"""execve: reading a program from the guest's root and laying out its image.

prepare() returns a Program: the reply operations that replace a process's
address space, and what /proc reports about the new image. The operations are one EXEC with the entry point and stack pointer, then a LOAD per run of
pages, whose bytes the runner copies into fresh host pages. Images are
little-endian AArch64 ELF files: fixed-address ones (ET_EXEC) load where they
ask, position-independent ones (ET_DYN) at PROGRAM_BASE, and PT_INTERP's
interpreter at INTERPRETER_BASE, all below the mmap area and clear of the
kernel's addresses. Scripts starting with #! run their interpreter. launch() does the same for a catalog app's host file, which is
how every Linux app the kernel launches gets its first image.
"""
import errno
import os
import stat
import struct

import limits
from abi import EXEC, LOAD
from fs import files as linux_files
from fs import proc as linux_proc

E2BIG, ENOEXEC, EACCES, ENOMEM, ELOOP, ELIBBAD = 7, 8, 13, 12, 40, 80
EFAULT = 14

PAGE = 16384
STACK_TOP = 1 << 47
STACK_SIZE = 128 * 1024  # Mapped at exec; the service grows it on demand.
STACK_LIMIT = 8 << 20  # The stack's reservation, as Linux's default RLIMIT_STACK.
MMAP_BASE = 1 << 36
# Where position-independent programs and their interpreters load: below the
# mmap area, clear of the kernel's ranges, far enough apart for either to
# grow to 16 GiB.
PROGRAM_BASE = 0x4_0000_0000
INTERPRETER_BASE = 0x8_0000_0000
PF_X, PF_W, PF_R = 1, 2, 4
START_LIMIT = limits.ARGUMENT_BYTES
FILE_LIMIT = limits.PROGRAM_BYTES
# One read-execute page below the stack reservation. linux/vdso/vdso.ld fixes
# the signal restorer and clock data offsets within the ELF image.
VDSO = STACK_TOP - STACK_LIMIT - PAGE
TRAMPOLINE = VDSO + 0x1000
VDSO_CLOCK = 0x1010
# A catalog app starts as Linux's init would after setting PATH.
LAUNCH_ENV = [b"HOME=/", b"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"]
SCRIPT_DEPTH = 4
SHEBANG_LIMIT = 256
AT_NULL, AT_PHDR, AT_PHENT, AT_PHNUM, AT_PAGESZ, AT_BASE, AT_ENTRY = 0, 3, 4, 5, 6, 7, 9
AT_UID, AT_EUID, AT_GID, AT_EGID, AT_HWCAP, AT_CLKTCK = 11, 12, 13, 14, 16, 17
AT_SECURE, AT_RANDOM, AT_HWCAP2, AT_EXECFN, AT_SYSINFO_EHDR = 23, 25, 26, 31, 33
# Features every Apple silicon guest has, which the delivery test exercises:
# FP, ASIMD, AES, PMULL, SHA1, SHA2, CRC32, ATOMICS, FPHP, ASIMDHP,
# ASIMDRDM, JSCVT, FCMA, LRCPC, DCPOP, SHA3, ASIMDDP, SHA512, ASIMDFHM.
HWCAP = 0xB3F7FB

ELF_HEADER = struct.Struct("<HHIQQQIHHHHHH")  # from e_type at offset 16
PROGRAM_HEADER = struct.Struct("<IIQQQQQQ")


def reserved(address):
    """Whether EL0 may not map the page at address (see SPEC.md)."""
    if 0x7000_0000 <= address < 0x7600_0000:
        return True
    if 0x4000_0000 <= address < 0x5000_0000:
        return True
    if 0x1_0000_0000 <= address < 0x3_0000_0000:
        return True
    if 0xC_0000_0000 <= address < 0x10_0000_0000:
        return True
    return address >= MMAP_BASE


def strings(memory, root, address):
    """The strings of a NULL-terminated pointer array, or a negative errno."""
    items, total = [], 0
    if address == 0:
        return items
    while True:
        word = memory.read(root, address + 8 * len(items), 8)
        if word is None:
            return -EFAULT
        pointer = struct.unpack("<Q", word)[0]
        if pointer == 0:
            return items
        text = memory.string(root, pointer, START_LIMIT)
        if text is None:
            return -EFAULT
        if isinstance(text, int):
            return -E2BIG
        total += len(text) + 9
        if total > START_LIMIT:
            return -E2BIG
        items.append(text)


def read_program_description(description, fallback_path=""):
    """Read an executable from an open Description (for execveat AT_EMPTY_PATH
    and /proc/<pid>/fd/<n>)."""
    if description is None or description.virtual or description.directory:
        return -EACCES
    if description.image_file is not None:
        info = description.image_file.stat()
        if isinstance(info, int) or not stat.S_ISREG(info.st_mode) or not info.st_mode & 0o111:
            return -EACCES
        if info.st_size > FILE_LIMIT:
            return -ENOMEM
        if hasattr(description.image_file, "read_all"):
            data = description.image_file.read_all(0, info.st_size)
            if isinstance(data, int):
                return data
        else:
            data = description.image_file.image.read(description.image_file.node, 0, info.st_size)
        return data, description.path or fallback_path
    if description.host < 0:
        return -EACCES
    try:
        fd = os.dup(description.host)
    except OSError as error:
        return -linux_files.linux_errno(error)
    where = description.path or fallback_path
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or not info.st_mode & 0o111:
            return -EACCES
        if info.st_size > FILE_LIMIT:
            return -ENOMEM
        chunks, offset = [], 0
        while chunk := os.pread(fd, 1 << 20, offset):
            chunks.append(chunk)
            offset += len(chunk)
        return b"".join(chunks), where
    except OSError as error:
        return -linux_files.linux_errno(error)
    finally:
        os.close(fd)


def read_program(cwd, path, mounts=None, chroot=(), follow=True):
    """(the file's bytes, its guest path), or a negative errno. It must be a
    regular file with an execute bit. A descriptor's link in /proc names its
    file, as fexecve uses."""
    if linux_files.descriptor_client:
        guest = linux_files.descriptor_client.program(os.fsencode(path), FILE_LIMIT)
        if guest is not None:
            return guest
    table = mounts if mounts is not None else linux_files.fs
    found = linux_files.walk(cwd, path, follow, mounts=table, chroot=chroot)
    if isinstance(found, int):
        return found
    parts, must_dir = found
    if must_dir:
        return -EACCES
    try:
        if linux_proc.inside(parts):
            node = linux_proc.lookup(parts)
            if node is None:
                return -linux_files.ENOENT
            return read_program_description(node.description, path)
        elif linux_files.device(parts):
            return -EACCES
        else:
            data = table.read_program(parts, FILE_LIMIT)
            if isinstance(data, int):
                return data
            return data, linux_files.guest_path(parts)
    except OSError as error:
        return -linux_files.linux_errno(error)


class Program:
    """A prepared exec: the reply operations, and for /proc the program's
    guest path, its arguments and environment, and its images' regions as
    (start, end, PF flags, guest path)."""

    def __init__(self, ops, exe, argv, envp, images, auxv=b""):
        self.ops, self.exe, self.argv, self.envp, self.images, self.auxv = ops, exe, argv, envp, images, auxv


class Image:
    """A loaded ELF file: its entry point and program headers' address after
    the load bias, its PT_INTERP path or None, and its regions as
    (va, pages, flags, bytes), segments sharing a page merged."""

    def __init__(self, entry, phdr, phnum, interpreter, regions):
        self.entry, self.phdr, self.phnum = entry, phdr, phnum
        self.interpreter, self.regions = interpreter, regions


def load_elf(data, base):
    """The Image for an ELF file, or a negative errno. A fixed-address
    (ET_EXEC) file loads where it asks; a position-independent (ET_DYN) one
    loads with its lowest page at base."""
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4:7] != b"\x02\x01\x01":
        return -ENOEXEC
    (kind, machine, version, entry, table, _, _, _, entsize, count, *_) = ELF_HEADER.unpack_from(data, 16)
    if machine != 183 or version != 1 or entsize != PROGRAM_HEADER.size or kind not in (2, 3):
        return -ENOEXEC
    if table > len(data) or count > (len(data) - table) // entsize:
        return -ENOEXEC
    headers = [PROGRAM_HEADER.unpack_from(data, table + i * entsize) for i in range(count)]
    loads = [h for h in headers if h[0] == 1 and h[6]]
    if not loads:
        return -ENOEXEC
    bias = base - min(h[3] for h in loads) // PAGE * PAGE if kind == 3 else 0
    pages = {}  # page number -> [flags, bytearray]
    executable_entry = False
    phdr = interpreter = None
    for p_type, flags, offset, va, _, size, memsz, _ in headers:
        if p_type == 3:  # PT_INTERP
            if interpreter is not None or offset + size > len(data) or not 1 < size <= linux_files.PATH_MAX:
                return -ENOEXEC
            interpreter = data[offset:offset + size].split(b"\0", 1)[0]
        if p_type == 6:  # PT_PHDR
            phdr = va
        if p_type != 1:
            continue
        if phdr is None and offset <= table and table + count * entsize <= offset + size:
            phdr = va + table - offset
        flags &= 7
        if size > memsz or offset + size > len(data) or va + bias + memsz > STACK_TOP:
            return -ENOEXEC
        if memsz == 0:
            continue
        va += bias
        for page in range(va // PAGE, (va + memsz - 1) // PAGE + 1):
            if reserved(page * PAGE):
                return -ENOEXEC
            pages.setdefault(page, [0, bytearray(PAGE)])[0] |= flags
        copied = 0
        while copied < size:
            address = va + copied
            within = address % PAGE
            length = min(PAGE - within, size - copied)
            pages[address // PAGE][1][within:within + length] = data[offset + copied:offset + copied + length]
            copied += length
        if flags & PF_X and va <= entry + bias < va + size:
            executable_entry = True
    if not executable_entry or entry % 4:
        return -ENOEXEC
    regions = []
    for page in sorted(pages):
        flags, contents = pages[page]
        last = regions[-1] if regions else None
        if last and last[2] == flags and last[0] + last[1] * PAGE == page * PAGE:
            last[3] += contents
            last[1] += 1
        else:
            regions.append([page * PAGE, 1, flags, bytearray(contents)])
    return Image(entry + bias, phdr + bias if phdr is not None else 0, count, interpreter,
                 [(va, n, flags, bytes(contents.rstrip(b"\0"))) for va, n, flags, contents in regions])


def load_vdso(path, timer_offset, realtime_offset_ns):
    global vdso
    with open(path, "rb") as file:
        image = bytearray(file.read())
    if len(image) > PAGE:
        raise ValueError("vDSO exceeds one page")
    struct.pack_into("<QQ", image, VDSO_CLOCK, timer_offset, realtime_offset_ns)
    vdso = bytes(image)


def start_block(argv, envp, execfn, image, interpreter_base):
    """(stack pointer, block) for the top of the stack: argc, argv, envp, the
    auxiliary vector, then the random bytes and strings they point to."""
    words = 1 + len(argv) + 1 + len(envp) + 1 + 2 * 18
    text = [s + b"\0" for s in argv + envp + [execfn]]
    size = (words * 8 + 16 + sum(map(len, text)) + 15) & ~15
    if size > START_LIMIT:
        return -E2BIG
    base = STACK_TOP - size
    cursor = base + words * 8
    random = cursor
    cursor += 16
    pointers = []
    for s in text:
        pointers.append(cursor)
        cursor += len(s)
    auxv = [AT_PHDR, image.phdr, AT_PHENT, PROGRAM_HEADER.size, AT_PHNUM, image.phnum, AT_PAGESZ, PAGE,
            AT_BASE, interpreter_base, AT_ENTRY, image.entry, AT_UID, 0, AT_EUID, 0, AT_GID, 0, AT_EGID, 0, AT_HWCAP, HWCAP,
            AT_HWCAP2, 0, AT_CLKTCK, 100, AT_SECURE, 0, AT_RANDOM, random,
            AT_EXECFN, pointers[-1], AT_SYSINFO_EHDR, VDSO, AT_NULL, 0]
    head = [len(argv), *pointers[:len(argv)], 0, *pointers[len(argv):-1], 0, *auxv]
    assert len(head) == words
    block = struct.pack(f"<{len(head)}Q", *head) + os.urandom(16) + b"".join(text)
    auxv_bytes = struct.pack(f"<{len(auxv)}Q", *auxv)
    return base, block.ljust(size, b"\0"), auxv_bytes


# The VFS stages one guest file per execve. When a script's interpreter or
# an ELF program's loader lies on a guest mount too, Python redirects the
# call to it and keeps here how the restarted call goes on:
# tid -> (the caller's path string, the file it restarts with, what to do).
# Symlinks may give the restarted file another name, so the caller's own
# string, unchanged across restarts, identifies the call.
resuming = {}


def remember(tid, path, error):
    """Before a redirect restarts an execve, keeps how it continues."""
    if hasattr(error, "loader"):
        resuming[tid] = (path, error.loader[0], ("loader", error.loader[1:]))
    elif hasattr(error, "script"):
        resuming[tid] = (path, error.script[0], ("script", error.script))


def resume(tid, raw):
    """What the restarted execve whose path argument is raw continues, or None."""
    found = resuming.pop(tid, None)
    return found[2] if found is not None and found[0] == raw else None


def continued(cwd, path, argv, envp, how, mounts=None, chroot=()):
    """The Program of a restarted execve, which `resume` described."""
    kind, state = how
    if kind == "script":
        interpreter, script_argv, depth = state
        return prepare(cwd, interpreter, script_argv, envp, depth, mounts=mounts, chroot=chroot)
    data, program_path, program_argv, exe, depth = state
    loader = read_program(cwd, os.fsdecode(path), mounts=mounts, chroot=chroot)
    if isinstance(loader, int):
        return loader
    return image_ops(cwd, data, program_path, program_argv, envp, exe, depth,
                     mounts=mounts, chroot=chroot, loader=loader)


def prepare(cwd, path, argv, envp, depth=0, mounts=None, chroot=(), follow=True, name=None):
    """Reply operations that start path with argv and envp, or a negative errno.
    name is the path as the caller wrote it, if path resolved it: a script
    sees it as its own name and the program as AT_EXECFN, as on Linux."""
    found = read_program(cwd, os.fsdecode(path), mounts=mounts, chroot=chroot, follow=follow)
    if isinstance(found, int):
        return found
    data, exe = found
    return image_ops(cwd, data, path if name is None else name, argv, envp, exe, depth,
                     mounts=mounts, chroot=chroot)


def prepare_description(cwd, description, path, argv, envp, mounts=None, chroot=()):
    """Reply operations that start an open Description (execveat AT_EMPTY_PATH)."""
    found = read_program_description(description, os.fsdecode(path))
    if isinstance(found, int):
        return found
    data, exe = found
    return image_ops(cwd, data, path, argv, envp, exe, 0, mounts=mounts, chroot=chroot)


def launch(host_path, argv, guest=False, mounts=None):
    """The Program that starts a catalog app from its host file (or guest path
    when guest=True), with LAUNCH_ENV and argv[0] as AT_EXECFN, or a negative
    errno."""
    table = mounts if mounts is not None else linux_files.fs
    if guest:
        return prepare("/", os.fsencode(host_path), argv, LAUNCH_ENV, mounts=table)
    try:
        with open(host_path, "rb") as file:
            data = file.read(FILE_LIMIT + 1)
    except OSError as error:
        return -linux_files.linux_errno(error)
    if len(data) > FILE_LIMIT:
        return -ENOMEM
    if data.startswith(b"#!"):
        return -ENOEXEC
    exe = os.fsdecode(argv[0])
    real = os.path.realpath(host_path)
    if table is not None:
        mapped = table.guest_path_for_host(real)
        if mapped:
            exe = mapped
    return image_ops("/", data, argv[0], argv, LAUNCH_ENV, exe, mounts=table)


def image_ops(cwd, data, path, argv, envp, exe, depth=0, mounts=None, chroot=(), loader=None):
    if data.startswith(b"#!"):
        if depth == SCRIPT_DEPTH:
            return -ELOOP
        line = data[2:SHEBANG_LIMIT].split(b"\n", 1)[0].strip()
        if not line:
            return -ENOEXEC
        interpreter, _, argument = line.replace(b"\t", b" ").partition(b" ")
        argument = argument.strip()
        new_argv = [interpreter] + ([argument] if argument else []) + [path] + argv[1:]
        try:
            return prepare(cwd, interpreter, new_argv, envp, depth + 1, mounts=mounts, chroot=chroot)
        except Exception as error:
            # An interpreter on a guest mount: the VFS stages it and the call
            # runs again, which must start the interpreter with these
            # arguments. The innermost script's rewrite wins.
            if hasattr(error, "rest") and not hasattr(error, "script"):
                error.script = (interpreter, new_argv, depth + 1)
            raise
    image = load_elf(data, PROGRAM_BASE)
    if isinstance(image, int):
        return image
    regions, entry, interpreter_base = image.regions, image.entry, 0
    images = [(va, va + n * PAGE, flags, exe) for va, n, flags, _ in regions]
    if image.interpreter is not None:
        # The interpreter (musl's libc.so, say) maps the program's libraries
        # with mmap and then jumps to AT_ENTRY.
        try:
            found = loader or read_program(cwd, os.fsdecode(image.interpreter), mounts=mounts, chroot=chroot)
        except Exception as error:
            # A loader on a guest mount: the VFS stages it and the call runs
            # again, which keeps this program's bytes.
            if hasattr(error, "rest") and not hasattr(error, "loader"):
                error.loader = (image.interpreter, data, path, argv, exe, depth)
            raise
        if isinstance(found, int):
            return found
        loader, loader_path = found
        loaded = load_elf(loader, INTERPRETER_BASE)
        if isinstance(loaded, int) or loaded.interpreter is not None:
            return -ELIBBAD
        taken = {va // PAGE + i for va, n, *_ in regions for i in range(n)}
        if any(va // PAGE + i in taken for va, n, *_ in loaded.regions for i in range(n)):
            return -ENOMEM
        regions = regions + loaded.regions
        images += [(va, va + n * PAGE, flags, loader_path) for va, n, flags, _ in loaded.regions]
        entry, interpreter_base = loaded.entry, INTERPRETER_BASE
    start = start_block(argv, envp, path, image, interpreter_base)
    if isinstance(start, int):
        return start
    sp, block, auxv_bytes = start
    ops = [(EXEC, 0, entry, sp)]
    ops += [(LOAD, flags, va, count, 0, contents) for va, count, flags, contents in regions]
    ops.append((LOAD, PF_R | PF_X, VDSO, 1, 0, vdso))
    ops.append((LOAD, PF_R | PF_W, STACK_TOP - STACK_SIZE, STACK_SIZE // PAGE, STACK_SIZE - len(block), block))
    return Program(ops, exe, argv, envp, images, auxv_bytes)
