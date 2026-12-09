"""execve: reading a program from the guest's root and laying out its image.

prepare() returns the reply operations that replace a process's address
space: one EXEC with the entry point and stack pointer, then a LOAD per run of
pages, whose bytes the runner copies into fresh host pages. Images are static
little-endian AArch64 ET_EXEC files whose PT_LOAD segments sit below the mmap
area and avoid the kernel's addresses. Scripts starting with #! run their
interpreter. launch() does the same for a catalog app's host file, which is
how every Linux app the kernel launches gets its first image.
"""
import os
import stat
import struct

import linux_files

E2BIG, ENOEXEC, EACCES, ENOMEM, ELOOP, ELIBBAD = 7, 8, 13, 12, 40, 80
EFAULT = 14

PAGE = 16384
STACK_TOP = 1 << 47
STACK_SIZE = 128 * 1024
MMAP_BASE = 1 << 36
EXEC, LOAD = 6, 7
PF_X, PF_W, PF_R = 1, 2, 4
START_LIMIT = 64 * 1024  # Arguments, environment, and their pointers.
FILE_LIMIT = 256 << 20
# The signal return trampoline, mov x8, #139 (rt_sigreturn); svc #0, on the
# page below the stack. Linux keeps it in the vDSO; a handler installed
# without SA_RESTORER returns through it.
TRAMPOLINE = STACK_TOP - STACK_SIZE - PAGE
TRAMPOLINE_CODE = bytes.fromhex("681180d2010000d4")
SCRIPT_DEPTH = 4
SHEBANG_LIMIT = 256
AT_NULL, AT_PHDR, AT_PHENT, AT_PHNUM, AT_PAGESZ, AT_ENTRY = 0, 3, 4, 5, 6, 9
AT_UID, AT_EUID, AT_GID, AT_EGID, AT_HWCAP, AT_CLKTCK = 11, 12, 13, 14, 16, 17
AT_SECURE, AT_RANDOM, AT_HWCAP2, AT_EXECFN = 23, 25, 26, 31
# Features every Apple silicon guest has, which the delivery test exercises:
# FP, ASIMD, AES, PMULL, SHA1, SHA2, CRC32, ATOMICS, FPHP, ASIMDHP,
# ASIMDRDM, JSCVT, FCMA, LRCPC, DCPOP, SHA3, ASIMDDP, SHA512, ASIMDFHM.
HWCAP = 0xB3F7FB

ELF_HEADER = struct.Struct("<HHIQQQIHHHHHH")  # from e_type at offset 16
PROGRAM_HEADER = struct.Struct("<IIQQQQQQ")


def reserved(address):
    """Whether EL0 may not map the page at address (see SPEC.md)."""
    if 0x1000_0000 <= address < 0x1200_0000:
        return True
    if 0x4000_0000 <= address < 0x4200_0000:
        return not 0x4000_8000 <= address < 0x4001_4000
    if 0x1_0000_0000 <= address < 0x3_0000_0000:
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


def read_program(cwd, path):
    """The file's bytes, or a negative errno. It must be a regular file with
    an execute bit."""
    found = linux_files.walk(cwd, path, True)
    if isinstance(found, int):
        return found
    parts, must_dir = found
    if must_dir:
        return -EACCES
    try:
        with linux_files.at(parts) as (parent, name):
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
    except OSError as error:
        return -linux_files.linux_errno(error)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or not info.st_mode & 0o111:
            return -EACCES
        if info.st_size > FILE_LIMIT:
            return -ENOMEM
        chunks = []
        while chunk := os.read(fd, 1 << 20):
            chunks.append(chunk)
        return b"".join(chunks)
    except OSError as error:
        return -linux_files.linux_errno(error)
    finally:
        os.close(fd)


def load_elf(data):
    """(entry, phdr, phnum, [(va, pages, flags, bytes)]) for a static
    executable, or a negative errno. phdr is the program headers' address in
    the image, or 0 when no segment loads them. Segments sharing a page merge
    bytes and permissions."""
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4:7] != b"\x02\x01\x01":
        return -ENOEXEC
    (kind, machine, version, entry, table, _, _, _, entsize, count, *_) = ELF_HEADER.unpack_from(data, 16)
    if machine != 183 or version != 1 or entsize != PROGRAM_HEADER.size:
        return -ENOEXEC
    if kind != 2:
        return -ELIBBAD  # Position-independent images need a loader.
    if table > len(data) or count > (len(data) - table) // entsize:
        return -ENOEXEC
    pages = {}  # page number -> [flags, bytearray]
    executable_entry = False
    phdr = 0
    for i in range(count):
        p_type, flags, offset, va, _, size, memsz, _ = PROGRAM_HEADER.unpack_from(data, table + i * entsize)
        if p_type in (2, 3):
            return -ELIBBAD  # PT_DYNAMIC or PT_INTERP.
        if p_type == 6:
            phdr = va  # PT_PHDR
        if p_type != 1:
            continue
        if not phdr and offset <= table and table + count * entsize <= offset + size:
            phdr = va + table - offset
        flags &= 7
        if size > memsz or offset + size > len(data) or va + memsz > STACK_TOP:
            return -ENOEXEC
        if memsz == 0:
            continue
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
        if flags & PF_X and va <= entry < va + size:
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
    return entry, phdr, count, [(va, pages, flags, bytes(contents.rstrip(b"\0")))
                                for va, pages, flags, contents in regions]


def start_block(argv, envp, execfn, entry, phdr, phnum):
    """(stack pointer, block) for the top of the stack: argc, argv, envp, the
    auxiliary vector, then the random bytes and strings they point to."""
    words = 1 + len(argv) + 1 + len(envp) + 1 + 2 * 16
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
    auxv = [AT_PHDR, phdr, AT_PHENT, PROGRAM_HEADER.size, AT_PHNUM, phnum, AT_PAGESZ, PAGE,
            AT_ENTRY, entry, AT_UID, 0, AT_EUID, 0, AT_GID, 0, AT_EGID, 0, AT_HWCAP, HWCAP,
            AT_HWCAP2, 0, AT_CLKTCK, 100, AT_SECURE, 0, AT_RANDOM, random,
            AT_EXECFN, pointers[-1], AT_NULL, 0]
    head = [len(argv), *pointers[:len(argv)], 0, *pointers[len(argv):-1], 0, *auxv]
    assert len(head) == words
    block = struct.pack(f"<{len(head)}Q", *head) + os.urandom(16) + b"".join(text)
    return base, block.ljust(size, b"\0")


def prepare(cwd, path, argv, envp, depth=0):
    """Reply operations that start path with argv and envp, or a negative errno."""
    data = read_program(cwd, os.fsdecode(path))
    if isinstance(data, int):
        return data
    return image_ops(cwd, data, path, argv, envp, depth)


def launch(host_path, argv):
    """Reply operations that start a catalog app from its host file, with an
    empty environment and argv[0] as AT_EXECFN, or a negative errno. Catalog
    apps must be ELF images: a script's path would mean nothing in the guest."""
    try:
        with open(host_path, "rb") as file:
            data = file.read(FILE_LIMIT + 1)
    except OSError as error:
        return -linux_files.linux_errno(error)
    if len(data) > FILE_LIMIT:
        return -ENOMEM
    if data.startswith(b"#!"):
        return -ENOEXEC
    return image_ops("/", data, argv[0], argv, [])


def image_ops(cwd, data, path, argv, envp, depth=0):
    if data.startswith(b"#!"):
        if depth == SCRIPT_DEPTH:
            return -ELOOP
        line = data[2:SHEBANG_LIMIT].split(b"\n", 1)[0].strip()
        if not line:
            return -ENOEXEC
        interpreter, _, argument = line.replace(b"\t", b" ").partition(b" ")
        argument = argument.strip()
        new_argv = [interpreter] + ([argument] if argument else []) + [path] + argv[1:]
        return prepare(cwd, interpreter, new_argv, envp, depth + 1)
    image = load_elf(data)
    if isinstance(image, int):
        return image
    entry, phdr, phnum, regions = image
    start = start_block(argv, envp, path, entry, phdr, phnum)
    if isinstance(start, int):
        return start
    sp, block = start
    ops = [(EXEC, 0, entry, sp)]
    ops += [(LOAD, flags, va, count, 0, contents) for va, count, flags, contents in regions]
    ops.append((LOAD, PF_R | PF_X, TRAMPOLINE, 1, 0, TRAMPOLINE_CODE))
    ops.append((LOAD, PF_R | PF_W, STACK_TOP - STACK_SIZE, STACK_SIZE // PAGE, STACK_SIZE - len(block), block))
    return ops
