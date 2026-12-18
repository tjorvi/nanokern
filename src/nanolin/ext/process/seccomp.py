"""Linux seccomp-bpf (classic BPF syscall filter) for arm64.

Supports SECCOMP_MODE_STRICT (read, write, exit, rt_sigreturn only) and
SECCOMP_MODE_FILTER with stacked cBPF programs, SECCOMP_RET_ALLOW,
SECCOMP_RET_LOG, SECCOMP_RET_ERRNO, SECCOMP_RET_TRAP (SIGSYS),
SECCOMP_RET_KILL_THREAD, and SECCOMP_RET_KILL_PROCESS.
"""
import struct

AUDIT_ARCH_AARCH64 = 0xC00000B7

# seccomp(2) operations
SECCOMP_SET_MODE_STRICT = 0
SECCOMP_SET_MODE_FILTER = 1
SECCOMP_GET_ACTION_AVAIL = 2
SECCOMP_GET_NOTIF_SIZES = 3

# seccomp mode values (also returned by prctl PR_GET_SECCOMP)
SECCOMP_MODE_DISABLED = 0
SECCOMP_MODE_STRICT = 1
SECCOMP_MODE_FILTER = 2

# Filter flags
SECCOMP_FILTER_FLAG_TSYNC = 1 << 0
SECCOMP_FILTER_FLAG_LOG = 1 << 1
SECCOMP_FILTER_FLAG_SPEC_ALLOW = 1 << 2
SECCOMP_FILTER_FLAG_TSYNC_ESRCH = 1 << 4
SECCOMP_KNOWN_FLAGS = (SECCOMP_FILTER_FLAG_TSYNC | SECCOMP_FILTER_FLAG_LOG |
                       SECCOMP_FILTER_FLAG_SPEC_ALLOW | SECCOMP_FILTER_FLAG_TSYNC_ESRCH)

# Return action masks and values
SECCOMP_RET_ACTION_FULL = 0xFFFF0000
SECCOMP_RET_ACTION = 0x7FFF0000
SECCOMP_RET_DATA = 0x0000FFFF

SECCOMP_RET_KILL_PROCESS = 0x80000000
SECCOMP_RET_KILL_THREAD = 0x00000000
SECCOMP_RET_TRAP = 0x00030000
SECCOMP_RET_ERRNO = 0x00050000
SECCOMP_RET_TRACE = 0x7FF00000
SECCOMP_RET_LOG = 0x7FFC0000
SECCOMP_RET_ALLOW = 0x7FFF0000

SUPPORTED_ACTIONS = {
    SECCOMP_RET_KILL_PROCESS, SECCOMP_RET_KILL_THREAD, SECCOMP_RET_TRAP,
    SECCOMP_RET_ERRNO, SECCOMP_RET_LOG, SECCOMP_RET_ALLOW,
}

# Syscalls permitted in SECCOMP_MODE_STRICT on arm64: read(63), write(64), exit(93), rt_sigreturn(139).
STRICT_SYSCALLS = {63, 64, 93, 139}

BPF_MAXINSNS = 4096
# SECCOMP_MODE_STRICT as a program, for the guest's supervisor: load the
# number, and allow those of STRICT_SYSCALLS.
STRICT_PROGRAM = ((0x20, 0, 0, 0), (0x15, 3, 0, 63), (0x15, 2, 0, 64), (0x15, 1, 0, 93), (0x15, 0, 1, 139),
                  (0x06, 0, 0, SECCOMP_RET_ALLOW), (0x06, 0, 0, SECCOMP_RET_KILL_THREAD))
SOCK_FILTER = struct.Struct("<HBBI")
SOCK_FPROG = struct.Struct("<H6xQ")
SECCOMP_DATA = struct.Struct("<iIQ6Q")  # nr, arch, instruction_pointer, args[6] (64 bytes)

# cBPF instruction classes
BPF_LD, BPF_LDX, BPF_ST, BPF_STX, BPF_ALU, BPF_JMP, BPF_RET, BPF_MISC = 0, 1, 2, 3, 4, 5, 6, 7
BPF_W, BPF_H, BPF_B = 0x00, 0x08, 0x10
BPF_IMM, BPF_ABS, BPF_IND, BPF_MEM, BPF_LEN, BPF_MSH = 0x00, 0x20, 0x40, 0x60, 0x80, 0xA0
BPF_ADD, BPF_SUB, BPF_MUL, BPF_DIV, BPF_OR, BPF_AND, BPF_LSH, BPF_RSH, BPF_NEG, BPF_MOD, BPF_XOR = (
    0x00, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xA0
)
BPF_JA, BPF_JEQ, BPF_JGT, BPF_JGE, BPF_JSET = 0x00, 0x10, 0x20, 0x30, 0x40
BPF_K, BPF_X, BPF_A = 0x00, 0x08, 0x10
BPF_TAX, BPF_TXA = 0x00, 0x80

EINVAL = 22
MASK32 = 0xFFFFFFFF


def validate(insns):
    """Validates a list of (code, jt, jf, k) cBPF instructions for seccomp.
    Returns True if valid, False otherwise."""
    n = len(insns)
    if not 1 <= n <= BPF_MAXINSNS:
        return False
    for pc, (code, jt, jf, k) in enumerate(insns):
        cls = code & 0x07
        if cls == BPF_LD:
            mode = code & 0xE0
            size = code & 0x18
            if mode == BPF_ABS:
                if size != BPF_W or k % 4 != 0 or k >= 64:
                    return False
            elif mode == BPF_MEM:
                if k >= 16:
                    return False
            elif mode not in (BPF_IMM, BPF_LEN):
                return False
        elif cls == BPF_LDX:
            mode = code & 0xE0
            if mode == BPF_MEM and k >= 16:
                return False
            if mode not in (BPF_IMM, BPF_MEM, BPF_LEN):
                return False
        elif cls in (BPF_ST, BPF_STX):
            if k >= 16:
                return False
        elif cls == BPF_ALU:
            op = code & 0xF0
            src = code & 0x08
            if op in (BPF_DIV, BPF_MOD) and src == BPF_K and k == 0:
                return False
        elif cls == BPF_JMP:
            op = code & 0xF0
            if op == BPF_JA:
                if pc + 1 + k >= n:
                    return False
            elif op in (BPF_JEQ, BPF_JGT, BPF_JGE, BPF_JSET):
                if pc + 1 + jt >= n or pc + 1 + jf >= n:
                    return False
            else:
                return False
        elif cls == BPF_RET:
            if (code & 0x18) not in (BPF_K, BPF_A):
                return False
        elif cls == BPF_MISC:
            if (code & 0xF8) not in (BPF_TAX, BPF_TXA):
                return False
        else:
            return False
    # Last instruction must be a return or unconditional jump (already bounds-checked).
    if (insns[-1][0] & 0x07) != BPF_RET:
        return False
    return True


def run_bpf(insns, data_bytes):
    """Executes a validated cBPF program over 64-byte seccomp_data."""
    A = 0
    X = 0
    mem = [0] * 16
    pc = 0
    n = len(insns)
    while pc < n:
        code, jt, jf, k = insns[pc]
        pc += 1
        cls = code & 0x07
        if cls == BPF_LD:
            mode = code & 0xE0
            if mode == BPF_ABS:
                A = struct.unpack_from("<I", data_bytes, k)[0]
            elif mode == BPF_IMM:
                A = k & MASK32
            elif mode == BPF_MEM:
                A = mem[k]
            elif mode == BPF_LEN:
                A = 64
        elif cls == BPF_LDX:
            mode = code & 0xE0
            if mode == BPF_IMM:
                X = k & MASK32
            elif mode == BPF_MEM:
                X = mem[k]
            elif mode == BPF_LEN:
                X = 64
        elif cls == BPF_ST:
            mem[k] = A
        elif cls == BPF_STX:
            mem[k] = X
        elif cls == BPF_ALU:
            op = code & 0xF0
            operand = X if (code & 0x08) == BPF_X else k
            if op == BPF_ADD:
                A = (A + operand) & MASK32
            elif op == BPF_SUB:
                A = (A - operand) & MASK32
            elif op == BPF_MUL:
                A = (A * operand) & MASK32
            elif op == BPF_DIV:
                if operand == 0:
                    return SECCOMP_RET_KILL_THREAD
                A = (A // operand) & MASK32
            elif op == BPF_MOD:
                if operand == 0:
                    return SECCOMP_RET_KILL_THREAD
                A = (A % operand) & MASK32
            elif op == BPF_OR:
                A = (A | operand) & MASK32
            elif op == BPF_AND:
                A = (A & operand) & MASK32
            elif op == BPF_XOR:
                A = (A ^ operand) & MASK32
            elif op == BPF_LSH:
                A = (A << (operand & 31)) & MASK32
            elif op == BPF_RSH:
                A = (A >> (operand & 31)) & MASK32
            elif op == BPF_NEG:
                A = (-A) & MASK32
        elif cls == BPF_JMP:
            op = code & 0xF0
            if op == BPF_JA:
                pc += k
            else:
                operand = X if (code & 0x08) == BPF_X else k
                if op == BPF_JEQ:
                    cond = A == operand
                elif op == BPF_JGT:
                    cond = A > operand
                elif op == BPF_JGE:
                    cond = A >= operand
                else:  # BPF_JSET
                    cond = (A & operand) != 0
                pc += jt if cond else jf
        elif cls == BPF_RET:
            return A if (code & 0x18) == BPF_A else k
        elif cls == BPF_MISC:
            if (code & 0xF8) == BPF_TAX:
                X = A
            else:
                A = X
    return SECCOMP_RET_KILL_THREAD


def evaluate(mode, filters, nr, pc, args):
    """Evaluates seccomp policy for a syscall. Returns a SECCOMP_RET_* value."""
    if mode == SECCOMP_MODE_DISABLED:
        return SECCOMP_RET_ALLOW
    if mode == SECCOMP_MODE_STRICT:
        return SECCOMP_RET_ALLOW if nr in STRICT_SYSCALLS else SECCOMP_RET_KILL_THREAD
    data = SECCOMP_DATA.pack(nr, AUDIT_ARCH_AARCH64, pc & 0xFFFFFFFFFFFFFFFF,
                             *(a & 0xFFFFFFFFFFFFFFFF for a in args[:6]))
    best = SECCOMP_RET_ALLOW
    # Precedence: lower masked action value wins, with KILL_PROCESS (0x80000000) highest severity.
    for insns in filters:
        res = run_bpf(insns, data)
        act = res & SECCOMP_RET_ACTION_FULL
        if act == SECCOMP_RET_KILL_PROCESS:
            return res
        if (res & SECCOMP_RET_ACTION) < (best & SECCOMP_RET_ACTION):
            best = res
    return best
