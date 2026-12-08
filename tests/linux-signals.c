// Freestanding Linux/arm64 checks for signal setup calls, gettid, fcntl on
// the standard descriptors, and the service's direct guest memory access.
static long call(long number, long a, long b, long c, long d) {
    register long x8 asm("x8") = number;
    register long x0 asm("x0") = a;
    register long x1 asm("x1") = b;
    register long x2 asm("x2") = c;
    register long x3 asm("x3") = d;
    asm volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory", "cc");
    return x0;
}

struct sigaction { unsigned long handler, flags, restorer, mask; };
struct stack { unsigned long sp; int flags, pad; unsigned long size; };

#define SIGACTION 134
#define SIGPROCMASK 135
#define SIGALTSTACK 132
#define BIT(sig) (1UL << ((sig) - 1))

static char altstack[8192];

static int check(void) {
    struct sigaction act = { 0x1234, 0x04000000, 0x5678, BIT(2) | BIT(9) }, old = { 1, 1, 1, 1 };
    // Default action reads back as zeros; an installed one round-trips with
    // SIGKILL removed from its mask.
    if (call(SIGACTION, 10, 0, (long)&old, 8) != 0 || old.handler || old.flags || old.mask) return 1;
    if (call(SIGACTION, 10, (long)&act, 0, 8) != 0) return 2;
    if (call(SIGACTION, 10, 0, (long)&old, 8) != 0) return 3;
    if (old.handler != 0x1234 || old.restorer != 0x5678 || old.mask != BIT(2)) return 4;
    if (call(SIGACTION, 9, (long)&act, 0, 8) != -22) return 5;
    if (call(SIGACTION, 65, 0, (long)&old, 8) != -22) return 6;
    if (call(SIGACTION, 10, 0, (long)&old, 16) != -22) return 7;
    if (call(SIGACTION, 10, 0x10, 0, 8) != -14) return 8;
    // Output to a read-only page fails without changing the action.
    const struct sigaction *readonly = (const void *)"rodata is mapped read-only......";
    if (call(SIGACTION, 10, 0, (long)readonly, 8) != -14) return 9;
    // Blocking, unblocking, and SIGKILL staying unblockable.
    unsigned long set = BIT(10) | BIT(12), mask = 99;
    if (call(SIGPROCMASK, 0, (long)&set, (long)&mask, 8) != 0 || mask != 0) return 10;
    set = BIT(12);
    if (call(SIGPROCMASK, 1, (long)&set, (long)&mask, 8) != 0 || mask != (BIT(10) | BIT(12))) return 11;
    set = BIT(9) | BIT(19) | BIT(3);
    if (call(SIGPROCMASK, 2, (long)&set, (long)&mask, 8) != 0 || mask != BIT(10)) return 12;
    if (call(SIGPROCMASK, 2, 0, (long)&mask, 8) != 0 || mask != BIT(3)) return 13;
    if (call(SIGPROCMASK, 7, (long)&set, 0, 8) != -22) return 14;
    // Alternate stack starts disabled and round-trips.
    struct stack ss = { (unsigned long)altstack, 0, 0, sizeof altstack }, was;
    if (call(SIGALTSTACK, 0, (long)&was, 0, 0) != 0 || was.flags != 2) return 15;
    if (call(SIGALTSTACK, (long)&ss, 0, 0, 0) != 0) return 16;
    if (call(SIGALTSTACK, 0, (long)&was, 0, 0) != 0) return 17;
    if (was.sp != ss.sp || was.size != sizeof altstack || was.flags) return 18;
    ss.size = 100;
    if (call(SIGALTSTACK, (long)&ss, 0, 0, 0) != -12) return 19;
    // One thread per process.
    if (call(178, 0, 0, 0, 0) != call(172, 0, 0, 0, 0)) return 20;
    // The standard descriptors exist; others do not.
    if (call(25, 1, 1, 0, 0) != 0 || call(25, 7, 1, 0, 0) != -9) return 21;
    // A write from an unmapped address reports EFAULT.
    if (call(64, 1, 0x10, 4, 0) != -14) return 22;
    return 0;
}

void _start(void) {
    long status = check();
    if (status == 0) call(64, 1, (long)"signal checks passed\n", 21, 0);
    call(94, status, 0, 0, 0);
    __builtin_unreachable();
}
