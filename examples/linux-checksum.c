// Freestanding Linux/arm64 program. Exercise getpid, short writes, and ENOSYS.
static long call(long number, long a, long b, long c) {
    register long x8 asm("x8") = number;
    register long x0 asm("x0") = a;
    register long x1 asm("x1") = b;
    register long x2 asm("x2") = c;
    asm volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory", "cc");
    return x0;
}

static const char digits[] = "0123456789abcdef";
static char output[8193];

void _start(void) {
    unsigned sum = 0;
    for (unsigned i = 0; i < sizeof(output) - 1; ++i) {
        output[i] = digits[i % 16];
        sum += output[i];
    }
    output[sizeof(output) - 1] = '\n';
    long status = 1;
    if (sum == 574464 && call(172, 0, 0, 0) > 0 && call(9999, 0, 0, 0) == -38) {
        unsigned offset = 0;
        while (offset < sizeof(output)) {
            long n = call(64, 1, (long)(output + offset), sizeof(output) - offset);
            if (n <= 0) break;
            offset += n;
        }
        if (offset == sizeof(output)) status = 0;
    }
    call(94, status, 0, 0);
    __builtin_unreachable();
}
