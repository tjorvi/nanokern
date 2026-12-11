// Freestanding Linux/arm64 checks for anonymous mmap, munmap, mprotect,
// madvise, and mremap, including demand-paged large mappings. Exits 0 after
// printing from mapped memory, unless told to touch an unmapped page, which
// must fault.
static long call(long number, long a, long b, long c, long d, long e, long f) {
    register long x8 asm("x8") = number;
    register long x0 asm("x0") = a;
    register long x1 asm("x1") = b;
    register long x2 asm("x2") = c;
    register long x3 asm("x3") = d;
    register long x4 asm("x4") = e;
    register long x5 asm("x5") = f;
    asm volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                 : "memory", "cc");
    return x0;
}

#define PAGE 16384L
#define RW 3
#define ANON 0x22
#define FIXED 0x10

static char *map(long addr, long length, long prot, long flags) {
    return (char *)call(222, addr, length, prot, flags, -1, 0);
}

static int check(void) {
    // A fresh mapping is zeroed and writable, above the executable.
    char *a = map(0, 3 * PAGE, RW, ANON);
    if ((long)a < 0 || (long)a % PAGE) return 1;
    for (long i = 0; i < 3 * PAGE; i += 4096) if (a[i]) return 2;
    for (long i = 0; i < 3 * PAGE; ++i) a[i] = (char)i;
    // Unaligned or file-backed requests fail.
    if (call(222, 0, 0, RW, ANON, -1, 0) != -22) return 3;
    if (call(222, 0, PAGE, RW, 0x2, 3, 0) != -9) return 4;
    // A hint above the mmap base is honoured.
    char *hinted = map(0x4000000000L, PAGE, RW, ANON);
    if (hinted != (char *)0x4000000000L) return 5;
    // PROT_NONE reserves; mprotect grants zeroed pages.
    char *r = map(0, 64 * PAGE, 0, ANON);
    if ((long)r < 0) return 6;
    if (call(226, (long)(r + 8 * PAGE), 2 * PAGE, RW, 0, 0, 0) != 0) return 7;
    r[8 * PAGE] = 7;
    r[10 * PAGE - 1] = 9;
    // mprotect to read-only keeps contents; back to RW is writable again.
    if (call(226, (long)(r + 8 * PAGE), 2 * PAGE, 1, 0, 0, 0) != 0 || r[8 * PAGE] != 7) return 8;
    if (call(226, (long)(r + 8 * PAGE), 2 * PAGE, RW, 0, 0, 0) != 0) return 9;
    r[8 * PAGE] = 8;
    // MAP_FIXED over existing pages replaces them with zeroes.
    if (map((long)(a + PAGE), PAGE, RW, ANON | FIXED) != a + PAGE) return 10;
    if (a[PAGE] || a[2 * PAGE - 1] || a[2 * PAGE] != (char)(2 * PAGE)) return 11;
    // MADV_DONTNEED zeroes private anonymous pages.
    if (call(233, (long)(r + 8 * PAGE), PAGE, 4, 0, 0, 0) != 0) return 12;
    if (r[8 * PAGE] != 0 || r[10 * PAGE - 1] != 9) return 13;
    // A large mapping costs nothing until touched.
    char *big = map(0, 256L << 20, RW, ANON);
    if ((long)big < 0) return 14;
    big[0] = 1;
    big[(256L << 20) - 1] = 2;
    if (call(215, (long)big, 256L << 20, 0, 0, 0, 0) != 0) return 15;
    if (call(215, (long)hinted, PAGE, 0, 0, 0, 0) != 0) return 16;
    // Address space reserved read-only, as Starlark does, reads as zero
    // and takes pages only where touched, so more than the 6 GiB window fits.
    char *huge = map(0, 4L << 30, 1, ANON), *huge2 = map(0, 4L << 30, 1, ANON);
    if ((long)huge < 0 || (long)huge2 < 0) return 18;
    if (huge[0] || huge[3L << 30] || huge[(4L << 30) - 1] || huge2[1L << 30]) return 19;
    // Calls copy from and into pages the process never touched.
    char *lazy = map(0, 128L << 20, RW, ANON);
    if ((long)lazy < 0) return 20;
    int fds[2];
    if (call(59, (long)fds, 0, 0, 0, 0, 0) != 0) return 21;
    if (call(64, fds[1], (long)(lazy + (64L << 20)), 5, 0, 0, 0) != 5) return 22;
    lazy[100L << 20] = 'x';
    if (call(64, fds[1], (long)(lazy + (100L << 20)), 1, 0, 0, 0) != 1) return 23;
    if (call(63, fds[0], (long)(lazy + (32L << 20) + 7), 6, 0, 0, 0) != 6) return 24;
    for (long i = 0; i < 5; ++i) if (lazy[(32L << 20) + 7 + i]) return 25;
    if (lazy[(32L << 20) + 12] != 'x') return 26;
    // A forked child sees touched pages, gets its own copies, and fills
    // untouched pages for itself.
    long child = call(220, 17, 0, 0, 0, 0, 0);
    if (child == 0) {
        long bad = lazy[(32L << 20) + 12] != 'x' || lazy[50L << 20] != 0;
        lazy[(32L << 20) + 12] = 'y';
        lazy[50L << 20] = 'z';
        call(93, bad, 0, 0, 0, 0, 0);
    }
    int waited = -1;
    if (child < 0 || call(260, child, (long)&waited, 0, 0, 0, 0) != child || waited != 0) return 27;
    if (lazy[(32L << 20) + 12] != 'x' || lazy[50L << 20] != 0) return 28;
    // mremap moves touched pages and leaves the rest untouched.
    char *dest = map(0, 192L << 20, 0, ANON);
    char *moved = (char *)call(216, (long)lazy, 128L << 20, 192L << 20, 3, (long)dest, 0);
    if (moved != dest) return 30;
    if (moved[(32L << 20) + 12] != 'x' || moved[100L << 20] != 'x' || moved[50L << 20] || moved[150L << 20]) return 31;
    moved[150L << 20] = 1;
    // MADV_DONTNEED returns a touched page to zero.
    if (call(233, (long)(moved + (100L << 20)), PAGE, 4, 0, 0, 0) != 0 || moved[100L << 20]) return 29;
    // mprotect grants a large reservation the same way.
    char *reserve = map(0, 512L << 20, 0, ANON);
    if ((long)reserve < 0 || call(226, (long)reserve, 512L << 20, RW, 0, 0, 0) != 0) return 32;
    reserve[300L << 20] = 5;
    if (reserve[300L << 20] != 5 || reserve[400L << 20]) return 33;
    if (call(215, (long)huge, 4L << 30, 0, 0, 0, 0) || call(215, (long)huge2, 4L << 30, 0, 0, 0, 0)
        || call(215, (long)moved, 192L << 20, 0, 0, 0, 0)
        || call(215, (long)reserve, 512L << 20, 0, 0, 0, 0)) return 34;
    // The kernel copies write() bytes out of host-backed memory.
    const char message[] = "mmap checks passed\n";
    for (unsigned i = 0; i < sizeof message - 1; ++i) a[2 * PAGE + 100 + i] = message[i];
    if (call(64, 1, (long)(a + 2 * PAGE + 100), sizeof message - 1, 0, 0, 0) != sizeof message - 1) return 17;
    return 0;
}

void _start(void) {
    long status = check();
    if (status == 0) {
        // Touch a page after munmap. SIGSEGV ends the VM with status 139.
        char *gone = map(0, PAGE, RW, ANON);
        gone[0] = 1;
        call(215, (long)gone, PAGE, 0, 0, 0, 0);
        call(64, 1, (long)"touching unmapped page\n", 23, 0, 0, 0);
        *(volatile char *)gone = 2;
        status = 99;
    }
    call(94, status, 0, 0, 0, 0, 0);
    __builtin_unreachable();
}
