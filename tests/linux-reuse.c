// Memory comes back for reuse: map and unmap far more anonymous memory than
// the 6 GiB private host window holds, then grow and shrink the program
// break the same way. Without the host service every page is backed at once.
// Reused pages must read as zero.
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#define PAGE 16384
#define SIZE (256L << 20)

static void check(int cond, const char *what) {
    if (!cond) {
        printf("FAIL: %s\n", what);
        exit(1);
    }
}

// One page per MiB: enough for the host service, which pages in on demand,
// to back and free memory too, without a fault for every page.
static void touch(char *p, long size, int round) {
    for (long at = 0; at < size; at += 1 << 20) {
        check(p[at] == 0 && p[at + PAGE - 1] == 0, "fresh page reads zero");
        p[at] = (char)round;
        p[at + PAGE - 1] = (char)~round;
    }
}

int main(void) {
    for (int round = 1; round <= 28; round++) {
        char *p = mmap(0, SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        check(p != MAP_FAILED, "mmap");
        touch(p, SIZE, round);
        check(munmap(p, SIZE) == 0, "munmap");
    }
    printf("mmap passed\n");

    long start = syscall(SYS_brk, 0);
    for (int round = 1; round <= 28; round++) {
        long top = start + SIZE;
        check(syscall(SYS_brk, top) == top, "brk grows");
        touch((char *)start, SIZE, round);
        check(syscall(SYS_brk, start) == start, "brk shrinks");
    }
    printf("brk passed\n");
    return 0;
}
