// Use static musl's own symbol resolver to exercise both arm64 entry points.
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

void *__vdsosym(const char *, const char *);

static long ns(struct timespec t) {
    assert(t.tv_nsec >= 0 && t.tv_nsec < 1000000000);
    return t.tv_sec * 1000000000 + t.tv_nsec;
}

int main(void) {
    int (*clock_fn)(int, struct timespec *) = __vdsosym("LINUX_2.6.39", "__kernel_clock_gettime");
    int (*tod_fn)(struct timeval *, int *) = __vdsosym("LINUX_2.6.39", "__kernel_gettimeofday");
    assert(clock_fn && tod_fn);
    struct timespec wall, mono, t;
    struct timeval tv;
    int tz[2] = {1, 1};
    // Only these two explicit syscalls and the two clocks the vDSO passes on
    // should appear in the trace.
    assert(syscall(SYS_clock_gettime, CLOCK_MONOTONIC, &mono) == 0);
    assert(syscall(SYS_gettimeofday, &tv, NULL) == 0);
    wall = (struct timespec){tv.tv_sec, tv.tv_usec * 1000};
    for (int i = 0; i <= 7; i++) {
        if (i == 2 || i == 3) {
            assert(clock_fn(i, &t) == -EINVAL);
            continue;
        }
        assert(clock_gettime(i, &t) == 0);
        long delta = ns(t) - ns(i == 0 || i == 5 ? wall : mono);
        assert(delta >= 0 && delta < 1000000000);
    }
    assert(tod_fn(&tv, tz) == 0 && !tz[0] && !tz[1]);
    assert(tv.tv_usec >= 0 && tv.tv_usec < 1000000);
    long us = tv.tv_sec * 1000000 + tv.tv_usec;
    assert(us >= ns(wall) / 1000);
    assert(clock_fn(CLOCK_REALTIME, &t) == 0 && us <= ns(t) / 1000);
    puts("vdso checks passed");
}
