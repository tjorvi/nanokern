// Filled in by the Linux loaders (linux/service/process/loader.py,
// linux/supervisor/load.rs) before mapping the page read-execute.
typedef unsigned long u64;
__attribute__((visibility("hidden"))) extern const u64 timer_offset, realtime_offset_ns;
struct time_pair { long seconds, fraction; };

static u64 now_ns(void) {
    u64 counter, hz;
    __asm__ volatile("isb; mrs %0, cntvct_el0; mrs %1, cntfrq_el0"
                     : "=r"(counter), "=r"(hz) :: "memory");
    u64 ticks = counter + timer_offset;
    // Split before scaling so long uptimes don't overflow the product.
    return ticks / hz * 1000000000 + ticks % hz * 1000000000 / hz;
}

int __kernel_clock_gettime(int clock, struct time_pair *ts) {
    u64 offset;
    switch (clock) {
    case 0: case 5: // REALTIME, REALTIME_COARSE
        offset = realtime_offset_ns;
        break;
    case 1: case 4: case 6: case 7: // MONOTONIC, RAW, COARSE, BOOTTIME
        offset = 0;
        break;
    default: { // CPU time and the rest, or EINVAL: as on Linux, ask.
        register long x0 __asm__("x0") = clock;
        register struct time_pair *x1 __asm__("x1") = ts;
        register long x8 __asm__("x8") = 113;
        __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x8) : "memory", "cc");
        return x0;
    }
    }
    u64 ns = now_ns() + offset;
    ts->seconds = ns / 1000000000;
    ts->fraction = ns % 1000000000;
    return 0;
}

int __kernel_gettimeofday(struct time_pair *tv, int *tz) {
    if (tv) {
        u64 ns = now_ns() + realtime_offset_ns;
        tv->seconds = ns / 1000000000;
        tv->fraction = ns % 1000000000 / 1000;
    }
    if (tz) tz[0] = tz[1] = 0;
    return 0;
}

__attribute__((naked, section(".sigreturn")))
void __kernel_rt_sigreturn(void) {
    __asm__("mov x8, #139; svc #0");
}
