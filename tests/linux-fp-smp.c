// FP and SIMD state survives syscalls and moves between vCPUs intact. Each
// thread fills all 32 vector registers and FPCR with a pattern of its own,
// makes a syscall (a round trip through the supervisor, or sched_yield, which
// lets another thread or vCPU take over), and checks every register after.
// More threads than vCPUs keep the registers changing hands.
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>

#define THREADS 12
#define ROUNDS 4000

static int failures;

// Fills v0-v31 with seed + n in both lanes and FPCR with `fpcr`, makes
// syscall `nr`, and stores the registers and FPCR as they came back.
static void round_trip(unsigned long seed, unsigned long fpcr, long nr, unsigned long out[65]) {
    register long x8 __asm__("x8") = nr;
    __asm__ volatile(
        "msr fpcr, %[fpcr]\n"
        ".irp r,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31\n"
        "add x11, %[seed], #\\r\n"
        "dup v\\r\\().2d, x11\n"
        ".endr\n"
        "svc #0\n"
        ".irp r,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31\n"
        "str q\\r, [%[out], #(\\r * 16)]\n"
        ".endr\n"
        "mrs x11, fpcr\n"
        "str x11, [%[out], #512]\n"
        "msr fpcr, xzr\n"
        : "+r"(x8)
        : [seed] "r"(seed), [fpcr] "r"(fpcr), [out] "r"(out)
        : "x0", "x11", "memory",
          "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7", "v8", "v9", "v10", "v11", "v12", "v13", "v14", "v15",
          "v16", "v17", "v18", "v19", "v20", "v21", "v22", "v23", "v24", "v25", "v26", "v27", "v28", "v29", "v30", "v31");
}

static void *worker(void *arg) {
    long id = (long)arg;
    unsigned long out[65];
    // Rounding mode (bits 22-23) differs between threads.
    unsigned long fpcr = (unsigned long)(id & 3) << 22;
    for (long i = 0; i < ROUNDS; i++) {
        unsigned long seed = (unsigned long)id << 40 | (unsigned long)i << 8;
        round_trip(seed, fpcr, i & 1 ? 124 : 173, out); // sched_yield, getppid
        for (int r = 0; r < 32; r++) {
            if (out[2 * r] != seed + r || out[2 * r + 1] != seed + r) {
                fprintf(stderr, "thread %ld round %ld: v%d is %lx:%lx, not %lx\n",
                        id, i, r, out[2 * r + 1], out[2 * r], seed + r);
                __atomic_add_fetch(&failures, 1, __ATOMIC_RELAXED);
                return NULL;
            }
        }
        if (out[64] != fpcr) {
            fprintf(stderr, "thread %ld round %ld: fpcr is %lx, not %lx\n", id, i, out[64], fpcr);
            __atomic_add_fetch(&failures, 1, __ATOMIC_RELAXED);
            return NULL;
        }
    }
    return NULL;
}

int main(void) {
    pthread_t threads[THREADS];
    for (long i = 0; i < THREADS; i++) {
        if (pthread_create(&threads[i], NULL, worker, (void *)i) != 0) { perror("pthread_create"); return 1; }
    }
    for (int i = 0; i < THREADS; i++) pthread_join(threads[i], NULL);
    if (failures) { printf("fp state lost in %d threads\n", failures); return 1; }
    printf("fp state kept\n");
    return 0;
}
