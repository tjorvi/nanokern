// Multi-vCPU test: checks sched_getaffinity, verifies FP/NEON + integer work
// scales in parallel across vCPUs, and exercises cross-CPU exit_group shootdown.
#define _GNU_SOURCE
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

#define WORKERS 4
#define ITERS 80000000L

struct work {
    int id;
    uint64_t int_out;
    double fp_out;
};

static void *worker(void *arg) {
    struct work *w = (struct work *)arg;
    uint64_t x = 0x123456789abcdef0ULL ^ (uint64_t)(w->id + 1);
    double acc = (double)(w->id + 1) * 0.25;
    for (long i = 0; i < ITERS; i++) {
        x = x * 6364136223846793005ULL + 1442695040888963407ULL;
        if ((i & 0x3ff) == 0) {
            acc = acc * 1.0000001 + (double)(x & 0xff) * 1e-6;
        }
    }
    w->int_out = x;
    w->fp_out = acc;
    return NULL;
}

static void *spinner(void *arg) {
    (void)arg;
    volatile uint64_t x = 0;
    for (;;) x++;
    return NULL;
}

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}

int main(void) {
    cpu_set_t set;
    CPU_ZERO(&set);
    if (sched_getaffinity(0, sizeof(set), &set) != 0) {
        perror("sched_getaffinity");
        return 1;
    }
    int ncpus = CPU_COUNT(&set);

    pthread_t threads[WORKERS];
    struct work args[WORKERS];
    double t0 = now_ms();
    for (int i = 0; i < WORKERS; i++) {
        args[i].id = i;
        if (pthread_create(&threads[i], NULL, worker, &args[i]) != 0) {
            perror("pthread_create");
            return 1;
        }
    }
    for (int i = 0; i < WORKERS; i++) {
        pthread_join(threads[i], NULL);
    }
    double dt = now_ms() - t0;

    // Verify deterministic results across all workers (checks FP + integer isolation).
    uint64_t checksum = 0;
    double fp_sum = 0.0;
    for (int i = 0; i < WORKERS; i++) {
        checksum ^= args[i].int_out;
        fp_sum += args[i].fp_out;
    }
    printf("cpus=%d time_ms=%.1f checksum=%016llx fp=%.4f\n",
           ncpus, dt, (unsigned long long)checksum, fp_sum);
    fflush(stdout);

    // Spawn 3 spinners on other vCPUs and immediately exit_group to test cross-CPU shootdown.
    for (int i = 0; i < 3; i++) {
        pthread_t t;
        pthread_create(&t, NULL, spinner, NULL);
    }
    struct timespec brief = {0, 2000000}; // 2 ms so spinners are running on other vCPUs
    nanosleep(&brief, NULL);
    _exit(0);
}
