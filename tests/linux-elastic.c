// The host changes how many CPUs dispatch work. Linux still sees four.
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "failed line %d: %s (%d)\n", __LINE__, #x, errno); _exit(1); } } while (0)
static uint64_t hz, end, expected_mask = 15;
static atomic_int ready, go;

static uint64_t now(void) {
    uint64_t value;
    __asm__ volatile("isb; mrs %0,cntvct_el0" : "=r"(value) :: "memory");
    return value;
}

static void affinity(void) {
    uint64_t mask = 0;
    CHECK(syscall(SYS_sched_getaffinity, 0, sizeof mask, &mask) == sizeof mask && mask == expected_mask);
}

static void *busy(void *arg) {
    atomic_fetch_add(&ready, 1);
    while (!atomic_load(&go)) sched_yield();
    // No traps. Shrink has to interrupt an unopposed, tickless worker.
    uint64_t value = 0;
    while (now() < end) value++;
    CHECK(value);
    affinity();
    return arg;
}

static void compute(int ms) {
    pthread_t threads[3];
    for (int i = 0; i < 3; i++) CHECK(!pthread_create(threads+i, NULL, busy, NULL));
    while (atomic_load(&ready) != 3) sched_yield();
    puts("running");
    fflush(stdout);
    end = now() + ms*hz/1000;
    atomic_store(&go, 1);
    busy(NULL);
    for (int i = 0; i < 3; i++) CHECK(!pthread_join(threads[i], NULL));
}

static void sleep_ns(long ns) {
    struct timespec delay = {0, ns};
    uint64_t start = now();
    CHECK(!nanosleep(&delay, NULL));
    CHECK(now() - start >= hz*ns/1000000000);
}

static void *sleeper(void *arg) {
    for (int i = 0; i < 80; i++) {
        sleep_ns(500000L * (1 + (i + (long)arg) % 6));
        affinity();
    }
    return NULL;
}

static void timers(void) {
    pthread_t t[4];
    for (long i = 0; i < 4; i++) CHECK(!pthread_create(t+i, NULL, sleeper, (void *)i));
    for (int i = 0; i < 4; i++) CHECK(!pthread_join(t[i], NULL));
    // With nobody left to run, a deadline must still wake the VM.
    puts("sleeping");
    fflush(stdout);
    sleep_ns(250000000);
}

static void copies(void) {
    size_t page = sysconf(_SC_PAGESIZE);
    char *p = mmap(NULL, 10*page, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    CHECK(p != MAP_FAILED && !mprotect(p+9*page, page, PROT_NONE));
    CHECK(syscall(SYS_getrandom, p, 0, 0) == 0);
    CHECK(syscall(SYS_getrandom, p, 8*page, 8) == -1 && errno == EINVAL);
    CHECK(syscall(SYS_getrandom, p, 1, 6) == -1 && errno == EINVAL);
    CHECK(syscall(SYS_getrandom, p+9*page-63, 80, 0) == -1 && errno == EFAULT);
    CHECK(syscall(SYS_getrandom, p+9*page-64, 128, 0) == 64);
    // Short result after several complete mailbox turns and a partial batch.
    CHECK(syscall(SYS_getrandom, p+64, 9*page, 0) == 9*page-64);
    p[0] = p[8*page+2] = 42;
    CHECK(syscall(SYS_getrandom, p+1, 8*page+1, 0) == 8*page+1);
    CHECK(p[0] == 42 && p[8*page+2] == 42);
    CHECK(!munmap(p, 10*page));
    int fd = memfd_create("output", MFD_CLOEXEC);
    CHECK(fd >= 0 && !ftruncate(fd, page));
    p = mmap(NULL, page, PROT_READ|PROT_WRITE, MAP_SHARED, fd, 0);
    CHECK(p != MAP_FAILED && syscall(SYS_getrandom, p, 128, 0) == 128);
    CHECK(!munmap(p, page) && !close(fd));
}

static atomic_uint queries;
static atomic_int stop_queries;

static void *short_calls(void *arg) {
    pid_t pid = getpid();
    while (!atomic_load(&stop_queries)) {
        CHECK(syscall(SYS_getpid) == pid);
        atomic_fetch_add(&queries, 1);
    }
    return arg;
}

// The same supervisor answers both calls. Check progress, without
// depending on a specific host speed or a bound on wakeup latency.
static void sharing(void) {
    const size_t bytes = 8 * 1024 * 1024;
    void *p = malloc(bytes);
    CHECK(p);
    pthread_t other;
    CHECK(!pthread_create(&other, NULL, short_calls, NULL));
    while (!atomic_load(&queries)) sched_yield();
    unsigned before = atomic_load(&queries);
    CHECK(syscall(SYS_getrandom, p, bytes, 0) == bytes);
    unsigned during = atomic_load(&queries) - before;
    atomic_store(&stop_queries, 1);
    CHECK(!pthread_join(other, NULL));
    CHECK(during > 1);
    free(p);
}

static void *bulk(void *arg) {
    const size_t bytes = 2 * 1024 * 1024;
    void *p = malloc(bytes);
    CHECK(p);
    atomic_fetch_add(&ready, 1);
    for (unsigned i = 0; ; i++) {
        // On one CPU, a worker completing 32 MiB before the cancelling
        // thread can run would mean requeues kept jumping the local queue.
        if (expected_mask == 1) CHECK(i < 16);
        CHECK(syscall(SYS_getrandom, p, bytes, 0) == bytes);
    }
    return arg;
}

// Revoke both queued and delivered requests, then reuse the caller slots.
static void cancel(void) {
    for (int i = 0; i < 4; i++) {
        pid_t pid = fork();
        CHECK(pid >= 0);
        if (!pid) {
            pthread_t threads[3];
            for (int j = 0; j < 3; j++) CHECK(!pthread_create(threads+j, NULL, bulk, NULL));
            while (atomic_load(&ready) != 3) sched_yield();
            sleep_ns(500000);
            syscall(SYS_exit_group, 42);
            _exit(1);
        }
        int status;
        CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 42);
        char buf[128];
        CHECK(syscall(SYS_getrandom, buf, sizeof buf, 0) == sizeof buf);
    }
}

int main(int argc, char **argv) {
    __asm__ volatile("mrs %0,cntfrq_el0" : "=r"(hz));
    if (argc == 2 && !strcmp(argv[1], "single")) expected_mask = 1;
    affinity();
    if (argc == 2 && expected_mask != 1) {
        int ms = atoi(argv[1]);
        CHECK(ms > 0);
        compute(ms);
    } else {
        copies();
        sharing();
        cancel();
        if (expected_mask != 1) timers();
    }
    affinity();
    puts("elastic guest passed");
    return 0;
}
