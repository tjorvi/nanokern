// musl pthreads on Nano: clone, futex-backed mutexes, condition variables
// and joins, set_tid_address, thread exit, nanosleep and clock_gettime.
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>
#include <sys/syscall.h>

#define THREADS 4
#define ROUNDS 20000

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t changed = PTHREAD_COND_INITIALIZER;
static long counter;
static int arrived, released;
static pid_t tids[THREADS], pids[THREADS];

static void *work(void *arg) {
    long index = (long)arg;
    tids[index] = syscall(SYS_gettid);
    pids[index] = syscall(SYS_getpid);
    for (int i = 0; i < ROUNDS; i++) {
        pthread_mutex_lock(&lock);
        counter++;
        pthread_mutex_unlock(&lock);
    }
    // Every thread waits here until main lets them all go.
    pthread_mutex_lock(&lock);
    arrived++;
    pthread_cond_broadcast(&changed);
    while (!released) pthread_cond_wait(&changed, &lock);
    pthread_mutex_unlock(&lock);
    return (void *)(index * 10);
}

static long elapsed_ms(struct timespec a, struct timespec b) {
    return (b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000;
}

int main(void) {
    struct timespec before, after, nap = { 0, 30 * 1000000 };
    struct timespec bad = { -1, 0 };
    if (syscall(SYS_nanosleep, &bad, NULL) != -1 || errno != EINVAL) return 6;
    bad = (struct timespec){ 0, 1000000000 };
    if (syscall(SYS_nanosleep, &bad, NULL) != -1 || errno != EINVAL) return 7;
    struct timespec zero = { 0, 0 }, left = { 1, 2 };
    if (syscall(SYS_nanosleep, &zero, &left) || left.tv_sec != 1 || left.tv_nsec != 2) return 8;
    clock_gettime(CLOCK_MONOTONIC, &before);
    nanosleep(&nap, 0);
    clock_gettime(CLOCK_MONOTONIC, &after);
    long slept = elapsed_ms(before, after);
    if (slept < 30 || slept > 1000) { printf("slept %ld ms\n", slept); return 1; }

    pthread_t threads[THREADS];
    for (long i = 0; i < THREADS; i++) {
        if (pthread_create(&threads[i], 0, work, (void *)i)) { puts("pthread_create failed"); return 2; }
    }
    pthread_mutex_lock(&lock);
    while (arrived < THREADS) pthread_cond_wait(&changed, &lock);
    released = 1;
    pthread_cond_broadcast(&changed);
    pthread_mutex_unlock(&lock);

    for (long i = 0; i < THREADS; i++) {
        void *result;
        if (pthread_join(threads[i], &result) || (long)result != i * 10) { puts("join failed"); return 3; }
    }
    pid_t pid = getpid();
    for (int i = 0; i < THREADS; i++) {
        if (pids[i] != pid) { puts("thread group PID mismatch"); return 5; }
        if (tids[i] == pid || (i && tids[i] == tids[i - 1])) { puts("thread IDs not distinct"); return 4; }
    }
    printf("threads %d counter %ld\n", THREADS, counter);
    return counter == THREADS * ROUNDS ? 0 : 5;
}
