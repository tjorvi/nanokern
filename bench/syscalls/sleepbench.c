// Measures what short sleeps cost everyone else on the vCPU: a spinner's
// loop rate alone, then alongside a thread that sleeps 20 µs at a time (as
// Go's sysmon does). Prints the slowdown and the sleeps' real length. Then
// times calls the host service answers (gettid), alone and next to the
// spinner, which shows how promptly a reply interrupts a busy vCPU.
// Then two threads hand a turn back and forth through a private futex,
// as Go's notes and musl's locks do, and it prints each round trip. Last,
// three threads pass a turn around a ring with a condition variable
// broadcast, which musl hands over with FUTEX_REQUEUE onto the mutex.
#include <linux/futex.h>
#include <pthread.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <stdatomic.h>
#include <stdio.h>
#include <time.h>

static atomic_int stop;
static long sleeps;

static double seconds(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

static long calls;

static void *caller(void *arg) {
    (void)arg;
    while (!atomic_load(&stop)) { syscall(SYS_gettid); calls++; }
    return 0;
}

static void *sleeper(void *arg) {
    (void)arg;
    struct timespec nap = {0, 20000};
    while (!atomic_load(&stop)) { nanosleep(&nap, 0); sleeps++; }
    return 0;
}

static atomic_int turn;
static long trips;

static void futex(atomic_int *word, int op, int value) {
    syscall(SYS_futex, word, op | FUTEX_PRIVATE_FLAG, value, 0, 0, 0);
}

// Waits for its turn, then passes it on. Thread 0 counts round trips.
static void *player(void *arg) {
    int me = (int)(long)arg;
    while (!atomic_load(&stop)) {
        int seen;
        while ((seen = atomic_load(&turn)) != me && !atomic_load(&stop)) futex(&turn, FUTEX_WAIT, seen);
        if (me == 0) trips++;
        atomic_store(&turn, !me);
        futex(&turn, FUTEX_WAKE, 1);
    }
    futex(&turn, FUTEX_WAKE, 1);
    return 0;
}

#define RING 3
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t turned = PTHREAD_COND_INITIALIZER;
static int ring_turn;
static long passes;

static void *ring_player(void *arg) {
    int me = (int)(long)arg;
    pthread_mutex_lock(&lock);
    while (!atomic_load(&stop)) {
        if (ring_turn != me) {
            pthread_cond_wait(&turned, &lock);
            continue;
        }
        passes++;
        ring_turn = (me + 1) % RING;
        pthread_cond_broadcast(&turned);
    }
    pthread_mutex_unlock(&lock);
    return 0;
}

static double spin(double duration) {
    volatile unsigned long count = 0;
    double start = seconds(), now;
    do {
        for (int i = 0; i < 4096; i++) count++;
    } while ((now = seconds()) - start < duration);
    return count / (now - start);
}

int main(void) {
    double alone = spin(2);
    pthread_t thread;
    pthread_create(&thread, 0, sleeper, 0);
    double start = seconds();
    double shared = spin(2);
    atomic_store(&stop, 1);
    pthread_join(thread, 0);
    double elapsed = seconds() - start;
    printf("spinner keeps %.1f%% of its rate; %.0f sleeps/s, each %.1f us\n",
           100 * shared / alone, sleeps / elapsed, 1e6 * elapsed / sleeps);

    atomic_store(&stop, 0);
    start = seconds();
    while (seconds() - start < 1) { syscall(SYS_gettid); calls++; }
    double quiet = calls / (seconds() - start);
    calls = 0;
    pthread_create(&thread, 0, caller, 0);
    start = seconds();
    shared = spin(2);
    atomic_store(&stop, 1);
    pthread_join(thread, 0);
    elapsed = seconds() - start;
    printf("host calls: %.1f us each alone, %.1f us next to the spinner, which keeps %.1f%%\n",
           1e6 / quiet, 1e6 * elapsed / calls, 100 * shared / alone);

    atomic_store(&stop, 0);
    pthread_t players[2];
    for (long i = 0; i < 2; i++) pthread_create(&players[i], 0, player, (void *)i);
    start = seconds();
    while (seconds() - start < 2) {
        struct timespec nap = {0, 10000000};
        nanosleep(&nap, 0);
    }
    atomic_store(&stop, 1);
    // Wake both, whichever holds the turn.
    atomic_store(&turn, 2);
    futex(&turn, FUTEX_WAKE, 2);
    for (int i = 0; i < 2; i++) pthread_join(players[i], 0);
    elapsed = seconds() - start;
    printf("futex ping-pong: %.0f round trips/s, %.1f us each\n", trips / elapsed, 1e6 * elapsed / trips);

    atomic_store(&stop, 0);
    pthread_t ring[RING];
    for (long i = 0; i < RING; i++) pthread_create(&ring[i], 0, ring_player, (void *)i);
    start = seconds();
    while (seconds() - start < 2) {
        struct timespec nap = {0, 10000000};
        nanosleep(&nap, 0);
    }
    pthread_mutex_lock(&lock);
    atomic_store(&stop, 1);
    pthread_cond_broadcast(&turned);
    pthread_mutex_unlock(&lock);
    for (int i = 0; i < RING; i++) pthread_join(ring[i], 0);
    elapsed = seconds() - start;
    printf("condvar ring: %.0f passes/s, %.1f us each\n", passes / elapsed, 1e6 * elapsed / passes);
    return 0;
}
