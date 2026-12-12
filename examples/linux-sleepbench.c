// Measures what short sleeps cost everyone else on the vCPU: a spinner's
// loop rate alone, then alongside a thread that sleeps 20 µs at a time (as
// Go's sysmon does). Prints the slowdown and the sleeps' real length. Then
// times calls the host service answers (gettid), alone and next to the
// spinner, which shows how promptly a reply interrupts a busy vCPU.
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
    return 0;
}
