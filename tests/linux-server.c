#undef NDEBUG
#include <assert.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static atomic_uchar marker;

static void *defer(void *unused) {
    assert(syscall(SYS_getpid, &marker, 102) == 44);
    assert(marker == 2);
    return NULL;
}

static pthread_t pending_call(void) {
    pthread_t thread;
    marker = 0;
    assert(pthread_create(&thread, NULL, defer, NULL) == 0);
    while (!marker) sched_yield();
    return thread;
}

int main(void) {
    // A declined request reaches Python. Unregistered calls bypass the server.
    assert(syscall(SYS_getpid, 0, 0) == 1);
    char *pages = mmap(NULL, 32768, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    assert(pages != MAP_FAILED);
    char *cross = pages + 16384 - 2;
    memcpy(cross, "abcd", 4);
    pid_t child = fork();
    assert(child >= 0);
    if (!child) {
        assert(syscall(SYS_getpid, cross, 100) == 42);
        assert(!memcmp(cross, "wxyz", 4));
        assert(syscall(SYS_getpid, cross, 101) == 43);
        _exit(0);
    }
    int status;
    assert(waitpid(child, &status, 0) == child && status == 0);
    assert(!memcmp(cross, "abcd", 4)); // Both pages split on copyout.
    // Discard a blocked thread via exit_group. The server must wake to
    // invalidate its saved token even when no other requests are pending.
    child = fork();
    assert(child >= 0);
    if (!child) {
        pending_call();
        _exit(0);
    }
    assert(waitpid(child, &status, 0) == child && status == 0);
    while (!syscall(SYS_getpid, 0, 104)) sched_yield();

    // A later request can complete first while the original is parked.
    pthread_t thread = pending_call();
    assert(syscall(SYS_getpid, 0, 103) == 45);
    assert(pthread_join(thread, NULL) == 0);
    puts("server checks passed");
}
