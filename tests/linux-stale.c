// What a CPU remembers of a mapping ends with the mapping: once a call that
// changes one returns, no thread sees what was there, on any CPU.
#define _GNU_SOURCE
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

#define PAGE 16384
#define PAGES 4
#define THREADS 3
#define FAULT -1
#define check(x) do { if (!(x)) { printf("line %d: %s\n", __LINE__, #x); exit(1); } } while (0)

static _Thread_local sigjmp_buf back;
static void on_fault(int signal) { (void)signal; siglongjmp(back, 1); }

static int touch(volatile char *p, int store) {
    if (sigsetjmp(back, 1)) return FAULT;
    if (store) *p = 9;
    return *p;
}

// The others spin between turns, so each keeps its CPU and what that knows.
static volatile char *at;
static int store, got[THREADS];
static atomic_int turn, done;
static void *other(void *arg) {
    int me = (int)(long)arg;
    for (int seen = 0;;) {
        while (atomic_load(&turn) == seen) ;
        seen = atomic_load(&turn);
        if (!at) return 0;
        got[me] = 0;
        for (int i = 0; i < PAGES; i++) got[me] += touch(at + i * PAGE, store);
        atomic_fetch_add(&done, 1);
    }
}

// What each page holds for every thread, or FAULT.
static void see(const char *when, char *p, int stores, int want) {
    at = p;
    store = stores;
    atomic_store(&done, 0);
    atomic_fetch_add(&turn, 1);
    int mine = 0;
    for (int i = 0; i < PAGES; i++) mine += touch(p + i * PAGE, stores);
    while (atomic_load(&done) != THREADS) ;
    for (int i = 0; i < THREADS; i++) if (got[i] != want * PAGES) { printf("%s: thread %d sees %d\n", when, i, got[i]); exit(1); }
    if (mine != want * PAGES) { printf("%s: the caller sees %d\n", when, mine); exit(1); }
}

static char *map(char *where, int prot, int fd) {
    char *p = mmap(where, PAGES * PAGE, prot, MAP_PRIVATE | (where ? MAP_FIXED : 0) | (fd < 0 ? MAP_ANONYMOUS : 0), fd, 0);
    check(p != MAP_FAILED);
    return p;
}

static void fill(char *p, char value) { for (int i = 0; i < PAGES; i++) p[i * PAGE] = value; }

int main(int argc, char **argv) {
    (void)argc;
    signal(SIGSEGV, on_fault);
    signal(SIGBUS, on_fault);
    FILE *file = fopen(argv[1], "w+");
    check(file);
    for (int i = 0; i < PAGES * PAGE; i++) fputc(5, file);
    check(!fflush(file));
    int fd = fileno(file);
    pthread_t threads[THREADS];
    for (long i = 0; i < THREADS; i++) check(!pthread_create(&threads[i], 0, other, (void *)i));
    for (int round = 0; round < 300; round++) {
        char *p = map(0, PROT_READ | PROT_WRITE, -1);
        fill(p, 1);
        see("mapped", p, 0, 1);
        check(!mprotect(p, PAGES * PAGE, PROT_READ));
        see("read-only", p, 1, FAULT);
        check(!mprotect(p, PAGES * PAGE, PROT_NONE));
        see("no access", p, 0, FAULT);
        check(!mprotect(p, PAGES * PAGE, PROT_READ | PROT_WRITE));
        see("writable again", p, 1, 9);
        // One call that takes pages away and puts others in their place.
        map(p, PROT_READ, fd);
        see("a file in its place", p, 0, 5);
        map(p, PROT_READ | PROT_WRITE, -1);
        see("memory in the file's place", p, 0, 0);
        fill(p, 3);
        see("filled", p, 0, 3);
        check(!madvise(p, PAGES * PAGE, MADV_DONTNEED));
        see("dropped", p, 0, 0);
        fill(p, 4);
        char *q = map(0, PROT_READ | PROT_WRITE, -1);
        fill(q, 6);
        see("the target", q, 0, 6);
        see("the source", p, 0, 4);
        check(mremap(p, PAGES * PAGE, PAGES * PAGE, MREMAP_MAYMOVE | MREMAP_FIXED, q) == q);
        see("moved here", q, 0, 4);
        see("moved away", p, 0, FAULT);
        check(!munmap(q, PAGES * PAGE));
        // Its frames go to others at once.
        char *next = map(0, PROT_READ | PROT_WRITE, -1);
        fill(next, 7);
        if (next != q) see("unmapped", q, 0, FAULT);
        check(!munmap(next, PAGES * PAGE));
    }
    at = 0;
    atomic_fetch_add(&turn, 1);
    for (int i = 0; i < THREADS; i++) pthread_join(threads[i], 0);
    puts("stale passed");
    return 0;
}
