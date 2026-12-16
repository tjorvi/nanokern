// Shared memory without the host service: anonymous shared mappings across
// fork, futexes in them, mappings of files that agree with read and write
// in both directions, a mapping far past the end of a file that grows (as
// bbolt and etcd have one), SIGBUS, protection, memfd_create and its seals,
// madvise, and pages given back. Run with a writable directory.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;
#define CHECK(cond) do { if (!(cond)) { printf("failed: %s (line %d, errno %d)\n", #cond, __LINE__, errno); failures++; } } while (0)
#define PAGE 16384
#define MIB (1 << 20)

static sigjmp_buf jump;
static volatile int last_code;
static void caught(int sig, siginfo_t *info, void *context) {
    (void)context;
    last_code = info->si_code;
    siglongjmp(jump, sig);
}

// The signal that reading or writing a byte raises, or zero.
static int touch(volatile char *p, int write) {
    int sig = sigsetjmp(jump, 1);
    if (sig) return sig;
    if (write) *p = 1; else (void)*p;
    return 0;
}

static int child_status(pid_t pid) {
    int status = -1;
    waitpid(pid, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static void anonymous(void) {
    char *p = mmap(0, 8 * PAGE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(p != MAP_FAILED);
    p[0] = 1;
    pid_t pid = fork();
    if (!pid) {
        // A grandchild shares it too, and so does a mapping split in two.
        if (p[0] != 1) _exit(1);
        p[5 * PAGE] = 7;
        munmap(p + 2 * PAGE, PAGE);
        if (!fork()) { p[6 * PAGE] = 8; _exit(0); }
        wait(0);
        _exit(p[6 * PAGE] == 8 ? 0 : 2);
    }
    CHECK(child_status(pid) == 0);
    CHECK(p[5 * PAGE] == 7 && p[6 * PAGE] == 8 && p[2 * PAGE] == 0);

    // Far more than is mapped at first: touched by one, seen by the other,
    // directly and through calls.
    size_t big = 200 * (size_t)MIB;
    char *q = mmap(0, big, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(q != MAP_FAILED);
    int ends[2];
    CHECK(pipe(ends) == 0);
    pid = fork();
    if (!pid) {
        for (size_t at = 0; at < big; at += 5 * MIB) q[at] = (char)(at / MIB + 1);
        // Pages nobody has touched, as the buffers of calls.
        if (write(ends[1], q + 101 * MIB, 4) != 4) _exit(1);
        if (write(ends[1], "page", 4) != 4) _exit(2);
        _exit(0);
    }
    CHECK(child_status(pid) == 0);
    int good = 1;
    for (size_t at = 0; at < big; at += 5 * MIB) good &= q[at] == (char)(at / MIB + 1);
    CHECK(good);
    CHECK(read(ends[0], q + 151 * MIB - 2, 8) == 8 && !memcmp(q + 151 * MIB - 2, "\0\0\0\0page", 8));
    close(ends[0]);
    close(ends[1]);
    CHECK(munmap(q, big) == 0);
    munmap(p, 8 * PAGE);
}

struct shared { pthread_mutex_t lock; pthread_cond_t ready; int count, turn; };

static void futexes(void) {
    struct shared *s = mmap(0, sizeof *s, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    pthread_mutexattr_t ma;
    pthread_condattr_t ca;
    pthread_mutexattr_init(&ma);
    pthread_condattr_init(&ca);
    pthread_mutexattr_setpshared(&ma, PTHREAD_PROCESS_SHARED);
    pthread_condattr_setpshared(&ca, PTHREAD_PROCESS_SHARED);
    pthread_mutex_init(&s->lock, &ma);
    pthread_cond_init(&s->ready, &ca);
    pid_t pids[4];
    for (int i = 0; i < 4; i++) if (!(pids[i] = fork())) {
        for (int n = 0; n < 200; n++) {
            pthread_mutex_lock(&s->lock);
            while (s->turn != i) pthread_cond_wait(&s->ready, &s->lock);
            s->turn = (i + 1) % 4;
            s->count++;
            pthread_cond_broadcast(&s->ready);
            pthread_mutex_unlock(&s->lock);
        }
        _exit(0);
    }
    for (int i = 0; i < 4; i++) CHECK(child_status(pids[i]) == 0);
    CHECK(s->count == 800);
    munmap(s, sizeof *s);
}

static void files(const char *dir) {
    char path[200], buffer[64] = "";
    snprintf(path, sizeof path, "%s/shared", dir);
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
    CHECK(fd >= 0 && ftruncate(fd, 3 * PAGE + 100) == 0);
    char *p = mmap(0, 8 * PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    CHECK(p != MAP_FAILED);
    strcpy(p + PAGE, "stored");
    CHECK(pread(fd, buffer, 6, PAGE) == 6 && !strcmp(buffer, "stored"));
    CHECK(pwrite(fd, "written", 8, 2 * PAGE) == 8 && !strcmp(p + 2 * PAGE, "written"));
    // Another mapping, in another process and at another offset.
    pid_t pid = fork();
    if (!pid) {
        int other = open(path, O_RDWR);
        char *q = mmap(0, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, other, PAGE);
        if (q == MAP_FAILED || strcmp(q, "stored")) _exit(1);
        strcpy(q, "changed");
        _exit(0);
    }
    CHECK(child_status(pid) == 0 && !strcmp(p + PAGE, "changed"));
    // The last page ends in zeroes; the ones after it are not there.
    CHECK(touch(p + 3 * PAGE + 200, 0) == 0);
    CHECK(touch(p + 4 * PAGE, 0) == SIGBUS && last_code == BUS_ADRERR);
    CHECK(write(fd, p + 4 * PAGE, 1) == -1 && errno == EFAULT);
    CHECK(ftruncate(fd, 5 * PAGE) == 0 && touch(p + 4 * PAGE, 1) == 0 && p[4 * PAGE] == 1);
    CHECK(msync(p, 5 * PAGE, MS_SYNC) == 0 && msync(p + 1, PAGE, MS_SYNC) == -1 && errno == EINVAL);
    CHECK(munmap(p, 8 * PAGE) == 0);
    CHECK(pread(fd, buffer, 8, PAGE) == 8 && !strcmp(buffer, "changed"));
    // Nobody maps it now, so this comes from the file itself.
    char *again = mmap(0, PAGE, PROT_READ, MAP_PRIVATE, fd, PAGE);
    CHECK(again != MAP_FAILED && !strcmp(again, "changed"));
    munmap(again, PAGE);

    int readonly = open(path, O_RDONLY);
    CHECK(mmap(0, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, readonly, 0) == MAP_FAILED && errno == EACCES);
    char *r = mmap(0, PAGE, PROT_READ, MAP_SHARED, readonly, PAGE);
    CHECK(r != MAP_FAILED && !strcmp(r, "changed"));
    CHECK(touch(r, 1) == SIGSEGV && last_code == SEGV_ACCERR);
    CHECK(mprotect(r, PAGE, PROT_READ | PROT_WRITE) == -1 && errno == EACCES);
    CHECK(read(fd, r, 1) == -1 && errno == EFAULT);
    munmap(r, PAGE);
    close(readonly);
    char *w = mmap(0, PAGE, PROT_READ, MAP_SHARED, fd, PAGE);
    CHECK(mprotect(w, PAGE, PROT_READ | PROT_WRITE) == 0);
    strcpy(w, "upgraded");
    CHECK(mprotect(w, PAGE, PROT_NONE) == 0 && touch(w, 0) == SIGSEGV);
    munmap(w, PAGE);
    CHECK(pread(fd, buffer, 9, PAGE) == 9 && !strcmp(buffer, "upgraded"));
    close(fd);
    unlink(path);
}

// As bbolt does it: one mapping much larger than the file, written with
// pwrite, synced, and read through the mapping, by four threads.
#define DB (64 * MIB)
static char *db;
static void *reader(void *arg) {
    size_t bad = 0;
    for (int round = 0; round < 3; round++)
        for (size_t at = (size_t)arg * PAGE; at < DB; at += 4 * PAGE)
            bad += *(size_t *)(db + at) != at / PAGE + 1;
    return (void *)bad;
}

static void database(const char *dir) {
    char path[200];
    snprintf(path, sizeof path, "%s/db", dir);
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
    CHECK(fd >= 0 && ftruncate(fd, 2 * PAGE) == 0);
    db = mmap(0, (size_t)10 << 30, PROT_READ, MAP_SHARED, fd, 0);
    CHECK(db != MAP_FAILED);
    if (db == MAP_FAILED) return;
    madvise(db, (size_t)10 << 30, MADV_RANDOM);
    char *page = calloc(1, PAGE);
    for (size_t at = 0; at < DB; at += PAGE) {
        if (at % (16 * MIB) == 0) CHECK(ftruncate(fd, at + 16 * MIB) == 0 && fdatasync(fd) == 0);
        *(size_t *)page = at / PAGE + 1;
        if (pwrite(fd, page, PAGE, at) != PAGE) { CHECK(!"pwrite"); break; }
        if (at % (8 * MIB) == 0) CHECK(fdatasync(fd) == 0 && *(size_t *)(db + at) == at / PAGE + 1);
    }
    pthread_t threads[4];
    void *bad;
    for (size_t i = 0; i < 4; i++) pthread_create(&threads[i], 0, reader, (void *)i);
    for (int i = 0; i < 4; i++) { pthread_join(threads[i], &bad); CHECK(bad == 0); }
    CHECK(munmap(db, (size_t)10 << 30) == 0);
    free(page);
    close(fd);
    unlink(path);
}

static void memfd(const char *self) {
    char buffer[64] = "", link[64];
    int fd = memfd_create("note", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    CHECK(fd >= 0 && fcntl(fd, F_GETFD) == FD_CLOEXEC);
    CHECK(write(fd, "in memory", 10) == 10);
    char *p = mmap(0, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    CHECK(p != MAP_FAILED && !strcmp(p, "in memory"));
    pid_t pid = fork();
    if (!pid) { strcpy(p, "elsewhere"); _exit(0); }
    CHECK(child_status(pid) == 0 && pread(fd, buffer, 10, 0) == 10 && !strcmp(buffer, "elsewhere"));
    CHECK(fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE) == -1 && errno == EBUSY);
    munmap(p, PAGE);
    CHECK(fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL) == 0);
    CHECK(fcntl(fd, F_GET_SEALS) == 15);
    CHECK(write(fd, "x", 1) == -1 && errno == EPERM);
    CHECK(ftruncate(fd, 0) == -1 && errno == EPERM);
    CHECK(mmap(0, PAGE, PROT_WRITE, MAP_SHARED, fd, 0) == MAP_FAILED && errno == EPERM);
    CHECK(fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE) == -1 && errno == EPERM);
    close(fd);

    // A program run from memory, as runc runs a copy of itself.
    int from = open(self, O_RDONLY), to = memfd_create("copy", MFD_CLOEXEC);
    static char chunk[65536];
    ssize_t n;
    while ((n = read(from, chunk, sizeof chunk)) > 0) if (write(to, chunk, n) != n) { CHECK(!"copy"); break; }
    close(from);
    for (int by_path = 0; by_path < 2; by_path++) {
        pid = fork();
        if (!pid) {
            char *argv[] = { "copy", "exit", 0 }, *envp[] = { 0 };
            snprintf(link, sizeof link, "/proc/self/fd/%d", to);
            if (by_path) execve(link, argv, envp); else fexecve(to, argv, envp);
            _exit(errno);
        }
        int status = child_status(pid);
        if (status != 42) printf("by path %d: %d\n", by_path, status);
        CHECK(status == 42);
    }
    close(to);
}

static void advice(void) {
    char *p = mmap(0, 4 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    memset(p, 1, 4 * PAGE);
    CHECK(madvise(p + PAGE, PAGE, MADV_DONTNEED) == 0 && p[0] == 1 && p[PAGE] == 0 && p[2 * PAGE] == 1);
    CHECK(madvise(p, PAGE, 999) == -1 && errno == EINVAL);
    munmap(p, 4 * PAGE);
    CHECK(madvise(p, PAGE, MADV_DONTNEED) == -1 && errno == ENOMEM);
}

// Much more in turn than there is at once, given back by munmap, by exits
// and by mapping over it.
static void reuse(void) {
    for (int i = 0; i < 60; i++) {
        size_t size = 64 * (size_t)MIB;
        char *p = mmap(0, size, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) { CHECK(!"mmap"); return; }
        for (size_t at = 0; at < size; at += 4 * PAGE) {
            if (p[at]) { CHECK(!"not zero"); return; }
            p[at] = 1;
        }
        if (i % 3 == 0) munmap(p, size);
        if (i % 3 == 1) {
            char *q = mmap(p, size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
            CHECK(q == p && touch(p, 0) == SIGSEGV);
            munmap(p, size);
        }
        if (i % 3 == 2) {
            pid_t pid = fork();
            if (!pid) _exit(p[4 * PAGE] == 1 ? 0 : 1);
            munmap(p, size);
            CHECK(child_status(pid) == 0);
        }
    }
}

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "exit")) return 42;
    setvbuf(stdout, 0, _IOLBF, 0);
    struct sigaction sa = { 0 };
    sa.sa_sigaction = caught;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGBUS, &sa, 0);
    sigaction(SIGSEGV, &sa, 0);
    anonymous();
    futexes();
    for (int i = 1; i < argc; i++) { files(argv[i]); database(argv[i]); }
    memfd("/bin/shared");
    advice();
    reuse();
    puts(failures ? "shared memory checks failed" : "shared memory checks passed");
    return failures != 0;
}
