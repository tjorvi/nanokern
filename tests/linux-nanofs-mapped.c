// Programs map a NanoFS image's own pages. Whatever happens to a file, its
// mappings must show that file or nothing, never what its pages hold next.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define PAGE 16384
#define PAGES 64
#define SIZE (PAGES * PAGE)
#define check(x) do { if (!(x)) { printf("line %d: %s (errno %d)\n", __LINE__, #x, errno); exit(1); } } while (0)

// Each word of a file names the file and its place. Zero is never a word.
static unsigned word(int file, long i) { return (unsigned)file << 24 | (unsigned)i << 1 | 1; }

static const char *name(int file) {
    static char path[2][32];
    static int next;
    snprintf(path[next ^= 1], 32, "/data/%d", file);
    return path[next];
}

static int is(const unsigned *p, int file, long from, long to) {
    for (long i = from / 4; i < to / 4; i++) if (p[i] != word(file, i)) return 0;
    return 1;
}

static unsigned *map(int file, int flags) {
    int fd = open(name(file), O_RDONLY);
    check(fd >= 0);
    unsigned *p = mmap(0, SIZE, PROT_READ, flags, fd, 0);
    check(p != MAP_FAILED);
    close(fd);
    check(is(p, file, 0, SIZE));
    return p;
}

// Takes up every page the volume has free with bytes no other file holds.
static void reuse(void) {
    static char other[SIZE];
    static int n;
    memset(other, 0xee, SIZE);
    for (int i = 0; i < 8; i++) {
        char path[32];
        snprintf(path, 32, "/data/other%d", n++);
        int fd = open(path, O_CREAT | O_WRONLY, 0600);
        check(fd >= 0 && write(fd, other, SIZE) == SIZE);
        close(fd);
    }
}

static int touch_signal(const volatile unsigned *p) {
    pid_t pid = fork();
    check(pid >= 0);
    if (!pid) { signal(SIGBUS, SIG_DFL); (void)*p; _exit(0); }
    int status;
    check(waitpid(pid, &status, 0) == pid);
    return WIFSIGNALED(status) ? WTERMSIG(status) : 0;
}

static void changes(void) {
    // A write reaches the mappings of this process and of another.
    unsigned *a = map(1, MAP_SHARED), *b = map(1, MAP_PRIVATE);
    int go[2], done[2];
    char c;
    check(!pipe(go) && !pipe(done));
    pid_t pid = fork();
    if (!pid) {
        unsigned *own = map(1, MAP_SHARED);
        check(write(done[1], "", 1) == 1 && read(go[0], &c, 1) == 1);
        _exit(!(a[PAGE / 4] == 0xabcdabcd && own[PAGE / 4] == 0xabcdabcd && is(own, 1, 2 * PAGE, SIZE)));
    }
    check(read(done[0], &c, 1) == 1);
    int fd = open(name(1), O_RDWR);
    unsigned value = 0xabcdabcd;
    check(pwrite(fd, &value, 4, PAGE) == 4);
    reuse();
    check(a[PAGE / 4] == value && is(a, 1, 0, PAGE) && is(a, 1, 2 * PAGE, SIZE) && is(b, 1, 2 * PAGE, SIZE));
    int status;
    check(write(go[1], "", 1) == 1 && waitpid(pid, &status, 0) == pid && status == 0);
    // Its own mapping is a write's source.
    check(pwrite(fd, a + 2 * PAGE / 4, PAGE, 0) == PAGE && !memcmp(a, a + 2 * PAGE / 4, PAGE));
    close(fd);

    // What a truncation frees goes to other files, not to the mappings.
    a = map(2, MAP_SHARED);
    b = map(2, MAP_PRIVATE);
    check(!truncate(name(2), PAGE + 100));
    reuse();
    check(is(a, 2, 0, PAGE + 100) && is(b, 2, 0, PAGE + 100) && a[PAGE / 4 + 25] == 0);
    check(touch_signal(a + 2 * PAGE / 4) == SIGBUS && touch_signal(b + SIZE / 4 - 1) == SIGBUS);

    // An unlinked or replaced file lasts as long as its mappings.
    a = map(3, MAP_PRIVATE);
    check(!unlink(name(3)));
    b = map(4, MAP_SHARED);
    check(!rename("/data/5", name(4)));
    reuse();
    check(is(a, 3, 0, SIZE) && is(b, 4, 0, SIZE));
    // Its last mapping turns into private copies, which frees the file.
    check(!mprotect(a, SIZE, PROT_READ | PROT_WRITE));
    reuse();
    check(is(a, 3, 0, SIZE));
    memset(a, 0, SIZE);
    check(!munmap(b, SIZE));

    // Stores to a private copy stay there. Stores to a shared mapping do not.
    a = map(6, MAP_PRIVATE);
    check(!mprotect(a, SIZE, PROT_READ | PROT_WRITE));
    memset(a, 0x11, SIZE);
    b = map(6, MAP_SHARED);
    fd = open(name(6), O_RDWR);
    unsigned *w = mmap(0, SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    check(w != MAP_FAILED && is(w, 6, 0, SIZE));
    w[5 * PAGE / 4] = 77;
    check(b[5 * PAGE / 4] == 77 && pread(fd, &value, 4, 5 * PAGE) == 4 && value == 77);
    check(!msync(w, SIZE, MS_SYNC) && !munmap(w, SIZE) && !munmap(b, SIZE));
    check(pread(fd, &value, 4, 5 * PAGE) == 4 && value == 77);
    close(fd);
}

// One thread maps a file and starts it over and over while others change it.
static atomic_int stop;
static void *change(void *arg) {
    static char fill[2][SIZE];
    int me = (int)(long)arg;
    while (!stop) {
        int fd = open("/data/7", O_RDWR);
        check(fd >= 0);
        check(!ftruncate(fd, (me + 1) * PAGE));
        char path[32];
        snprintf(path, 32, "/data/race%d", me);
        int other = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0600);
        memset(fill[me], 0xee, SIZE);
        check(other >= 0 && write(other, fill[me], SIZE) == SIZE);
        close(other);
        for (long i = 0; i < SIZE / 4; i++) ((unsigned *)fill[me])[i] = word(7, i);
        check(pwrite(fd, fill[me], SIZE, 0) == SIZE);
        close(fd);
    }
    return 0;
}

static sigjmp_buf past_end;
static void on_bus(int signal) { (void)signal; siglongjmp(past_end, 1); }

static void race(void) {
    signal(SIGBUS, on_bus);
    pthread_t threads[2];
    for (long i = 0; i < 2; i++) check(!pthread_create(&threads[i], 0, change, (void *)i));
    for (int i = 0; i < 1500; i++) {
        int fd = open("/data/7", O_RDONLY);
        unsigned *p = mmap(0, SIZE, PROT_READ, i & 1 ? MAP_SHARED : MAP_PRIVATE, fd, 0);
        check(p != MAP_FAILED);
        close(fd);
        for (int k = 0; k < PAGE / 4; k += 64) {
            unsigned got = ((volatile unsigned *)p)[k];
            if (got != word(7, k)) { printf("race: word %d is %x\n", k, got); exit(1); }
        }
        // Later pages come and go. They hold the file's words, zeros, or nothing.
        for (volatile int page = 2; page < PAGES; page += 3) {
            if (sigsetjmp(past_end, 1)) continue;
            int k = page * (PAGE / 4);
            unsigned got = ((volatile unsigned *)p)[k];
            if (got && got != word(7, k)) { printf("race: word %d is %x\n", k, got); exit(1); }
        }
        check(!munmap(p, SIZE));
    }
    signal(SIGBUS, SIG_DFL);
    stop = 1;
    for (int i = 0; i < 2; i++) pthread_join(threads[i], 0);
}

// Code in a file runs as it was last written, on every CPU, however often its
// pages ran before with other code in them.
static unsigned *code;
static int expected;
static void *call(void *arg) {
    (void)arg;
    for (int page = 0; page < PAGES; page++) {
        int got = ((int (*)(void))(code + page * (PAGE / 4 + 32)))() /* each in a cache set of its own */;
        if (got != expected) { printf("code: page %d returns %d, not %d\n", page, got, expected); exit(1); }
    }
    return 0;
}

static void runs(void) {
    static unsigned text[SIZE / 4];
    for (int round = 1; round <= 150; round++) {
        for (long i = 0; i < SIZE / 4; i += 2) {
            text[i] = 0x52800000 | round << 5; // mov w0, #round
            text[i + 1] = 0xd65f03c0;          // ret
        }
        // In place, or in pages that another file gives up.
        if (round % 10 == 0) check(!unlink("/data/code"));
        int fd = open("/data/code", O_RDWR | O_CREAT, 0755);
        check(fd >= 0 && pwrite(fd, text, SIZE, 0) == SIZE);
        // Executable at once, or later.
        int later = round & 1 ? PROT_EXEC : 0;
        code = mmap(0, SIZE, PROT_READ | (PROT_EXEC ^ later), MAP_PRIVATE, fd, 0);
        check(code != MAP_FAILED && !close(fd));
        if (later) check(!mprotect(code, SIZE, PROT_READ | PROT_EXEC));
        expected = round;
        pthread_t threads[4];
        for (int i = 0; i < 4; i++) check(!pthread_create(&threads[i], 0, call, 0));
        for (int i = 0; i < 4; i++) pthread_join(threads[i], 0);
        check(!munmap(code, SIZE));
        usleep(1000); // The page cache lets go of the file: the next write is in place.
    }
}

// Programs start from a file that others replace the pages of.
static void execs(void) {
    for (int i = 0; i < 60; i++) {
        pid_t writer = fork();
        if (!writer) {
            int fd = open("/data/self", O_RDWR);
            char head[PAGE];
            check(fd >= 0 && pread(fd, head, PAGE, 0) == PAGE);
            for (int k = 0; k < 4; k++) check(pwrite(fd, head, PAGE, 0) == PAGE);
            _exit(0);
        }
        pid_t pid = fork();
        if (!pid) { execl("/data/self", "self", "hello", (char *)0); _exit(errno); }
        int status;
        check(waitpid(pid, &status, 0) == pid);
        if (status) { printf("exec %d ended with %x\n", i, status); exit(1); }
        check(waitpid(writer, &status, 0) == writer && status == 0);
    }
}

// A changed file moves to the layer above the image. What was mapped before
// stays the image's, as with overlayfs on Linux.
static void layered(void) {
    unsigned *a = map(1, MAP_SHARED), *b = map(2, MAP_PRIVATE), *c = map(3, MAP_SHARED);
    int fd = open(name(1), O_RDWR);
    unsigned value = 5, got;
    check(fd >= 0 && pwrite(fd, &value, 4, PAGE) == 4 && !truncate(name(2), 0) && !unlink(name(3)));
    reuse();
    check(is(a, 1, 0, SIZE) && is(b, 2, 0, SIZE) && is(c, 3, 0, SIZE));
    check(pread(fd, &got, 4, PAGE) == 4 && got == 5);
    struct stat st;
    check(!stat(name(2), &st) && st.st_size == 0 && access(name(3), F_OK));
    close(fd);
    // What moves up keeps its mode and owner, directories included.
    struct stat old[3], new[3];
    const char *paths[] = {"/data/private", "/data/private/file", "/data/private/empty"};
    for (int i = 0; i < 3; i++) check(!stat(paths[i], &old[i]));
    check((old[0].st_mode & 07777) == 0750 && (old[1].st_mode & 07777) == 0640 && (old[2].st_mode & 07777) == 0604);
    check((fd = open(paths[1], O_RDWR)) >= 0 && write(fd, "x", 1) == 1 && !close(fd));
    check((fd = open(paths[2], O_WRONLY | O_TRUNC)) >= 0 && !close(fd));
    for (int i = 0; i < 3; i++) {
        check(!stat(paths[i], &new[i]));
        check(new[i].st_mode == old[i].st_mode && new[i].st_uid == old[i].st_uid && new[i].st_gid == old[i].st_gid);
    }
}

int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IONBF, 0);
    if (argc < 2) return 2;
    if (!strcmp(argv[1], "hello")) return 0;
    if (!strcmp(argv[1], "code")) { runs(); execs(); puts("code passed"); return 0; }
    if (!strcmp(argv[1], "original")) {
        // What a checkpoint kept, whatever the mappings' files went through.
        for (int i = 1; i <= 7; i++) map(i, MAP_PRIVATE);
        check(access("/data/other0", F_OK) && access("/data/race0", F_OK));
        puts("original passed");
        return 0;
    }
    if (!strcmp(argv[1], "touch")) {
        // Reads one page in so many KiB of the start of a file and rewrites a
        // little of its end, while the host reads ahead (tests/nanofs-prefetch).
        int fd = open("/data/big", O_RDWR);
        struct stat st;
        check(fd >= 0 && !fstat(fd, &st));
        volatile char *p = mmap(0, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
        check(p != MAP_FAILED);
        for (long i = 0; i < atol(argv[2]) << 20; i += atol(argv[3]) << 10) check(p[i] == 1);
        for (long i = 1; i <= 100; i++) {
            check(pwrite(fd, "\2", 1, st.st_size - i * PAGE) == 1);
            usleep(5000);
        }
        for (long i = 1; i <= 100; i++) check(p[st.st_size - i * PAGE] == 2);
        puts("touch passed");
        return 0;
    }
    if (!strcmp(argv[1], "hold")) {
        // The host compares the VM's memory before and after.
        int fd = open("/data/big", O_RDWR);
        struct stat st;
        check(fd >= 0 && !fstat(fd, &st));
        volatile char *p = mmap(0, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
        check(p != MAP_FAILED);
        long sum = 0;
        for (int round = 0; round < 2; round++) {
            for (long i = 0; i < st.st_size; i += PAGE) sum += p[i];
            puts(round ? "copied" : "mapped");
            sleep(1);
            if (!round) check(pwrite(fd, "x", 1, 0) == 1);
        }
        check(p[0] == 'x');
        return sum == 0;
    }
    if (!strcmp(argv[1], "layered")) layered();
    else changes();
    runs();
    race();
    execs();
    puts("mapped passed");
    return 0;
}
