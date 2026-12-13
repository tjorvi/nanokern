// A dynamically linked program with no host service: musl's loader, which
// the EL0 server starts through PT_INTERP, maps it and libnano-dynamic.so
// from the guest root with mmap of guest files. It also maps a file of its
// own, on a tmpfs at /tmp, privately and shared, and runs a thread.
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <unistd.h>

const char *greeting(void);
int count(void);
int *thread_value(void);

static int failures;
#define CHECK(cond) do { if (!(cond)) { \
    printf("FAIL line %d: %s (errno %d)\n", __LINE__, #cond, errno); failures++; } } while (0)

static void *other(void *unused) {
    (void)unused;
    *thread_value() += 2;
    return (void *)(long)*thread_value();
}

int main(void) {
    CHECK(getauxval(AT_BASE) == 0x800000000);
    CHECK(!strcmp(greeting(), "from the library"));
    CHECK(count() == 1 && count() == 2);
    // Each thread has its own copy of the library's TLS.
    pthread_t thread;
    void *theirs;
    CHECK(pthread_create(&thread, 0, other, 0) == 0 && pthread_join(thread, &theirs) == 0);
    CHECK((long)theirs == 42 && *thread_value() == 40);
    void *handle = dlopen("libnano-dynamic.so", RTLD_NOW);
    CHECK(handle != NULL);
    int (*counter)(void) = handle ? (int (*)(void))dlsym(handle, "count") : 0;
    CHECK(counter && counter() == 3);
    CHECK(dlopen("libmissing.so", RTLD_NOW) == NULL);

    // Two and a bit pages, mapped from the second page on.
    long page = sysconf(_SC_PAGESIZE);
    int fd = open("/tmp/data", O_RDWR | O_CREAT | O_TRUNC, 0644);
    CHECK(fd >= 0);
    static char block[65536];
    for (int i = 0; i < 3; i++) {
        long n = i < 2 ? page : 100;
        memset(block, 'a' + i, n);
        CHECK(write(fd, block, n) == n);
    }
    char *p = mmap(0, 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, page);
    CHECK(p != MAP_FAILED);
    if (p != MAP_FAILED) {
        CHECK(p[0] == 'b' && p[page - 1] == 'b' && p[page] == 'c' && p[page + 99] == 'c');
        CHECK(p[page + 100] == 0 && p[2 * page - 1] == 0); // Past the end of the file.
        p[0] = 'x'; // A private copy: the file keeps its byte.
        char c = 0;
        CHECK(pread(fd, &c, 1, page) == 1 && c == 'b');
        CHECK(munmap(p, 2 * page) == 0);
    }
    char *q = mmap(0, page, PROT_READ, MAP_SHARED, fd, 0);
    CHECK(q != MAP_FAILED && q[0] == 'a');
    CHECK(mmap(0, page, PROT_READ, MAP_PRIVATE, fd, 100) == MAP_FAILED && errno == EINVAL);
    close(fd);
    printf(failures ? "dynamic checks failed\n" : "dynamic checks passed\n");
    return failures != 0;
}
