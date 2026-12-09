// A dynamically linked program: musl's loader maps it and libnano-dynamic.so
// from the guest's root with file-backed mmap. tests/processes runs it when
// examples/build-alpine has built it.
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/auxv.h>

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
    CHECK(getauxval(AT_BASE) != 0);
    CHECK(!strcmp(greeting(), "from the library"));
    CHECK(count() == 1 && count() == 2);
    // Each thread has its own copy of the library's TLS.
    pthread_t thread;
    void *theirs;
    CHECK(pthread_create(&thread, 0, other, 0) == 0 && pthread_join(thread, &theirs) == 0);
    CHECK((long)theirs == 42 && *thread_value() == 40);
    // dlopen of an object already loaded returns the same one.
    void *handle = dlopen("libnano-dynamic.so", RTLD_NOW);
    CHECK(handle != NULL);
    int (*counter)(void) = handle ? (int (*)(void))dlsym(handle, "count") : 0;
    CHECK(counter && counter() == 3);
    CHECK(dlopen("libmissing.so", RTLD_NOW) == NULL);
    printf(failures ? "dynamic checks failed\n" : "dynamic checks passed\n");
    return failures != 0;
}
