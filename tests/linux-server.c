#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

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
    puts("server checks passed");
}
