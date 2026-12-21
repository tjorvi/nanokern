// Prints a line and pauses at each step, so tests/footprint can read the
// runner's memory use from macOS in between.
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

static void step(const char *name) {
    puts(name);
    usleep(1500000);
}

static char *use(size_t bytes, char value) {
    char *p = mmap(0, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) _exit(2);
    for (size_t i = 0; i < bytes; i += 4096) {
        if (p[i]) _exit(3);
        p[i] = value;
    }
    for (size_t i = 0; i < bytes; i += 4096) if (p[i] != value) _exit(4);
    return p;
}

// Stack pages come on first touch, whoever touches them first.
static void check_stack(void) {
    // The kernel's side: a read into pages the program never touched.
    volatile char *sp = __builtin_frame_address(0);
    char *far = (char *)sp - (3 << 20);
    int fd[2], status;
    if (pipe(fd) || write(fd[1], "stack", 5) != 5 || read(fd[0], far, 5) != 5 || memcmp(far, "stack", 5)) _exit(5);
    // Fork copies touched and untouched pages. The child uses most of 8 MiB.
    pid_t pid = fork();
    if (pid == 0) {
        if (memcmp(far, "stack", 5)) _exit(6);
        for (long at = 16384; at < 7 << 20; at += 16384) sp[-at] = 1;
        for (long at = 16384; at < 7 << 20; at += 16384) if (sp[-at] != 1) _exit(6);
        _exit(0);
    }
    if (pid < 0 || waitpid(pid, &status, 0) != pid || status) _exit(7);
    if (memcmp(far, "stack", 5)) _exit(9); // The child wrote to its own copy.
    // Past the end there is still nothing.
    pid = fork();
    if (pid == 0) { sp[-(9L << 20)] = 1; _exit(0); }
    if (pid < 0 || waitpid(pid, &status, 0) != pid || !WIFSIGNALED(status) || WTERMSIG(status) != SIGSEGV) _exit(8);
}

int main(void) {
    setbuf(stdout, NULL);
    check_stack();
    step("idle");
    char *p = use(256 << 20, 1);
    step("used");
    munmap(p, 256 << 20);
    step("freed");
    p = use(128 << 20, 2);
    step("reused");
    munmap(p, 128 << 20);
    step("freed again");
    return 0;
}
