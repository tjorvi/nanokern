// fork, execve, wait4, and friends against the NANO_ROOT tree tests/processes
// prepares: /bin/procs (this program), /script (#!/bin/procs script-arg),
// and /notexec (no execute bit).
#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/resource.h>
#include <sys/sysinfo.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int failures;
static volatile int shared = 1;
extern char **environ;

#define CHECK(cond) do { if (!(cond)) { \
    printf("FAIL line %d: %s (errno %d)\n", __LINE__, #cond, errno); failures++; } } while (0)

// A system call made with SP 3 MiB down, far below the 128 KiB mapped at
// exec, into a buffer nothing has touched: the service grows the stack and
// runs the call again. Faulting writes grow it too.
static long deep_call(void) {
    long result;
    __asm__ volatile("mov x9, sp\n"
                     "sub sp, sp, #0x300, lsl #12\n"
                     "mov x0, sp\n"
                     "mov x1, #64\n"
                     "mov x2, #0\n"
                     "mov x8, #278\n"  // getrandom
                     "svc #0\n"
                     "mov sp, x9\n"
                     "mov %0, x0\n"
                     : "=r"(result) : : "x0", "x1", "x2", "x8", "x9", "memory");
    return result;
}

// Frames that stay live until the stack runs past its 8 MiB reservation,
// writing every page so none skips the trampoline page below it.
__attribute__((noinline)) static int recurse(volatile char *above, int depth) {
    volatile char frame[64 << 10];
    for (size_t i = 0; i < sizeof frame; i += 4096) frame[i] = (char)depth;
    int deeper = depth < 1000 ? recurse(frame, depth + 1) : 0;
    return deeper + frame[0] + (above ? above[1] : 0);
}

static int status_of(pid_t pid) {
    int status = -1;
    return waitpid(pid, &status, 0) == pid ? status : -1;
}

// The auxiliary vector: the program headers hold a PT_LOAD with the entry
// point, and AT_EXECFN names the program.
static int auxv_ok(const char *execfn) {
    const Elf64_Phdr *phdr = (const Elf64_Phdr *)getauxval(AT_PHDR);
    unsigned long count = getauxval(AT_PHNUM), entry = getauxval(AT_ENTRY);
    if (!phdr || !count || getauxval(AT_PHENT) != sizeof *phdr || !entry) return 0;
    int found = 0;
    for (unsigned long i = 0; i < count; i++)
        if (phdr[i].p_type == PT_LOAD && phdr[i].p_vaddr <= entry && entry < phdr[i].p_vaddr + phdr[i].p_memsz)
            found = 1;
    const char *name = (const char *)getauxval(AT_EXECFN);
    return found && name && !strcmp(name, execfn) && getauxval(AT_PAGESZ) == 16384 &&
           getauxval(AT_CLKTCK) == 100 && getauxval(AT_SECURE) == 0;
}

// Runs one instruction for each feature AT_HWCAP claims. An unsupported one
// would end the program with SIGILL.
static int hwcap_ok(void) {
    unsigned long need = HWCAP_FP | HWCAP_ASIMD | HWCAP_AES | HWCAP_PMULL | HWCAP_SHA1 | HWCAP_SHA2 |
        HWCAP_CRC32 | HWCAP_ATOMICS | HWCAP_FPHP | HWCAP_ASIMDHP | HWCAP_ASIMDRDM | HWCAP_JSCVT |
        HWCAP_FCMA | HWCAP_LRCPC | HWCAP_DCPOP | HWCAP_SHA3 | HWCAP_ASIMDDP | HWCAP_SHA512 | HWCAP_ASIMDFHM;
    if (getauxval(AT_HWCAP) != need) return 0;
    static volatile long word = 5;
    long out = 0;
    __asm__ volatile(
        ".arch armv8.4-a+crypto+sha3+fp16+fp16fml\n"
        "aese v0.16b, v1.16b\n"
        "pmull v0.1q, v1.1d, v2.1d\n"
        "sha1h s0, s1\n"
        "sha256h q0, q1, v2.4s\n"
        "crc32x w9, w9, x9\n"
        "ldadd x9, x10, [%1]\n"
        "fadd h0, h1, h2\n"
        "fadd v0.8h, v1.8h, v2.8h\n"
        "sqrdmlah v0.4s, v1.4s, v2.4s\n"
        "fjcvtzs w9, d0\n"
        "fcmla v0.4s, v1.4s, v2.4s, #90\n"
        "ldapr x10, [%1]\n"
        "dc cvap, %1\n"
        "eor3 v0.16b, v1.16b, v2.16b, v3.16b\n"
        "sdot v0.4s, v1.16b, v2.16b\n"
        "sha512h q0, q1, v2.2d\n"
        "fmlal v0.4s, v1.4h, v2.4h\n"
        "mov %0, #1\n"
        : "=r"(out) : "r"(&word) : "x9", "x10", "v0", "v1", "v2", "v3", "memory");
    return out == 1;
}

// A handler installed without SA_RESTORER, as Go installs its own, returns
// through the kernel's trampoline below the stack.
static volatile sig_atomic_t bare_hits;
static void on_bare(int sig) { bare_hits += sig == SIGUSR2; }

static int bare_handler_returns(void) {
    struct { void (*handler)(int); unsigned long flags; void *restorer; unsigned long mask; } act = {on_bare, 0, 0, 0};
    if (syscall(SYS_rt_sigaction, SIGUSR2, &act, 0, 8) != 0) return 0;
    bare_hits = 0;
    syscall(SYS_tkill, gettid(), SIGUSR2);
    syscall(SYS_tkill, gettid(), SIGUSR2);
    signal(SIGUSR2, SIG_DFL);
    return bare_hits == 2;
}

static volatile sig_atomic_t usr1_seen;
static void on_usr1(int sig) { (void)sig; usr1_seen = 1; }
static void exit_12(int sig) { (void)sig; _exit(12); }

// Run by execve and posix_spawn: the environment arrives and close-on-exec
// descriptor 5 is gone while 6 stays.
static int exec_child(void) {
    const char *value = getenv("NANO_TEST");
    if (!value || strcmp(value, "1")) return 1;
    if (fcntl(5, F_GETFD) != -1 || errno != EBADF) return 2;
    if (fcntl(6, F_GETFD) != 0) return 3;
    if (!auxv_ok("/bin/procs")) return 4;
    char name[16] = {0};
    if (prctl(PR_GET_NAME, name) != 0 || strcmp(name, "procs")) return 5;
    if (!bare_handler_returns()) return 6;
    return 7;
}

int main(int argc, char **argv) {
    if (argc >= 2 && !strcmp(argv[1], "exec-child")) return exec_child();
    // The kernel runs /script as /bin/procs script-arg /script x.
    if (argc == 4 && !strcmp(argv[1], "script-arg"))
        return !strcmp(argv[2], "/script") && !strcmp(argv[3], "x") ? 9 : 1;

    pid_t self = getpid();
    CHECK(getppid() == 0);
    CHECK(getpgrp() == self);

    // The runner names the catalog app as argv[0] and AT_EXECFN.
    CHECK(auxv_ok(argv[0]));
    CHECK(hwcap_ok());
    CHECK(bare_handler_returns());

    // prctl: the thread name, dumpable flag, and no_new_privs.
    char name[16] = {0};
    CHECK(prctl(PR_SET_NAME, "a-very-long-thread-name") == 0);
    CHECK(prctl(PR_GET_NAME, name) == 0 && !strcmp(name, "a-very-long-thr"));
    CHECK(prctl(PR_GET_DUMPABLE) == 1);
    CHECK(prctl(PR_SET_DUMPABLE, 0) == 0 && prctl(PR_GET_DUMPABLE) == 0);
    CHECK(prctl(PR_SET_DUMPABLE, 1) == 0);
    CHECK(prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 0);
    CHECK(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0 && prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1);
    CHECK(prctl(0x7fff) == -1 && errno == EINVAL);

    // The environment a catalog app starts with.
    CHECK(getenv("HOME") && !strcmp(getenv("HOME"), "/"));
    CHECK(getenv("PATH") && !strcmp(getenv("PATH"), "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"));

    // The stack grows on demand within its 8 MiB, and overflowing it faults.
    CHECK(deep_call() == 64);
    pid_t deep = fork();
    if (deep == 0) _exit(recurse(0, 0));
    int deep_status = status_of(deep);
    CHECK(WIFSIGNALED(deep_status) && WTERMSIG(deep_status) == SIGSEGV);

    // Resource limits are stored, reported, and inherited.
    struct rlimit limit;
    CHECK(getrlimit(RLIMIT_STACK, &limit) == 0 && limit.rlim_cur == 8 << 20 && limit.rlim_max == RLIM_INFINITY);
    CHECK(getrlimit(RLIMIT_NOFILE, &limit) == 0 && limit.rlim_cur == 1024 && limit.rlim_max == 1024);
    limit.rlim_cur = 256;
    CHECK(setrlimit(RLIMIT_NOFILE, &limit) == 0);
    limit.rlim_max = 2048;
    CHECK(setrlimit(RLIMIT_NOFILE, &limit) < 0 && errno == EPERM);
    limit.rlim_cur = 300, limit.rlim_max = 200;
    CHECK(setrlimit(RLIMIT_CORE, &limit) < 0 && errno == EINVAL);
    CHECK(prlimit(0, RLIMIT_CORE, NULL, &limit) == 0 && limit.rlim_cur == 0);
    CHECK(prlimit(99999, RLIMIT_CORE, NULL, &limit) < 0 && errno == ESRCH);
    CHECK(getrlimit(99, &limit) < 0 && errno == EINVAL);
    pid_t limited = fork();
    if (limited == 0) _exit(getrlimit(RLIMIT_NOFILE, &limit) == 0 && limit.rlim_cur == 256 ? 4 : 1);
    int limited_status = status_of(limited);
    CHECK(WIFEXITED(limited_status) && WEXITSTATUS(limited_status) == 4);

    // Random bytes, usage, and system information.
    unsigned char random[32] = {0}, none[32] = {0};
    CHECK(getrandom(random, sizeof random, 0) == sizeof random && memcmp(random, none, sizeof random));
    CHECK(getrandom(random, 1, GRND_NONBLOCK | GRND_INSECURE) == 1);
    CHECK(getrandom(random, 1, 0x100) < 0 && errno == EINVAL);
    struct rusage usage;
    CHECK(getrusage(RUSAGE_SELF, &usage) == 0 && getrusage(RUSAGE_CHILDREN, &usage) == 0);
    CHECK(getrusage(5, &usage) < 0 && errno == EINVAL);
    struct sysinfo info;
    CHECK(sysinfo(&info) == 0 && info.totalram == 8UL << 30 && info.mem_unit == 1 && info.procs >= 1);

    // As PID 1, signals without a handler are discarded, SIGKILL included.
    CHECK(kill(self, SIGTERM) == 0 && kill(self, SIGKILL) == 0 && raise(SIGUSR1) == 0);
    signal(SIGUSR1, on_usr1);
    CHECK(raise(SIGUSR1) == 0 && usr1_seen);
    signal(SIGUSR1, SIG_DFL);

    // Exit statuses, and the child's own view of its parent.
    pid_t pid = fork();
    if (pid == 0) _exit(getppid() == self ? 3 : 1);
    CHECK(pid > self);
    int status = status_of(pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 3);

    // The child writes to a copy of memory, heap included, and reports
    // through a shared pipe.
    char *heap = malloc(100000);
    strcpy(heap, "heap");
    int fds[2];
    CHECK(pipe(fds) == 0);
    pid = fork();
    if (pid == 0) {
        shared = 2;
        strcpy(heap, "HEAP");
        char report[8] = {(char)('0' + shared)};
        memcpy(report + 1, heap, 5);
        _exit(write(fds[1], report, 6) == 6 ? 0 : 1);
    }
    char report[8] = {0};
    CHECK(read(fds[0], report, sizeof report) == 6 && !strcmp(report, "2HEAP"));
    CHECK(shared == 1 && !strcmp(heap, "heap"));
    CHECK(status_of(pid) == 0);

    // A fault ends the child as if by SIGSEGV.
    pid = fork();
    if (pid == 0) *(volatile int *)8 = 1;
    status = status_of(pid);
    CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGSEGV);

    // WNOHANG while the child blocks on the pipe, which our close ends.
    pid = fork();
    if (pid == 0) {
        close(fds[1]);
        char byte;
        _exit(read(fds[0], &byte, 1) == 0 ? 0 : 1);
    }
    CHECK(waitpid(pid, &status, WNOHANG) == 0);
    CHECK(kill(pid, 0) == 0);
    close(fds[1]);
    CHECK(status_of(pid) == 0);
    close(fds[0]);

    // A child that is already gone stays collectable.
    pid = fork();
    if (pid == 0) _exit(4);
    nanosleep(&(struct timespec){0, 50000000}, NULL);
    CHECK(kill(pid, 0) == -1 && errno == ESRCH);
    status = status_of(pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 4);
    CHECK(wait(NULL) == -1 && errno == ECHILD);

    // Process groups: waiting on a group collects its member.
    pid = fork();
    if (pid == 0) {
        nanosleep(&(struct timespec){0, 20000000}, NULL);
        _exit(getpgrp() == getpid() ? 6 : 1);
    }
    CHECK(setpgid(pid, pid) == 0 && getpgid(pid) == pid);
    CHECK(waitpid(-pid, &status, 0) == pid && WEXITSTATUS(status) == 6);

    // Orphans pass to PID 1: one still running, one that has already exited
    // when its parent does, and one ended by its parent-death signal.
    int report_fds[2];
    CHECK(pipe(report_fds) == 0);
    pid = fork();
    if (pid == 0) {
        pid_t running = fork();
        if (running == 0) {
            nanosleep(&(struct timespec){0, 50000000}, NULL);
            _exit(getppid() == 1 ? 11 : 1);
        }
        pid_t done = fork();
        if (done == 0) _exit(13);
        int ready[2];
        pipe(ready);
        pid_t doomed = fork();
        if (doomed == 0) {
            signal(SIGUSR2, exit_12);
            prctl(PR_SET_PDEATHSIG, SIGUSR2);
            int deathsig = 0;
            prctl(PR_GET_PDEATHSIG, &deathsig);
            write(ready[1], "r", 1);
            if (deathsig == SIGUSR2) for (;;) pause();
            _exit(1);
        }
        char byte;
        read(ready[0], &byte, 1);
        nanosleep(&(struct timespec){0, 20000000}, NULL);  // Let done exit.
        pid_t pids[3] = {running, done, doomed};
        write(report_fds[1], pids, sizeof pids);
        _exit(0);
    }
    CHECK(status_of(pid) == 0);
    pid_t orphans[3] = {0};
    CHECK(read(report_fds[0], orphans, sizeof orphans) == sizeof orphans);
    close(report_fds[0]);
    close(report_fds[1]);
    status = status_of(orphans[0]);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 11);
    status = status_of(orphans[1]);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 13);
    status = status_of(orphans[2]);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 12);
    CHECK(wait(NULL) == -1 && errno == ECHILD);

    // execve with an environment and close-on-exec descriptors.
    int file = open("/bin/procs", O_RDONLY);
    CHECK(dup3(file, 5, O_CLOEXEC) == 5 && dup2(file, 6) == 6);
    close(file);
    char *child_argv[] = {"procs", "exec-child", NULL};
    char *child_env[] = {"NANO_TEST=1", NULL};
    pid = fork();
    if (pid == 0) {
        execve("/bin/procs", child_argv, child_env);
        _exit(1);
    }
    status = status_of(pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 7);

    // posix_spawn uses clone with CLONE_VM | CLONE_VFORK.
    CHECK(posix_spawn(&pid, "/bin/procs", NULL, NULL, child_argv, child_env) == 0);
    status = status_of(pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 7);

    pid = vfork();
    if (pid == 0) _exit(5);
    status = status_of(pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 5);

    // Scripts run their #! interpreter.
    pid = fork();
    if (pid == 0) {
        execv("/script", (char *[]){"/script", "x", NULL});
        _exit(1);
    }
    status = status_of(pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 9);

    // Failed execs return.
    CHECK(execv("/notexec", child_argv) == -1 && errno == EACCES);
    CHECK(execv("/missing", child_argv) == -1 && errno == ENOENT);
    CHECK(execv("/bin", child_argv) == -1 && errno == EACCES);

    // The program break grows and shrinks.
    long base = syscall(SYS_brk, 0);
    CHECK(base > 0);
    CHECK(syscall(SYS_brk, base + 100000) == base + 100000);
    memset((void *)base, 0x5a, 100000);
    CHECK(syscall(SYS_brk, base + 10) == base + 10);

    if (failures) return 1;
    printf("process checks passed\n");
    return 0;
}
