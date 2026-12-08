// fork, execve, wait4, and friends against the NANO_ROOT tree tests/processes
// prepares: /bin/procs (this program), /script (#!/bin/procs script-arg),
// and /notexec (no execute bit).
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int failures;
static volatile int shared = 1;
extern char **environ;

#define CHECK(cond) do { if (!(cond)) { \
    printf("FAIL line %d: %s (errno %d)\n", __LINE__, #cond, errno); failures++; } } while (0)

static int status_of(pid_t pid) {
    int status = -1;
    return waitpid(pid, &status, 0) == pid ? status : -1;
}

// Run by execve and posix_spawn: the environment arrives and close-on-exec
// descriptor 5 is gone while 6 stays.
static int exec_child(void) {
    const char *value = getenv("NANO_TEST");
    if (!value || strcmp(value, "1")) return 1;
    if (fcntl(5, F_GETFD) != -1 || errno != EBADF) return 2;
    if (fcntl(6, F_GETFD) != 0) return 3;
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
