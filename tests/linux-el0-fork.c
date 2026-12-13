// Processes without the host service: fork, vfork and posix_spawn, wait4,
// getppid, copy-on-write memory, and pipes shared across fork and exec.
// Runs from a guest volume as /bin/fork, which it execs again as a child.
#include <errno.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;
static int failures;
static volatile int shared = 1;

#define CHECK(cond) do { if (!(cond)) { printf("failed: %s (line %d, errno %d)\n", #cond, __LINE__, errno); failures++; } } while (0)

// As an exec'd child: say who it is on stdout, then exit with the status
// its argument names.
static int child_mode(int argc, char **argv) {
    if (argc > 2) printf("%s\n", argv[2]);
    fflush(stdout);
    return atoi(argv[1]);
}

int main(int argc, char **argv) {
    if (argc > 1) return child_mode(argc, argv);
    setvbuf(stdout, 0, _IONBF, 0);
    int status;

    // No children yet.
    CHECK(waitpid(-1, &status, 0) == -1 && errno == ECHILD);
    CHECK(waitpid(-1, &status, WNOHANG) == -1 && errno == ECHILD);

    // fork: the child sees a copy of memory, its own PID, and the parent.
    pid_t parent = getpid();
    int fds[2];
    CHECK(pipe(fds) == 0);
    pid_t pid = fork();
    if (pid == 0) {
        shared = 2;
        char line[64];
        int n = snprintf(line, sizeof line, "%d %d %d", getpid(), getppid(), shared);
        write(fds[1], line, n);
        _exit(7);
    }
    CHECK(pid > 0 && pid != parent);
    close(fds[1]);
    char buf[64] = {0};
    int got = 0, n;
    while ((n = read(fds[0], buf + got, sizeof buf - 1 - got)) > 0) got += n;
    CHECK(n == 0); // EOF once the child's write end has gone.
    char expected[64];
    snprintf(expected, sizeof expected, "%d %d 2", pid, parent);
    CHECK(strcmp(buf, expected) == 0);
    CHECK(shared == 1);
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 7);
    close(fds[0]);
    CHECK(waitpid(pid, &status, 0) == -1 && errno == ECHILD);

    // WNOHANG while the child waits on a pipe, then a blocking wait.
    CHECK(pipe(fds) == 0);
    pid = fork();
    if (pid == 0) {
        close(fds[1]);
        char c;
        _exit(read(fds[0], &c, 1) == 1 ? c : 99);
    }
    close(fds[0]);
    CHECK(waitpid(pid, &status, WNOHANG) == 0);
    CHECK(write(fds[1], "\x05", 1) == 1);
    CHECK(wait(&status) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 5);
    close(fds[1]);

    // A fault ends the child as SIGSEGV would.
    pid = fork();
    if (pid == 0) { *(volatile int *)8 = 1; _exit(0); }
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGSEGV);

    // Several children, collected in any order, then one by PID.
    pid_t pids[5];
    for (int i = 0; i < 5; i++) {
        pids[i] = fork();
        if (pids[i] == 0) _exit(10 + i);
    }
    CHECK(waitpid(pids[3], &status, 0) == pids[3] && WEXITSTATUS(status) == 13);
    int sum = 0;
    for (int i = 0; i < 4; i++) {
        CHECK(wait(&status) > 0);
        sum += WEXITSTATUS(status);
    }
    CHECK(sum == 10 + 11 + 12 + 14);
    CHECK(wait(&status) == -1 && errno == ECHILD);

    // A grandchild outlives its parent: it goes to PID 1, this test, which
    // collects it as init would.
    pid = fork();
    if (pid == 0) {
        if (fork() == 0) _exit(5);
        _exit(3);
    }
    CHECK(waitpid(pid, &status, 0) == pid && WEXITSTATUS(status) == 3);
    CHECK(wait(&status) > pid && WEXITSTATUS(status) == 5);
    CHECK(wait(&status) == -1 && errno == ECHILD);

    // vfork and exec: the parent goes on once the child has its program.
    pid = vfork();
    if (pid == 0) {
        execl("/bin/fork", "fork", "4", (char *)0);
        _exit(127);
    }
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 4);

    // vfork and _exit.
    pid = vfork();
    if (pid == 0) _exit(6);
    CHECK(waitpid(pid, &status, 0) == pid && WEXITSTATUS(status) == 6);

    // posix_spawn with stdout on a pipe.
    CHECK(pipe(fds) == 0);
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, fds[1], 1);
    posix_spawn_file_actions_addclose(&actions, fds[0]);
    char *args[] = {"fork", "9", "spawned", 0};
    CHECK(posix_spawn(&pid, "/bin/fork", &actions, 0, args, environ) == 0);
    posix_spawn_file_actions_destroy(&actions);
    close(fds[1]);
    memset(buf, 0, sizeof buf);
    got = 0;
    while ((n = read(fds[0], buf + got, sizeof buf - 1 - got)) > 0) got += n;
    close(fds[0]);
    CHECK(strcmp(buf, "spawned\n") == 0);
    CHECK(waitpid(pid, &status, 0) == pid && WEXITSTATUS(status) == 9);

    // posix_spawn of a missing program reports the exec's error.
    char *missing[] = {"missing", 0};
    CHECK(posix_spawn(&pid, "/bin/missing", 0, 0, missing, environ) == ENOENT);
    CHECK(wait(&status) == -1 || WEXITSTATUS(status) == 127);

    if (failures == 0) printf("fork checks passed\n");
    return failures != 0;
}
