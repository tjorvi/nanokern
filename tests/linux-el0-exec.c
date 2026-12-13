// execve with no host service: the runner starts this program from a guest
// root volume, at /usr/bin/exec-test, with a tmpfs at /tmp. It checks the
// environment it starts with and the errors of bad execs, then runs itself
// again with new arguments and environment and checks those and its
// descriptors, and finally execs /usr/bin/pie, a static-pie program.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/stat.h>
#include <unistd.h>

extern char **environ;

static void check(int cond, const char *what) {
    if (!cond) {
        printf("FAIL: %s (errno=%d)\n", what, errno);
        exit(1);
    }
}

static void put(const char *path, const char *text, int flags) {
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC | flags, 0755);
    check(fd >= 0, path);
    check(write(fd, text, strlen(text)) == (ssize_t)strlen(text), "write");
    check(close(fd) == 0, "close");
}

static int second(int argc, char **argv) {
    check(argc == 5 && strcmp(argv[0], "again") == 0 && strcmp(argv[2], "two words") == 0, "new arguments");
    check(getenv("FOO") && strcmp(getenv("FOO"), "bar") == 0 && !getenv("PATH"), "new environment");
    const char *execfn = (const char *)getauxval(AT_EXECFN);
    check(execfn && strcmp(execfn, "/usr/bin/exec-test") == 0, "AT_EXECFN after exec");
    int kept = atoi(argv[3]), closed = atoi(argv[4]);
    char buf[8] = {0};
    check(pread(kept, buf, sizeof buf, 0) == 4 && strcmp(buf, "kept") == 0, "descriptor kept across exec");
    check(fcntl(closed, F_GETFD) == -1 && errno == EBADF, "close-on-exec descriptor closed");
    printf("exec passed\n");
    fflush(stdout);
    char *args[] = {"pie", NULL};
    execve("/usr/bin/pie", args, (char *[]){NULL});
    check(0, "exec static-pie");
    return 1;
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "second") == 0) return second(argc, argv);
    check(argc == 1 && strcmp(argv[0], "exec-test") == 0, "launch arguments");
    check(getenv("HOME") && strcmp(getenv("HOME"), "/") == 0, "HOME");
    check(getenv("PATH") && strstr(getenv("PATH"), ":/usr/bin:"), "PATH");
    const char *execfn = (const char *)getauxval(AT_EXECFN);
    check(execfn && strcmp(execfn, "/usr/bin/exec-test") == 0, "AT_EXECFN");

    char *none[] = {"none", NULL};
    check(execve("/usr/bin/missing", none, environ) == -1 && errno == ENOENT, "missing program");
    check(execve("/tmp", none, environ) == -1 && errno == EACCES, "directory");
    put("/tmp/text", "not a program\n", 0);
    check(execve("/tmp/text", none, environ) == -1 && errno == ENOEXEC, "not an executable");
    static char big[200000];
    memset(big, 'x', sizeof big - 1);
    char *bigs[] = {"big", big, NULL};
    check(execve("/usr/bin/exec-test", bigs, environ) == -1 && errno == E2BIG, "arguments too long");
    check(execve("/usr/bin/exec-test", (char **)8, environ) == -1 && errno == EFAULT, "bad argument vector");
    chmod("/tmp/text", 0644);
    check(execve("/tmp/text", none, environ) == -1 && errno == EACCES, "not executable");

    put("/tmp/kept", "kept", 0);
    int kept = open("/tmp/kept", O_RDONLY);
    int closed = open("/tmp/kept", O_RDONLY | O_CLOEXEC);
    check(kept >= 0 && closed >= 0, "open");
    char k[16], c[16];
    snprintf(k, sizeof k, "%d", kept);
    snprintf(c, sizeof c, "%d", closed);
    char *args[] = {"again", "second", "two words", k, c, NULL};
    char *env[] = {"FOO=bar", NULL};
    execve("/usr/bin/exec-test", args, env);
    check(0, "execve");
    return 1;
}
