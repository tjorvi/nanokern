#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include "../../src/nanokern/guest/services.h"

#define CHECK(x) do { if (!(x)) { fprintf(stderr,"hostname line %d: %s (errno=%d)\n",__LINE__,#x,errno); _exit(2); } } while (0)
static void join(pid_t pid, int code) {
    int status;
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == code);
}

static void view(const char *name) {
    struct utsname u;
    CHECK(uname(&u) == 0 && !strcmp(u.nodename, name));
    CHECK(!strcmp(u.sysname, "Linux") && !strcmp(u.machine, "aarch64"));
    CHECK(syscall(SYS_uname, (void *)1) == -1 && errno == EFAULT);
    CHECK(sethostname("other", 5) == -1 && errno == EPERM);
    CHECK(setdomainname("other", 5) == -1 && errno == EPERM);
    CHECK(unshare(CLONE_NEWUSER | CLONE_NEWUTS) == -1 && errno == ENOSYS);
    CHECK(syscall(SYS_clone, CLONE_NEWUTS | SIGCHLD, 0, 0, 0, 0) == -1 && errno == ENOSYS);
    char line[sizeof u.nodename + 1] = {0};
    int fd = open("/proc/sys/kernel/hostname", O_RDONLY | O_CLOEXEC);
    CHECK(fd >= 0 && fcntl(fd, F_GETFD) == FD_CLOEXEC);
    struct stat st;
    CHECK(!fstat(fd, &st) && S_ISREG(st.st_mode));
    struct stat by_path;
    const char *file = "/proc/sys/kernel/hostname";
    CHECK(!access(file, R_OK) && access(file, X_OK) == -1 && errno == EACCES);
    CHECK(!stat(file, &by_path) && by_path.st_ino == st.st_ino && by_path.st_size == st.st_size);
    struct statx sx;
    CHECK(!statx(AT_FDCWD, file, 0, STATX_BASIC_STATS, &sx));
    CHECK(sx.stx_ino == st.st_ino && sx.stx_size == strlen(name)+1 && S_ISREG(sx.stx_mode));
    int copy = dup(fd);
    CHECK(copy >= 0 && read(copy, line, 1) == 1 && close(copy) == 0);
    CHECK(read(fd, line+1, sizeof line - 1) == (long)strlen(name));
    CHECK(!memcmp(line, name, strlen(name)) && line[strlen(name)] == '\n');
    CHECK(read(fd, line, 1) == 0 && lseek(fd, 0, SEEK_SET) == 0);
    CHECK(read(fd, line, sizeof line) == (long)strlen(name)+1);
    CHECK(close(fd) == 0);
    const char *paths[] = {"/proc/sys/kernel/hostname", "/proc/sys/kernel/domainname"};
    for (int i=0; i<2; ++i) {
        fd = open(paths[i], O_WRONLY);
        CHECK(fd >= 0 && write(fd, "other", 5) == -1 && errno == EPERM);
        CHECK(!close(fd));
    }
    DIR *dir = opendir("/proc/self/ns");
    CHECK(dir);
    struct dirent *entry;
    while ((entry=readdir(dir))) CHECK(strcmp(entry->d_name, "uts"));
    CHECK(!closedir(dir));
    CHECK(open("/proc/self/ns/uts", O_RDONLY) == -1 && errno == ENOENT);
    CHECK(!uname(&u) && !strcmp(u.nodename, name));
}

// Written before fork. The service must split this inherited page on
// behalf of the child without changing the parent's copy.
static struct utsname inherited __attribute__((aligned(16384)));
static void buffers(void) {
    strcpy(inherited.nodename, "parent");
    struct utsname data = {0};
    strcpy(data.nodename, "branch");
    long h = nano_listen();
    CHECK(h > 0 && !nano_install(h, SYS_uname) && !nano_install(h, SYS_write));
    CHECK(!nano_install(h, SYS_openat));
    int pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        CHECK(!uname(&inherited) && !strcmp(inherited.nodename, "branch"));
        CHECK(write(123, "hello", 5) == 5);
        char path[] = {'x', 0, 'y', 0};
        CHECK(open(path, O_RDONLY) == -1 && errno == ENOENT);
        _exit(0);
    }
    struct nano_request r;
    CHECK(!nano_receive(&r, 0) && r.number == SYS_uname);
    CHECK(nano_reply_bytes(r.token, &data, sizeof data+1) == -EINVAL);
    CHECK(nano_reply_bytes(r.token, &data, sizeof data-1) == -EINVAL);
    CHECK(nano_reply_bytes(r.token+1, &data, sizeof data) == -EINVAL);
    CHECK(nano_reply_file(r.token, &data, sizeof data) == -EINVAL);
    CHECK(nano_write(r.token, r.args[0], &data, sizeof data) == -EINVAL);
    CHECK(!nano_reply_bytes(r.token, &data, sizeof data));
    CHECK(nano_reply_bytes(r.token, &data, sizeof data) == -EINVAL);
    CHECK(!nano_receive(&r, 0) && r.number == SYS_write && r.args[0] == 123);
    char raw[6] = {0};
    CHECK(!nano_read(r.token, r.args[1], raw, 5) && !strcmp(raw, "hello"));
    CHECK(nano_read(r.token, r.args[1], raw, 6) == -EINVAL);
    CHECK(nano_read(r.token, r.args[1]-1, raw, 1) == -EINVAL);
    CHECK(nano_read(r.token, -1UL, raw, 2) == -EINVAL);
    CHECK(nano_write(r.token, r.args[1], raw, 1) == -EINVAL);
    CHECK(!nano_reply(r.token, 5));
    CHECK(nano_read(r.token, r.args[1], raw, 1) == -EINVAL);
    CHECK(!nano_receive(&r, 0) && r.number == SYS_openat);
    memset(raw, '!', sizeof raw);
    CHECK(nano_path(r.token, raw, 1) == -ENAMETOOLONG && raw[0] == '!');
    CHECK(nano_path(r.token, raw, sizeof raw) == 2);
    CHECK(raw[0] == 'x' && raw[1] == 0 && raw[2] == '!');
    CHECK(nano_read(r.token, r.args[1]+2, raw, 1) == -EINVAL);
    CHECK(!nano_reply(r.token, -ENOENT));
    join(pid, 0);
    CHECK(!strcmp(inherited.nodename, "parent"));
}

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "exit")) {
        sigset_t mask;
        CHECK(!sigprocmask(SIG_BLOCK, NULL, &mask) && sigismember(&mask, SIGCHLD));
        return 37;
    }
    if (argc == 1) {
        pid_t pid = fork();
        CHECK(pid >= 0);
        if (!pid) {
            execl("/bin/withhostname", "withhostname", "orchard", "/bin/hostname", "orchard", NULL);
            CHECK(0);
        }
        struct utsname u;
        CHECK(!uname(&u) && !strcmp(u.nodename, "nano"));
        join(pid, 0);
        CHECK(!uname(&u) && !strcmp(u.nodename, "nano"));
        pid = fork();
        CHECK(pid >= 0);
        if (!pid) {
            sigset_t block;
            sigemptyset(&block);
            sigaddset(&block, SIGCHLD);
            CHECK(!sigprocmask(SIG_BLOCK, &block, NULL));
            execl("/bin/withhostname", "withhostname", "orchard", "/bin/hostname", "exit", NULL);
            CHECK(0);
        }
        join(pid, 37);
        buffers();
        puts("hostname: fixed view, denial, snapshots, fork+exec, nested override, sibling and buffer boundaries passed");
        return 0;
    }
    view(argv[1]);
    if (argc > 2) {
        if (!strcmp(argv[2], "network")) {
            int fd = socket(AF_INET, SOCK_STREAM, 0);
            CHECK(fd >= 0 && !close(fd));
            puts("hostname and network composed");
        }
        return 0;
    }
    for (int i=0; i<2; ++i) {
        pid_t pid = fork();
        CHECK(pid >= 0);
        if (!pid) {
            if (i) execl("/bin/withhostname", "withhostname", "pear", "/bin/hostname", "pear", "nested", NULL);
            else execl("/bin/hostname", "hostname", argv[1], "inherited", NULL);
            CHECK(0);
        }
        join(pid, 0);
        view(argv[1]);
    }
    return 0;
}
