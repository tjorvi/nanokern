#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/ipc.h>
#include <sys/mount.h>
#include <sys/shm.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s (errno=%d: %s)\n", \
                __FILE__, __LINE__, #cond, errno, strerror(errno)); \
        _exit(1); \
    } \
} while (0)

static void write_file(const char *path, const char *text) {
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    CHECK(fd >= 0);
    ssize_t n = write(fd, text, strlen(text));
    CHECK(n == (ssize_t)strlen(text));
    close(fd);
}

static void read_file(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY);
    CHECK(fd >= 0);
    ssize_t n = read(fd, buf, cap - 1);
    CHECK(n >= 0);
    buf[n] = '\0';
    close(fd);
}

static void test_uts_and_setns(void) {
    struct stat st_orig, st_child;
    struct utsname u;
    char linkbuf[128], buf[128];

    CHECK(uname(&u) == 0);
    CHECK(strcmp(u.nodename, "nano") == 0);
    CHECK(stat("/proc/self/ns/uts", &st_orig) == 0);
    ssize_t n = readlink("/proc/self/ns/uts", linkbuf, sizeof(linkbuf) - 1);
    CHECK(n > 4);
    linkbuf[n] = '\0';
    CHECK(strncmp(linkbuf, "uts:[", 5) == 0);

    int orig_fd = open("/proc/self/ns/uts", O_RDONLY);
    CHECK(orig_fd >= 0);
    struct stat st_fd;
    CHECK(fstat(orig_fd, &st_fd) == 0);
    CHECK(st_fd.st_ino == st_orig.st_ino);

    int p2c[2], c2p[2];
    CHECK(pipe(p2c) == 0);
    CHECK(pipe(c2p) == 0);

    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        close(p2c[1]);
        close(c2p[0]);
        CHECK(unshare(CLONE_NEWUTS) == 0);
        CHECK(stat("/proc/self/ns/uts", &st_child) == 0);
        CHECK(st_child.st_ino != st_orig.st_ino);
        CHECK(sethostname("isolated", 8) == 0);
        CHECK(setdomainname("ns.local", 8) == 0);
        CHECK(uname(&u) == 0);
        CHECK(strcmp(u.nodename, "isolated") == 0);
        CHECK(strcmp(u.domainname, "ns.local") == 0);
        read_file("/proc/sys/kernel/hostname", buf, sizeof(buf));
        CHECK(strcmp(buf, "isolated\n") == 0);
        read_file("/proc/sys/kernel/domainname", buf, sizeof(buf));
        CHECK(strcmp(buf, "ns.local\n") == 0);
        CHECK(write(c2p[1], "R", 1) == 1);
        char c;
        CHECK(read(p2c[0], &c, 1) == 1);
        _exit(0);
    }

    close(p2c[0]);
    close(c2p[1]);
    char c;
    CHECK(read(c2p[0], &c, 1) == 1);

    /* Parent is still in original UTS namespace. */
    CHECK(uname(&u) == 0);
    CHECK(strcmp(u.nodename, "nano") == 0);

    /* Join child's UTS namespace via setns, verify, then switch back. */
    char ns_path[64];
    snprintf(ns_path, sizeof(ns_path), "/proc/%d/ns/uts", pid);
    int child_ns_fd = open(ns_path, O_RDONLY);
    CHECK(child_ns_fd >= 0);
    CHECK(setns(child_ns_fd, CLONE_NEWNET) == -1 && errno == EINVAL);
    CHECK(setns(child_ns_fd, CLONE_NEWUTS) == 0);
    CHECK(uname(&u) == 0);
    CHECK(strcmp(u.nodename, "isolated") == 0);
    CHECK(setns(orig_fd, 0) == 0);
    CHECK(uname(&u) == 0);
    CHECK(strcmp(u.nodename, "nano") == 0);

    close(child_ns_fd);
    close(orig_fd);
    CHECK(write(p2c[1], "G", 1) == 1);
    close(p2c[1]);
    close(c2p[0]);
    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static void test_ipc_ns(void) {
    key_t key = 0x515253;
    int shmid = shmget(key, 4096, IPC_CREAT | IPC_EXCL | 0600);
    CHECK(shmid >= 0);

    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        CHECK(unshare(CLONE_NEWIPC) == 0);
        CHECK(shmget(key, 0, 0) == -1 && errno == ENOENT);
        int child_shm = shmget(key, 4096, IPC_CREAT | IPC_EXCL | 0600);
        CHECK(child_shm >= 0);
        CHECK(shmctl(child_shm, IPC_RMID, NULL) == 0);
        _exit(0);
    }

    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(shmctl(shmid, IPC_RMID, NULL) == 0);
}

static void test_net_ns(void) {
    /* Bind an abstract Unix socket in the parent netns. */
    int srv = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(srv >= 0);
    struct sockaddr_un sun = {0};
    sun.sun_family = AF_UNIX;
    const char *aname = "nano-netns-iso";
    memcpy(sun.sun_path + 1, aname, strlen(aname));
    socklen_t sunlen = (socklen_t)(2 + 1 + strlen(aname));
    CHECK(bind(srv, (struct sockaddr *)&sun, sunlen) == 0);
    CHECK(listen(srv, 4) == 0);

    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        close(srv);
        CHECK(unshare(CLONE_NEWNET) == 0);

        /* Abstract socket from parent netns must not be reachable. */
        int cli = socket(AF_UNIX, SOCK_STREAM, 0);
        CHECK(cli >= 0);
        CHECK(connect(cli, (struct sockaddr *)&sun, sunlen) == -1 && errno == ECONNREFUSED);
        close(cli);

        /* /proc/net/dev should only list lo. */
        char devbuf[1024];
        read_file("/proc/net/dev", devbuf, sizeof(devbuf));
        int lines = 0;
        for (char *p = devbuf; *p; p++) if (*p == '\n') lines++;
        CHECK(lines == 3);
        CHECK(strstr(devbuf, "lo:") != NULL);

        /* SIOCGIFCONF should only list lo. */
        int s = socket(AF_INET, SOCK_STREAM, 0);
        CHECK(s >= 0);
        struct ifreq reqs[8];
        struct ifconf ifc = { .ifc_len = sizeof(reqs), .ifc_req = reqs };
        CHECK(ioctl(s, SIOCGIFCONF, &ifc) == 0);
        CHECK(ifc.ifc_len == (int)sizeof(struct ifreq));
        CHECK(strcmp(reqs[0].ifr_name, "lo") == 0);

        /* Non-loopback bind/connect must fail. */
        struct sockaddr_in ext = {0};
        ext.sin_family = AF_INET;
        ext.sin_port = htons(53);
        inet_pton(AF_INET, "8.8.8.8", &ext.sin_addr);
        CHECK(connect(s, (struct sockaddr *)&ext, sizeof(ext)) == -1 && errno == ENETUNREACH);

        struct sockaddr_in bad = {0};
        bad.sin_family = AF_INET;
        bad.sin_port = 0;
        inet_pton(AF_INET, "192.0.2.1", &bad.sin_addr);
        CHECK(bind(s, (struct sockaddr *)&bad, sizeof(bad)) == -1 && errno == EADDRNOTAVAIL);

        /* Loopback bind + connect must succeed. */
        struct sockaddr_in lo = {0};
        lo.sin_family = AF_INET;
        lo.sin_port = 0;
        inet_pton(AF_INET, "127.0.0.1", &lo.sin_addr);
        CHECK(bind(s, (struct sockaddr *)&lo, sizeof(lo)) == 0);
        socklen_t lolen = sizeof(lo);
        CHECK(getsockname(s, (struct sockaddr *)&lo, &lolen) == 0);
        CHECK(listen(s, 4) == 0);

        int c = socket(AF_INET, SOCK_STREAM, 0);
        CHECK(c >= 0);
        CHECK(connect(c, (struct sockaddr *)&lo, sizeof(lo)) == 0);
        close(c);
        close(s);
        _exit(0);
    }

    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    close(srv);
}

static void test_mnt_ns_and_ops(void) {
    CHECK(mkdir("/tmp/m1", 0755) == 0);
    CHECK(mkdir("/tmp/m2", 0755) == 0);

    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        CHECK(unshare(CLONE_NEWNS) == 0);
        CHECK(mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) == 0);
        CHECK(mount("tmpfs", "/tmp/m1", "tmpfs", 0, "size=1M") == 0);
        write_file("/tmp/m1/hello", "world");

        /* Bind mount /tmp/m1 -> /tmp/m2, check visibility, remount ro, remount rw, umount. */
        CHECK(mount("/tmp/m1", "/tmp/m2", NULL, MS_BIND, NULL) == 0);
        char buf[32];
        read_file("/tmp/m2/hello", buf, sizeof(buf));
        CHECK(strcmp(buf, "world") == 0);

        CHECK(mount(NULL, "/tmp/m2", NULL, MS_REMOUNT | MS_RDONLY, NULL) == 0);
        CHECK(open("/tmp/m2/nope", O_CREAT | O_WRONLY, 0644) == -1 && errno == EROFS);
        CHECK(mount(NULL, "/tmp/m2", NULL, MS_REMOUNT, NULL) == 0);
        write_file("/tmp/m2/ok", "yes");
        read_file("/tmp/m1/ok", buf, sizeof(buf));
        CHECK(strcmp(buf, "yes") == 0);

        /* Verify /proc/self/mounts shows /tmp/m2. */
        char mbuf[2048];
        read_file("/proc/self/mounts", mbuf, sizeof(mbuf));
        CHECK(strstr(mbuf, "/tmp/m2") != NULL);

        CHECK(umount2("/tmp/m2", 0) == 0);
        CHECK(access("/tmp/m2/ok", F_OK) == -1 && errno == ENOENT);
        _exit(0);
    }

    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    /* Parent's mount namespace must not see child's /tmp/m1 mount. */
    CHECK(access("/tmp/m1/hello", F_OK) == -1 && errno == ENOENT);
}

static void test_chroot_and_pivot_root(void) {
    CHECK(mkdir("/tmp/jail", 0755) == 0);
    write_file("/tmp/jail/inside.txt", "jailed");
    write_file("/tmp/outside.txt", "escape");

    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        CHECK(chroot("/tmp/jail") == 0);
        CHECK(chdir("/") == 0);
        char cwd[64], buf[32];
        CHECK(getcwd(cwd, sizeof(cwd)) != NULL && strcmp(cwd, "/") == 0);
        read_file("/inside.txt", buf, sizeof(buf));
        CHECK(strcmp(buf, "jailed") == 0);
        CHECK(access("/../outside.txt", F_OK) == -1 && errno == ENOENT);
        _exit(0);
    }
    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);

    CHECK(mkdir("/tmp/newroot", 0755) == 0);
    pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        CHECK(unshare(CLONE_NEWNS) == 0);
        CHECK(mount("tmpfs", "/tmp/newroot", "tmpfs", 0, "size=1M") == 0);
        CHECK(mkdir("/tmp/newroot/old", 0755) == 0);
        write_file("/tmp/newroot/marker", "pivoted");
        CHECK(syscall(SYS_pivot_root, "/tmp/newroot", "/tmp/newroot/old") == 0);
        char buf[32];
        read_file("/marker", buf, sizeof(buf));
        CHECK(strcmp(buf, "pivoted") == 0);
        CHECK(access("/old/tmp/outside.txt", F_OK) == 0);
        CHECK(umount2("/old", MNT_DETACH) == 0);
        CHECK(access("/old/tmp/outside.txt", F_OK) == -1 && errno == ENOENT);
        _exit(0);
    }
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static void test_clone_newuts(void) {
    struct stat st_parent;
    CHECK(stat("/proc/self/ns/uts", &st_parent) == 0);
    pid_t pid = (pid_t)syscall(SYS_clone, CLONE_NEWUTS | SIGCHLD, 0, NULL, NULL, NULL);
    CHECK(pid >= 0);
    if (pid == 0) {
        struct stat st_child;
        CHECK(stat("/proc/self/ns/uts", &st_child) == 0);
        CHECK(st_child.st_ino != st_parent.st_ino);
        CHECK(sethostname("cloned-uts", 10) == 0);
        struct utsname u;
        CHECK(uname(&u) == 0 && strcmp(u.nodename, "cloned-uts") == 0);
        _exit(0);
    }
    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    struct utsname u;
    CHECK(uname(&u) == 0 && strcmp(u.nodename, "nano") == 0);
}

int main(void) {
    test_uts_and_setns();
    test_ipc_ns();
    test_net_ns();
    test_mnt_ns_and_ops();
    test_chroot_and_pivot_root();
    test_clone_newuts();
    puts("namespace checks passed");
    return 0;
}
