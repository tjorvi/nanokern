#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/ipc.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/shm.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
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

static int try_write_file(const char *path, const char *text) {
    int fd = open(path, O_WRONLY);
    if (fd < 0) return -1;
    ssize_t n = write(fd, text, strlen(text));
    int saved = errno;
    close(fd);
    errno = saved;
    return n == (ssize_t)strlen(text) ? 0 : -1;
}

static void test_user_ns(void) {
    struct stat st_parent;
    CHECK(stat("/proc/self/ns/user", &st_parent) == 0);

    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        CHECK(setgid(1000) == 0);
        CHECK(setuid(1000) == 0);
        CHECK(getuid() == 1000 && geteuid() == 1000);
        CHECK(getgid() == 1000 && getegid() == 1000);

        /* Without CAP_SYS_ADMIN, unshare(CLONE_NEWUTS) must fail with EPERM. */
        errno = 0;
        CHECK(unshare(CLONE_NEWUTS) == -1 && errno == EPERM);

        /* Unprivileged CLONE_NEWUSER + other namespaces must succeed. */
        CHECK(unshare(CLONE_NEWUSER | CLONE_NEWUTS | CLONE_NEWNS) == 0);
        struct stat st_child;
        CHECK(stat("/proc/self/ns/user", &st_child) == 0);
        CHECK(st_child.st_ino != st_parent.st_ino);

        /* Before uid_map/gid_map are written, IDs map to overflow (65534). */
        CHECK(getuid() == 65534 && geteuid() == 65534);
        CHECK(getgid() == 65534 && getegid() == 65534);

        /* Unprivileged gid_map before writing "deny" to setgroups fails with EPERM. */
        errno = 0;
        CHECK(try_write_file("/proc/self/gid_map", "0 1000 1\n") == -1 && errno == EPERM);

        CHECK(try_write_file("/proc/self/setgroups", "deny\n") == 0);
        CHECK(try_write_file("/proc/self/uid_map", "0 1000 1\n") == 0);
        CHECK(try_write_file("/proc/self/gid_map", "0 1000 1\n") == 0);

        CHECK(getuid() == 0 && geteuid() == 0);
        CHECK(getgid() == 0 && getegid() == 0);

        /* Maps are write-once; setgroups is denied. */
        errno = 0;
        CHECK(try_write_file("/proc/self/uid_map", "0 1000 1\n") == -1 && errno == EPERM);
        errno = 0;
        CHECK(setgroups(0, NULL) == -1 && errno == EPERM);

        /* Capabilities inside the new userns allow sethostname and mount. */
        CHECK(sethostname("userns-host", 11) == 0);
        struct utsname u;
        CHECK(uname(&u) == 0 && strcmp(u.nodename, "userns-host") == 0);
        CHECK(mkdir("/tmp/userns-mnt", 0755) == 0 || errno == EEXIST);
        CHECK(mount("tmpfs", "/tmp/userns-mnt", "tmpfs", 0, "size=1M") == 0);
        write_file("/tmp/userns-mnt/ok", "yes");
        _exit(0);
    }

    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    /* Host UTS and mount namespaces unaffected. */
    struct utsname u;
    CHECK(uname(&u) == 0 && strcmp(u.nodename, "nano") == 0);
    CHECK(access("/tmp/userns-mnt/ok", F_OK) == -1 && errno == ENOENT);
}

static void test_pid_ns(void) {
    pid_t outer_pid = getpid();
    CHECK(outer_pid >= 1);

    /* 1. unshare(CLONE_NEWPID): caller keeps PID, first child becomes PID 1. */
    pid_t holder = fork();
    CHECK(holder >= 0);
    if (holder == 0) {
        pid_t my_pid = getpid();
        CHECK(my_pid > 1);
        struct stat st_pid, st_children;
        CHECK(unshare(CLONE_NEWPID) == 0);
        CHECK(getpid() == my_pid);
        CHECK(stat("/proc/self/ns/pid", &st_pid) == 0);
        CHECK(stat("/proc/self/ns/pid_for_children", &st_children) == 0);
        CHECK(st_pid.st_ino != st_children.st_ino);

        pid_t init_child = fork();
        CHECK(init_child > 0 || init_child == 0);
        if (init_child == 0) {
            CHECK(getpid() == 1);
            CHECK(getppid() == 0);
            CHECK((pid_t)syscall(SYS_gettid) == 1);

            char self_link[32];
            ssize_t n = readlink("/proc/self", self_link, sizeof(self_link) - 1);
            CHECK(n > 0);
            self_link[n] = '\0';
            CHECK(strcmp(self_link, "1") == 0);

            /* /proc must only list PID 1 inside this PID namespace. */
            DIR *d = opendir("/proc");
            CHECK(d != NULL);
            int saw_one = 0, saw_other = 0;
            struct dirent *ent;
            while ((ent = readdir(d)) != NULL) {
                if (ent->d_name[0] >= '0' && ent->d_name[0] <= '9') {
                    if (strcmp(ent->d_name, "1") == 0) saw_one = 1;
                    else saw_other = 1;
                }
            }
            closedir(d);
            CHECK(saw_one && !saw_other);

            /* Fork PID 2, which forks an orphan (PID 3) and exits; PID 1 reaps PID 3. */
            int sync_pipe[2];
            CHECK(pipe(sync_pipe) == 0);
            pid_t c2 = fork();
            CHECK(c2 >= 0);
            if (c2 == 0) {
                CHECK(getpid() == 2);
                CHECK(getppid() == 1);
                pid_t c3 = fork();
                CHECK(c3 >= 0);
                if (c3 == 0) {
                    close(sync_pipe[0]);
                    CHECK(getpid() == 3);
                    /* Wait until parent (PID 2) exits and we are reparented to PID 1. */
                    while (getppid() != 1) {
                        usleep(5000);
                    }
                    CHECK(write(sync_pipe[1], "R", 1) == 1);
                    close(sync_pipe[1]);
                    _exit(33);
                }
                close(sync_pipe[0]);
                close(sync_pipe[1]);
                _exit(22);
            }
            close(sync_pipe[1]);
            int st2 = 0;
            CHECK(waitpid(c2, &st2, 0) == 2 && WIFEXITED(st2) && WEXITSTATUS(st2) == 22);
            char ch = 0;
            CHECK(read(sync_pipe[0], &ch, 1) == 1 && ch == 'R');
            close(sync_pipe[0]);
            int st3 = 0;
            CHECK(waitpid(3, &st3, 0) == 3 && WIFEXITED(st3) && WEXITSTATUS(st3) == 33);
            _exit(0);
        }

        int status = 0;
        CHECK(waitpid(init_child, &status, 0) == init_child && WIFEXITED(status) && WEXITSTATUS(status) == 0);

        /* After PID 1 of the child pidns exited, forking into it must fail with ENOMEM. */
        errno = 0;
        CHECK(fork() == -1 && errno == ENOMEM);
        _exit(0);
    }
    int status = 0;
    CHECK(waitpid(holder, &status, 0) == holder && WIFEXITED(status) && WEXITSTATUS(status) == 0);

    /* 2. clone(CLONE_NEWPID): exiting PID 1 must SIGKILL surviving children. */
    int alive_pipe[2];
    CHECK(pipe(alive_pipe) == 0);
    pid_t ns_init = (pid_t)syscall(SYS_clone, CLONE_NEWPID | SIGCHLD, 0, NULL, NULL, NULL);
    CHECK(ns_init >= 0);
    if (ns_init == 0) {
        close(alive_pipe[0]);
        CHECK(getpid() == 1);
        pid_t sleeper = fork();
        CHECK(sleeper >= 0);
        if (sleeper == 0) {
            /* Hold alive_pipe[1] open and sleep indefinitely. */
            CHECK(write(alive_pipe[1], "S", 1) == 1);
            for (;;) {
                pause();
            }
        }
        close(alive_pipe[1]);
        /* Wait briefly until sleeper has started, then exit as PID 1. */
        usleep(20000);
        _exit(0);
    }
    close(alive_pipe[1]);
    char started = 0;
    CHECK(read(alive_pipe[0], &started, 1) == 1 && started == 'S');
    CHECK(waitpid(ns_init, &status, 0) == ns_init && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    /* Sleeper must have been killed by SIGKILL, closing alive_pipe[1] -> EOF. */
    char eof_buf = 0;
    CHECK(read(alive_pipe[0], &eof_buf, 1) == 0);
    close(alive_pipe[0]);

    /* 3. Unprivileged combined CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWUTS (Nix sandbox pattern). */
    pid_t unpriv = fork();
    CHECK(unpriv >= 0);
    if (unpriv == 0) {
        CHECK(setgid(1000) == 0);
        CHECK(setuid(1000) == 0);
        pid_t box = (pid_t)syscall(SYS_clone,
            CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWUTS | CLONE_NEWNS | SIGCHLD,
            0, NULL, NULL, NULL);
        CHECK(box >= 0);
        if (box == 0) {
            CHECK(getpid() == 1);
            CHECK(getppid() == 0);
            CHECK(try_write_file("/proc/self/setgroups", "deny\n") == 0);
            CHECK(try_write_file("/proc/self/uid_map", "0 1000 1\n") == 0);
            CHECK(try_write_file("/proc/self/gid_map", "0 1000 1\n") == 0);
            CHECK(getuid() == 0 && getgid() == 0);
            CHECK(sethostname("sandbox", 7) == 0);
            struct utsname u;
            CHECK(uname(&u) == 0 && strcmp(u.nodename, "sandbox") == 0);
            _exit(0);
        }
        int bst = 0;
        CHECK(waitpid(box, &bst, 0) == box && WIFEXITED(bst) && WEXITSTATUS(bst) == 0);
        _exit(0);
    }
    CHECK(waitpid(unpriv, &status, 0) == unpriv && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static void test_oci_runtime_primitives(void) {
    /* /proc root inode must be 1 (PROC_ROOT_INO) and cap_last_cap readable. */
    struct stat proc_st;
    CHECK(stat("/proc", &proc_st) == 0 && proc_st.st_ino == 1);
    int cap_fd = open("/proc/sys/kernel/cap_last_cap", O_RDONLY);
    CHECK(cap_fd >= 0);
    char cap_buf[16] = {0};
    CHECK(read(cap_fd, cap_buf, sizeof(cap_buf) - 1) > 0);
    close(cap_fd);
    CHECK(atoi(cap_buf) == 40);

    /* Mount synthetic cgroup2 and verify magic + control files + rmdir. */
    CHECK(mkdir("/tmp/cg2", 0755) == 0 || errno == EEXIST);
    CHECK(mount("cgroup2", "/tmp/cg2", "cgroup2", 0, NULL) == 0);
    struct statfs cg_sfs;
    CHECK(statfs("/tmp/cg2", &cg_sfs) == 0);
    CHECK((unsigned long)cg_sfs.f_type == 0x63677270UL);
    CHECK(mkdir("/tmp/cg2/test-cg", 0755) == 0);
    CHECK(access("/tmp/cg2/test-cg/cgroup.procs", F_OK) == 0);
    CHECK(rmdir("/tmp/cg2/test-cg") == 0);
    CHECK(umount2("/tmp/cg2", 0) == 0);

    /* CLONE_NEWCGROUP + PR_CAPBSET_* + PR_SET_CHILD_SUBREAPER. */
    struct stat cg_ns_parent;
    CHECK(stat("/proc/self/ns/cgroup", &cg_ns_parent) == 0);

    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        CHECK(unshare(0x02000000 /* CLONE_NEWCGROUP */) == 0);
        struct stat cg_ns_child;
        CHECK(stat("/proc/self/ns/cgroup", &cg_ns_child) == 0);
        CHECK(cg_ns_child.st_ino != cg_ns_parent.st_ino);

        CHECK(prctl(PR_CAPBSET_READ, 0, 0, 0, 0) == 1);
        CHECK(prctl(PR_CAPBSET_READ, 40, 0, 0, 0) == 1);
        errno = 0;
        CHECK(prctl(PR_CAPBSET_READ, 41, 0, 0, 0) == -1 && errno == EINVAL);
        CHECK(prctl(PR_CAPBSET_DROP, 21 /* CAP_SYS_ADMIN */, 0, 0, 0) == 0);
        CHECK(prctl(PR_CAPBSET_READ, 21, 0, 0, 0) == 0);

        /* Subreaper catches orphaned grandchild. */
        CHECK(prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) == 0);
        int sr = 0;
        CHECK(prctl(PR_GET_CHILD_SUBREAPER, &sr, 0, 0, 0) == 0 && sr == 1);
        int pfd[2];
        CHECK(pipe(pfd) == 0);
        pid_t mid = fork();
        CHECK(mid >= 0);
        if (mid == 0) {
            close(pfd[0]);
            pid_t grand = fork();
            CHECK(grand >= 0);
            if (grand == 0) {
                close(pfd[1]);
                _exit(37);
            }
            CHECK(write(pfd[1], &grand, sizeof(grand)) == sizeof(grand));
            close(pfd[1]);
            _exit(0);
        }
        close(pfd[1]);
        pid_t grand = 0;
        CHECK(read(pfd[0], &grand, sizeof(grand)) == sizeof(grand));
        close(pfd[0]);
        int st = 0;
        CHECK(waitpid(mid, &st, 0) == mid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
        CHECK(waitpid(grand, &st, 0) == grand && WIFEXITED(st) && WEXITSTATUS(st) == 37);
        _exit(0);
    }
    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static void write_text(const char *path, const char *s) {
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    CHECK(fd >= 0);
    size_t n = strlen(s);
    CHECK((size_t)write(fd, s, n) == n);
    close(fd);
}

static void expect_text(const char *path, const char *expected) {
    int fd = open(path, O_RDONLY);
    CHECK(fd >= 0);
    char buf[128];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    CHECK(n >= 0);
    buf[n] = '\0';
    CHECK(strcmp(buf, expected) == 0);
}

static void test_overlay_mount(void) {
    /* /proc/filesystems must advertise overlay. */
    int fsfd = open("/proc/filesystems", O_RDONLY);
    CHECK(fsfd >= 0);
    char fsbuf[512];
    ssize_t fsn = read(fsfd, fsbuf, sizeof(fsbuf) - 1);
    close(fsfd);
    CHECK(fsn > 0);
    fsbuf[fsn] = '\0';
    CHECK(strstr(fsbuf, "\toverlay\n") != NULL);

    /* Create a tmpfs workspace so lower/upper/work/merged live on TmpFS. */
    CHECK(mkdir("/tmp/ovltest", 0755) == 0 || errno == EEXIST);
    CHECK(mount("tmpfs", "/tmp/ovltest", "tmpfs", 0, "size=8m") == 0);
    CHECK(mkdir("/tmp/ovltest/l1", 0755) == 0);
    CHECK(mkdir("/tmp/ovltest/l2", 0755) == 0);
    CHECK(mkdir("/tmp/ovltest/l1/dir", 0755) == 0);
    CHECK(mkdir("/tmp/ovltest/upper", 0755) == 0);
    CHECK(mkdir("/tmp/ovltest/work", 0755) == 0);
    CHECK(mkdir("/tmp/ovltest/merged", 0755) == 0);

    write_text("/tmp/ovltest/l2/shared", "from-l2");
    write_text("/tmp/ovltest/l2/only2", "l2-only");
    write_text("/tmp/ovltest/l1/shared", "from-l1");
    write_text("/tmp/ovltest/l1/only1", "l1-only");
    write_text("/tmp/ovltest/l1/dir/inside", "secret");

    /* Invalid option combinations -> EINVAL. */
    errno = 0;
    CHECK(mount("overlay", "/tmp/ovltest/merged", "overlay", 0, "upperdir=/tmp/ovltest/upper,workdir=/tmp/ovltest/work") == -1 && errno == EINVAL);
    errno = 0;
    CHECK(mount("overlay", "/tmp/ovltest/merged", "overlay", 0, "lowerdir=/tmp/ovltest/l1,upperdir=/tmp/ovltest/upper") == -1 && errno == EINVAL);

    /* Writable multi-lower overlay (l1 overrides l2). */
    CHECK(mount("overlay", "/tmp/ovltest/merged", "overlay", 0,
                "lowerdir=/tmp/ovltest/l1:/tmp/ovltest/l2,upperdir=/tmp/ovltest/upper,workdir=/tmp/ovltest/work,index=off") == 0);

    struct statfs sfs;
    CHECK(statfs("/tmp/ovltest/merged", &sfs) == 0);
    CHECK((unsigned long)sfs.f_type == 0x794c7630UL);

    expect_text("/tmp/ovltest/merged/shared", "from-l1");
    expect_text("/tmp/ovltest/merged/only1", "l1-only");
    expect_text("/tmp/ovltest/merged/only2", "l2-only");

    /* Copy-up on write leaves lower untouched and writes to upper. */
    write_text("/tmp/ovltest/merged/only2", "modified");
    expect_text("/tmp/ovltest/merged/only2", "modified");
    expect_text("/tmp/ovltest/upper/only2", "modified");
    expect_text("/tmp/ovltest/l2/only2", "l2-only");

    /* Whiteout on unlink hides lower file without removing it from lower. */
    CHECK(unlink("/tmp/ovltest/merged/only1") == 0);
    errno = 0;
    CHECK(access("/tmp/ovltest/merged/only1", F_OK) == -1 && errno == ENOENT);
    expect_text("/tmp/ovltest/l1/only1", "l1-only");

    /* Recreating a removed directory makes it opaque to lower entries. */
    CHECK(unlink("/tmp/ovltest/merged/dir/inside") == 0);
    CHECK(rmdir("/tmp/ovltest/merged/dir") == 0);
    CHECK(mkdir("/tmp/ovltest/merged/dir", 0755) == 0);
    errno = 0;
    CHECK(access("/tmp/ovltest/merged/dir/inside", F_OK) == -1 && errno == ENOENT);
    expect_text("/tmp/ovltest/l1/dir/inside", "secret");

    /* /proc/self/mounts shows overlay. */
    int mfd = open("/proc/self/mounts", O_RDONLY);
    CHECK(mfd >= 0);
    char mbuf[2048];
    ssize_t mn = read(mfd, mbuf, sizeof(mbuf) - 1);
    close(mfd);
    CHECK(mn > 0);
    mbuf[mn] = '\0';
    CHECK(strstr(mbuf, "/tmp/ovltest/merged overlay rw") != NULL);

    CHECK(umount2("/tmp/ovltest/merged", 0) == 0);

    /* Read-only multi-lower overlay (no upperdir/workdir). */
    CHECK(mount("overlay", "/tmp/ovltest/merged", "overlay", 0,
                "lowerdir=/tmp/ovltest/l1:/tmp/ovltest/l2") == 0);
    CHECK(statfs("/tmp/ovltest/merged", &sfs) == 0);
    CHECK((unsigned long)sfs.f_type == 0x794c7630UL);
    expect_text("/tmp/ovltest/merged/shared", "from-l1");
    expect_text("/tmp/ovltest/merged/only2", "l2-only");
    errno = 0;
    CHECK(open("/tmp/ovltest/merged/newfile", O_CREAT | O_WRONLY, 0644) == -1 && errno == EROFS);
    CHECK(umount2("/tmp/ovltest/merged", 0) == 0);
    CHECK(umount2("/tmp/ovltest", 0) == 0);
}

static void test_containerd_primitives(void) {
    /* 1. 0600 host-backed directory remains traversable for guest root while
     * reporting 0600, and long Unix socket paths (> macOS 103-byte limit) bind
     * and connect cleanly. */
    const char *sdir = "/hosttmp/ctd_s";
    const char *sockpath = "/hosttmp/ctd_s/20c8ac441baab23916408cb53a8b59613228ac3af8f6241e7b296893070bebfa";
    unlink(sockpath);
    rmdir(sdir);
    CHECK(mkdir(sdir, 0600) == 0);
    struct stat st;
    CHECK(stat(sdir, &st) == 0);
    CHECK((st.st_mode & 0777) == 0600);

    int srv = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(srv >= 0);
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    strcpy(sun.sun_path, sockpath);
    CHECK(bind(srv, (struct sockaddr *)&sun, sizeof(sun)) == 0);
    CHECK(listen(srv, 4) == 0);
    int cli = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(cli >= 0);
    CHECK(connect(cli, (struct sockaddr *)&sun, sizeof(sun)) == 0);
    int acc = accept(srv, NULL, NULL);
    CHECK(acc >= 0);
    CHECK(write(cli, "ok", 2) == 2);
    char sbuf[4] = {0};
    CHECK(read(acc, sbuf, 2) == 2 && memcmp(sbuf, "ok", 2) == 0);
    close(acc);
    close(cli);
    close(srv);
    CHECK(unlink(sockpath) == 0);
    CHECK(rmdir(sdir) == 0);

    /* 2. Cgroup v2 controller files in child cgroups (runc/containerd). */
    CHECK(mkdir("/tmp/ctd_cg", 0755) == 0);
    CHECK(mount("cgroup2", "/tmp/ctd_cg", "cgroup2", 0, NULL) == 0);
    CHECK(mkdir("/tmp/ctd_cg/ctdtest", 0755) == 0);
    write_text("/tmp/ctd_cg/ctdtest/cpu.weight", "100\n");
    write_text("/tmp/ctd_cg/ctdtest/pids.max", "max\n");
    expect_text("/tmp/ctd_cg/ctdtest/cpu.weight", "100\n");
    CHECK(rmdir("/tmp/ctd_cg/ctdtest") == 0);
    CHECK(umount2("/tmp/ctd_cg", 0) == 0);
    CHECK(rmdir("/tmp/ctd_cg") == 0);

    /* 3. O_PATH on a named FIFO must not open a host read end, must reopen
     * via /proc/self/fd, and EPOLLET|EPOLLIN|EPOLLOUT must wake on FIFO EOF. */
    const char *fifo = "/hosttmp/ctd_fifo";
    unlink(fifo);
    CHECK(mkfifo(fifo, 0600) == 0);
    int pfd = open(fifo, O_PATH | O_CLOEXEC);
    CHECK(pfd >= 0);
    errno = 0;
    CHECK(open(fifo, O_WRONLY | O_NONBLOCK) == -1 && errno == ENXIO);

    int rfd = open(fifo, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    CHECK(rfd >= 0);
    char fdpath[64];
    snprintf(fdpath, sizeof(fdpath), "/proc/self/fd/%d", pfd);
    int wfd = open(fdpath, O_WRONLY | O_NONBLOCK | O_CLOEXEC);
    CHECK(wfd >= 0);
    close(pfd);

    int ep = epoll_create1(EPOLL_CLOEXEC);
    CHECK(ep >= 0);
    struct epoll_event ev;
    ev.events = EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLET;
    ev.data.fd = rfd;
    CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, rfd, &ev) == 0);
    CHECK(write(wfd, "0", 1) == 1);
    char b = 0;
    CHECK(read(rfd, &b, 1) == 1 && b == '0');
    errno = 0;
    CHECK(read(rfd, &b, 1) == -1 && errno == EAGAIN);
    /* Drain any initial EPOLLOUT so only the writer-close EOF wakes epoll_wait. */
    struct epoll_event out;
    (void)epoll_wait(ep, &out, 1, 0);
    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        close(rfd);
        close(ep);
        usleep(30000);
        close(wfd);
        _exit(0);
    }
    close(wfd);
    int n = epoll_wait(ep, &out, 1, 2000);
    CHECK(n == 1 && (out.events & (EPOLLHUP | EPOLLIN)));
    CHECK(read(rfd, &b, 1) == 0);
    int status = 0;
    CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    close(ep);
    close(rfd);
    CHECK(unlink(fifo) == 0);

    /* 4. Reopening an O_PATH fd on /proc/self/stat via /proc/thread-self/fd. */
    int spath = open("/proc/self/stat", O_PATH | O_CLOEXEC);
    CHECK(spath >= 0);
    snprintf(fdpath, sizeof(fdpath), "/proc/thread-self/fd/%d", spath);
    int sread = open(fdpath, O_RDONLY | O_CLOEXEC);
    CHECK(sread >= 0);
    char statbuf[128];
    ssize_t sn = read(sread, statbuf, sizeof(statbuf) - 1);
    CHECK(sn > 0);
    close(sread);
    close(spath);
}

static void test_dockerd_primitives(void) {
    /* 1. /proc/self/oom_score_adj accepts NUL-terminated write (runc nsexec). */
    int oomfd = open("/proc/self/oom_score_adj", O_RDWR | O_CLOEXEC);
    CHECK(oomfd >= 0);
    CHECK(write(oomfd, "0\0", 2) == 2);
    close(oomfd);

    /* 2. /proc/stat softirq line has 11 fields (BuildKit telemetry parser). */
    char statbuf[2048];
    read_file("/proc/stat", statbuf, sizeof(statbuf));
    char *si = strstr(statbuf, "softirq ");
    CHECK(si != NULL);
    unsigned long s0, s1, s2, s3, s4, s5, s6, s7, s8, s9, s10;
    CHECK(sscanf(si, "softirq %lu %lu %lu %lu %lu %lu %lu %lu %lu %lu %lu",
                 &s0, &s1, &s2, &s3, &s4, &s5, &s6, &s7, &s8, &s9, &s10) == 11);

    /* 3. overlay mount creates workdir/work subdirectory (dockerd overlay2). */
    CHECK(mkdir("/tmp/dk_ovl", 0755) == 0);
    CHECK(mkdir("/tmp/dk_ovl/low", 0755) == 0);
    CHECK(mkdir("/tmp/dk_ovl/up", 0755) == 0);
    CHECK(mkdir("/tmp/dk_ovl/work", 0755) == 0);
    CHECK(mkdir("/tmp/dk_ovl/merged", 0755) == 0);
    CHECK(mount("overlay", "/tmp/dk_ovl/merged", "overlay", 0,
                "lowerdir=/tmp/dk_ovl/low,upperdir=/tmp/dk_ovl/up,workdir=/tmp/dk_ovl/work") == 0);
    struct stat wst;
    CHECK(lstat("/tmp/dk_ovl/work/work", &wst) == 0 && S_ISDIR(wst.st_mode));
    CHECK(lchown("/tmp/dk_ovl/work/work", 0, 0) == 0);
    CHECK(umount2("/tmp/dk_ovl/merged", 0) == 0);

    /* 4. Bind-mounting /proc/self/task/<tid>/ns/net and setns() on the bind target. */
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        CHECK(unshare(CLONE_NEWNS | CLONE_NEWNET) == 0);
        int f = open("/tmp/dk_netns", O_CREAT | O_RDWR, 0644);
        CHECK(f >= 0);
        close(f);
        char nspath[64];
        snprintf(nspath, sizeof(nspath), "/proc/self/task/%ld/ns/net", (long)syscall(SYS_gettid));
        CHECK(mount(nspath, "/tmp/dk_netns", "", MS_BIND, "") == 0);
        struct statfs sfs;
        CHECK(statfs("/tmp/dk_netns", &sfs) == 0 && (unsigned long)sfs.f_type == 0x6e736673UL);
        int nsfd = open("/tmp/dk_netns", O_RDONLY | O_CLOEXEC);
        CHECK(nsfd >= 0);
        CHECK(setns(nsfd, CLONE_NEWNET) == 0);
        close(nsfd);
        CHECK(umount2("/tmp/dk_netns", 0) == 0);
        _exit(0);
    }
    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);

    /* 5. After pivot_root without mounting proc, /proc is a normal directory (dockerd untar). */
    pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        CHECK(unshare(CLONE_NEWNS | CLONE_FS) == 0);
        CHECK(mkdir("/tmp/dk_root", 0755) == 0);
        CHECK(mount("/tmp/dk_root", "/tmp/dk_root", "", MS_BIND, "") == 0);
        CHECK(chdir("/tmp/dk_root") == 0);
        CHECK(syscall(SYS_pivot_root, ".", ".") == 0);
        CHECK(umount2(".", MNT_DETACH) == 0);
        CHECK(mkdir("/proc", 0755) == 0);
        CHECK(lchown("/proc", 0, 0) == 0);
        _exit(0);
    }
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);

    /* 6. Netlink RTM_GETLINK without NLM_F_DUMP returns a single link by name or -ENODEV. */
    int nl = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 0);
    CHECK(nl >= 0);
    struct {
        unsigned int nlmsg_len;
        unsigned short nlmsg_type;
        unsigned short nlmsg_flags;
        unsigned int nlmsg_seq;
        unsigned int nlmsg_pid;
        unsigned char ifi_family;
        unsigned char pad;
        unsigned short ifi_type;
        int ifi_index;
        unsigned int ifi_flags;
        unsigned int ifi_change;
        unsigned short rta_len;
        unsigned short rta_type;
        char name[4];
    } req;
    memset(&req, 0, sizeof(req));
    req.nlmsg_len = sizeof(req);
    req.nlmsg_type = 18; /* RTM_GETLINK */
    req.nlmsg_flags = 1; /* NLM_F_REQUEST (no NLM_F_DUMP) */
    req.nlmsg_seq = 1;
    req.rta_len = 7;     /* 4 + "lo\0" */
    req.rta_type = 3;    /* IFLA_IFNAME */
    memcpy(req.name, "lo\0", 3);
    CHECK(send(nl, &req, sizeof(req), 0) == (ssize_t)sizeof(req));
    unsigned char resp[1024];
    ssize_t rn = recv(nl, resp, sizeof(resp), 0);
    CHECK(rn >= 16);
    unsigned int rlen;
    unsigned short rtype, rflags;
    memcpy(&rlen, resp, 4);
    memcpy(&rtype, resp + 4, 2);
    memcpy(&rflags, resp + 6, 2);
    CHECK(rtype == 16 /* RTM_NEWLINK */ && !(rflags & 2 /* NLM_F_MULTI */));
    CHECK((ssize_t)rlen == rn);

    /* Query nonexistent link -> NLMSG_ERROR with -ENODEV. */
    req.nlmsg_seq = 2;
    memcpy(req.name, "zz\0", 3);
    CHECK(send(nl, &req, sizeof(req), 0) == (ssize_t)sizeof(req));
    rn = recv(nl, resp, sizeof(resp), 0);
    CHECK(rn >= 20);
    memcpy(&rtype, resp + 4, 2);
    int nlerr = 0;
    memcpy(&nlerr, resp + 16, 4);
    CHECK(rtype == 2 /* NLMSG_ERROR */ && nlerr == -ENODEV);
    close(nl);
}

/* Helper to append a netlink attribute (NLA) into buf at *off. */
static void nl_put_attr(unsigned char *buf, size_t *off, unsigned short type, const void *data, size_t len) {
    unsigned short nla_len = (unsigned short)(4 + len);
    memcpy(buf + *off, &nla_len, 2);
    memcpy(buf + *off + 2, &type, 2);
    if (len) memcpy(buf + *off + 4, data, len);
    *off += (nla_len + 3) & ~3UL;
}

static int nl_send_ack(int nl, unsigned char *buf, size_t len) {
    unsigned int total = (unsigned int)len;
    memcpy(buf, &total, 4);
    if (send(nl, buf, len, 0) != (ssize_t)len) return -1;
    unsigned char resp[256];
    ssize_t rn = recv(nl, resp, sizeof(resp), 0);
    if (rn < 20) return -1;
    unsigned short rtype = 0;
    int err = 0;
    memcpy(&rtype, resp + 4, 2);
    memcpy(&err, resp + 16, 4);
    return (rtype == 2) ? err : -1;
}

static int nl_ifindex(int nl, const char *name) {
    unsigned char buf[128];
    memset(buf, 0, sizeof(buf));
    unsigned short type = 18 /* RTM_GETLINK */, flags = 1 /* NLM_F_REQUEST */;
    memcpy(buf + 4, &type, 2);
    memcpy(buf + 6, &flags, 2);
    size_t off = 16 + 16; /* nlmsghdr + ifinfomsg */
    nl_put_attr(buf, &off, 3 /* IFLA_IFNAME */, name, strlen(name) + 1);
    unsigned int total = (unsigned int)off;
    memcpy(buf, &total, 4);
    CHECK(send(nl, buf, off, 0) == (ssize_t)off);
    unsigned char resp[512];
    ssize_t rn = recv(nl, resp, sizeof(resp), 0);
    CHECK(rn >= 32);
    unsigned short rtype = 0;
    memcpy(&rtype, resp + 4, 2);
    if (rtype != 16 /* RTM_NEWLINK */) return -1;
    int idx = 0;
    memcpy(&idx, resp + 20, 4);
    return idx;
}

static void nl_create_bridge(int nl, const char *name) {
    unsigned char buf[256];
    memset(buf, 0, sizeof(buf));
    unsigned short type = 16 /* RTM_NEWLINK */, flags = 0x0605 /* REQUEST|ACK|EXCL|CREATE */;
    memcpy(buf + 4, &type, 2);
    memcpy(buf + 6, &flags, 2);
    unsigned int ifi_flags = IFF_UP;
    memcpy(buf + 24, &ifi_flags, 4);
    size_t off = 32;
    nl_put_attr(buf, &off, 3 /* IFLA_IFNAME */, name, strlen(name) + 1);
    unsigned char linfo[32];
    size_t loff = 0;
    nl_put_attr(linfo, &loff, 1 /* IFLA_INFO_KIND */, "bridge", 7);
    nl_put_attr(buf, &off, 18 | 0x8000 /* IFLA_LINKINFO */, linfo, loff);
    CHECK(nl_send_ack(nl, buf, off) == 0);
}

static void nl_create_veth(int nl, const char *name, const char *peer_name, int peer_ns_pid) {
    unsigned char buf[512];
    memset(buf, 0, sizeof(buf));
    unsigned short type = 16 /* RTM_NEWLINK */, flags = 0x0605 /* REQUEST|ACK|EXCL|CREATE */;
    memcpy(buf + 4, &type, 2);
    memcpy(buf + 6, &flags, 2);
    size_t off = 32;
    nl_put_attr(buf, &off, 3 /* IFLA_IFNAME */, name, strlen(name) + 1);

    /* VETH_INFO_PEER = ifinfomsg (16B) + IFLA_IFNAME (+ optional IFLA_NET_NS_PID) */
    unsigned char pbuf[128];
    memset(pbuf, 0, sizeof(pbuf));
    size_t poff = 16;
    nl_put_attr(pbuf, &poff, 3 /* IFLA_IFNAME */, peer_name, strlen(peer_name) + 1);
    if (peer_ns_pid > 0) {
        nl_put_attr(pbuf, &poff, 19 /* IFLA_NET_NS_PID */, &peer_ns_pid, 4);
    }
    unsigned char idata[160];
    size_t ioff = 0;
    nl_put_attr(idata, &ioff, 1 | 0x8000 /* VETH_INFO_PEER */, pbuf, poff);

    unsigned char linfo[200];
    size_t loff = 0;
    nl_put_attr(linfo, &loff, 1 /* IFLA_INFO_KIND */, "veth", 5);
    nl_put_attr(linfo, &loff, 2 | 0x8000 /* IFLA_INFO_DATA */, idata, ioff);
    nl_put_attr(buf, &off, 18 | 0x8000 /* IFLA_LINKINFO */, linfo, loff);
    CHECK(nl_send_ack(nl, buf, off) == 0);
}

static void nl_set_link(int nl, int idx, const char *new_name, int up, int master_idx) {
    unsigned char buf[256];
    memset(buf, 0, sizeof(buf));
    unsigned short type = 16 /* RTM_NEWLINK */, flags = 0x0005 /* REQUEST|ACK */;
    memcpy(buf + 4, &type, 2);
    memcpy(buf + 6, &flags, 2);
    memcpy(buf + 20, &idx, 4);
    if (up) {
        unsigned int f = IFF_UP, ch = IFF_UP;
        memcpy(buf + 24, &f, 4);
        memcpy(buf + 28, &ch, 4);
    }
    size_t off = 32;
    if (new_name) nl_put_attr(buf, &off, 3 /* IFLA_IFNAME */, new_name, strlen(new_name) + 1);
    if (master_idx > 0) nl_put_attr(buf, &off, 10 /* IFLA_MASTER */, &master_idx, 4);
    CHECK(nl_send_ack(nl, buf, off) == 0);
}

static void nl_add_addr4(int nl, int idx, const char *ip, unsigned char prefix) {
    unsigned char buf[128];
    memset(buf, 0, sizeof(buf));
    unsigned short type = 20 /* RTM_NEWADDR */, flags = 0x0605;
    memcpy(buf + 4, &type, 2);
    memcpy(buf + 6, &flags, 2);
    buf[16] = AF_INET;
    buf[17] = prefix;
    memcpy(buf + 20, &idx, 4);
    size_t off = 24;
    struct in_addr a;
    CHECK(inet_pton(AF_INET, ip, &a) == 1);
    nl_put_attr(buf, &off, 2 /* IFA_LOCAL */, &a, 4);
    nl_put_attr(buf, &off, 1 /* IFA_ADDRESS */, &a, 4);
    CHECK(nl_send_ack(nl, buf, off) == 0);
}

static void nl_add_default_gw4(int nl, int oif, const char *gw) {
    unsigned char buf[128];
    memset(buf, 0, sizeof(buf));
    unsigned short type = 24 /* RTM_NEWROUTE */, flags = 0x0605;
    memcpy(buf + 4, &type, 2);
    memcpy(buf + 6, &flags, 2);
    buf[16] = AF_INET;
    buf[20] = 254; /* RT_TABLE_MAIN */
    buf[21] = 3;   /* RTPROT_BOOT */
    buf[22] = 0;   /* RT_SCOPE_UNIVERSE */
    buf[23] = 1;   /* RTN_UNICAST */
    size_t off = 28;
    struct in_addr g;
    CHECK(inet_pton(AF_INET, gw, &g) == 1);
    nl_put_attr(buf, &off, 5 /* RTA_GATEWAY */, &g, 4);
    nl_put_attr(buf, &off, 4 /* RTA_OIF */, &oif, 4);
    CHECK(nl_send_ack(nl, buf, off) == 0);
}

static void nl_del_link(int nl, int idx) {
    unsigned char buf[64];
    memset(buf, 0, sizeof(buf));
    unsigned short type = 17 /* RTM_DELLINK */, flags = 0x0005;
    memcpy(buf + 4, &type, 2);
    memcpy(buf + 6, &flags, 2);
    memcpy(buf + 20, &idx, 4);
    CHECK(nl_send_ack(nl, buf, 32) == 0);
}

static void test_virtual_networking(void) {
    /* 1. Writable /proc/sys/net/ipv4/ip_forward. */
    int sfd = open("/proc/sys/net/ipv4/ip_forward", O_RDWR);
    CHECK(sfd >= 0);
    CHECK(write(sfd, "1\n", 2) == 2);
    close(sfd);

    /* 2. Create bridge br0 = 10.99.0.1/24 in root netns. */
    int nl = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 0);
    CHECK(nl >= 0);
    nl_create_bridge(nl, "br0");
    int br_idx = nl_ifindex(nl, "br0");
    CHECK(br_idx > 1);
    nl_add_addr4(nl, br_idx, "10.99.0.1", 24);

    /* Pipes for synchronizing parent, container A, and container B. */
    int a_ready[2], a_go[2], a_listening[2];
    int b_ready[2], b_go[2];
    CHECK(pipe(a_ready) == 0 && pipe(a_go) == 0 && pipe(a_listening) == 0);
    CHECK(pipe(b_ready) == 0 && pipe(b_go) == 0);

    /* Container A: 10.99.0.2/24, TCP server on 0.0.0.0:18080, UDP server on 10.99.0.2:19090. */
    pid_t pid_a = fork();
    CHECK(pid_a >= 0);
    if (pid_a == 0) {
        close(nl);
        CHECK(unshare(CLONE_NEWNET) == 0);
        char c = 'R';
        CHECK(write(a_ready[1], &c, 1) == 1);
        CHECK(read(a_go[0], &c, 1) == 1);

        int cnl = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 0);
        CHECK(cnl >= 0);
        int eidx = nl_ifindex(cnl, "eth0");
        CHECK(eidx > 1);
        nl_set_link(cnl, eidx, NULL, 1, 0);
        nl_add_addr4(cnl, eidx, "10.99.0.2", 24);
        nl_add_default_gw4(cnl, eidx, "10.99.0.1");
        close(cnl);

        int tfd = socket(AF_INET, SOCK_STREAM, 0);
        CHECK(tfd >= 0);
        struct sockaddr_in sa = {0};
        sa.sin_family = AF_INET;
        sa.sin_port = htons(18080);
        sa.sin_addr.s_addr = INADDR_ANY;
        CHECK(bind(tfd, (struct sockaddr *)&sa, sizeof(sa)) == 0);
        CHECK(listen(tfd, 8) == 0);

        int ufd = socket(AF_INET, SOCK_DGRAM, 0);
        CHECK(ufd >= 0);
        struct sockaddr_in ua = {0};
        ua.sin_family = AF_INET;
        ua.sin_port = htons(19090);
        CHECK(inet_pton(AF_INET, "10.99.0.2", &ua.sin_addr) == 1);
        CHECK(bind(ufd, (struct sockaddr *)&ua, sizeof(ua)) == 0);

        CHECK(write(a_listening[1], "L", 1) == 1);

        /* Accept 2 TCP connections (one from B = 10.99.0.3, one from root = 10.99.0.1). */
        for (int i = 0; i < 2; i++) {
            struct sockaddr_in peer = {0};
            socklen_t plen = sizeof(peer);
            int cfd = accept(tfd, (struct sockaddr *)&peer, &plen);
            CHECK(cfd >= 0);
            char ipbuf[32];
            CHECK(inet_ntop(AF_INET, &peer.sin_addr, ipbuf, sizeof(ipbuf)) != NULL);
            CHECK(strcmp(ipbuf, "10.99.0.3") == 0 || strcmp(ipbuf, "10.99.0.1") == 0);
            char msg[32] = {0};
            ssize_t n = read(cfd, msg, sizeof(msg) - 1);
            CHECK(n > 0);
            CHECK(write(cfd, msg, (size_t)n) == n);
            close(cfd);
        }

        /* Receive 1 UDP datagram from B (10.99.0.3) and echo it back. */
        char ubuf[32] = {0};
        struct sockaddr_in upeer = {0};
        socklen_t uplen = sizeof(upeer);
        ssize_t un = recvfrom(ufd, ubuf, sizeof(ubuf) - 1, 0, (struct sockaddr *)&upeer, &uplen);
        CHECK(un == 4 && memcmp(ubuf, "ping", 4) == 0);
        char uip[32];
        CHECK(inet_ntop(AF_INET, &upeer.sin_addr, uip, sizeof(uip)) != NULL);
        CHECK(strcmp(uip, "10.99.0.3") == 0);
        CHECK(sendto(ufd, "pong", 4, 0, (struct sockaddr *)&upeer, uplen) == 4);

        close(tfd);
        close(ufd);
        _exit(0);
    }

    /* Container B: 10.99.0.3/24, also binds 0.0.0.0:18080 (isolated port space!),
     * then connects via TCP and UDP to Container A (10.99.0.2). */
    pid_t pid_b = fork();
    CHECK(pid_b >= 0);
    if (pid_b == 0) {
        close(nl);
        CHECK(unshare(CLONE_NEWNET) == 0);
        char c = 'R';
        CHECK(write(b_ready[1], &c, 1) == 1);
        CHECK(read(b_go[0], &c, 1) == 1);

        int cnl = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 0);
        CHECK(cnl >= 0);
        int eidx = nl_ifindex(cnl, "eth0");
        CHECK(eidx > 1);
        nl_set_link(cnl, eidx, NULL, 1, 0);
        nl_add_addr4(cnl, eidx, "10.99.0.3", 24);
        nl_add_default_gw4(cnl, eidx, "10.99.0.1");
        close(cnl);

        /* Verify isolated port space: B can bind 0.0.0.0:18080 while A already holds it! */
        int own = socket(AF_INET, SOCK_STREAM, 0);
        CHECK(own >= 0);
        struct sockaddr_in sa = {0};
        sa.sin_family = AF_INET;
        sa.sin_port = htons(18080);
        sa.sin_addr.s_addr = INADDR_ANY;
        CHECK(bind(own, (struct sockaddr *)&sa, sizeof(sa)) == 0);
        CHECK(listen(own, 4) == 0);

        /* TCP connect to A (10.99.0.2:18080). */
        int cfd = socket(AF_INET, SOCK_STREAM, 0);
        CHECK(cfd >= 0);
        struct sockaddr_in dst = {0};
        dst.sin_family = AF_INET;
        dst.sin_port = htons(18080);
        CHECK(inet_pton(AF_INET, "10.99.0.2", &dst.sin_addr) == 1);
        CHECK(connect(cfd, (struct sockaddr *)&dst, sizeof(dst)) == 0);
        struct sockaddr_in got_peer = {0};
        socklen_t gplen = sizeof(got_peer);
        CHECK(getpeername(cfd, (struct sockaddr *)&got_peer, &gplen) == 0);
        CHECK(got_peer.sin_addr.s_addr == dst.sin_addr.s_addr && got_peer.sin_port == dst.sin_port);
        CHECK(write(cfd, "fromB", 5) == 5);
        char reply[16] = {0};
        CHECK(read(cfd, reply, 5) == 5 && memcmp(reply, "fromB", 5) == 0);
        close(cfd);

        /* UDP round-trip to A (10.99.0.2:19090). */
        int ufd = socket(AF_INET, SOCK_DGRAM, 0);
        CHECK(ufd >= 0);
        struct sockaddr_in udst = {0};
        udst.sin_family = AF_INET;
        udst.sin_port = htons(19090);
        CHECK(inet_pton(AF_INET, "10.99.0.2", &udst.sin_addr) == 1);
        CHECK(sendto(ufd, "ping", 4, 0, (struct sockaddr *)&udst, sizeof(udst)) == 4);
        char urep[16] = {0};
        struct sockaddr_in ufrom = {0};
        socklen_t uflen = sizeof(ufrom);
        CHECK(recvfrom(ufd, urep, sizeof(urep), 0, (struct sockaddr *)&ufrom, &uflen) == 4);
        CHECK(memcmp(urep, "pong", 4) == 0);
        CHECK(ufrom.sin_addr.s_addr == udst.sin_addr.s_addr && ufrom.sin_port == udst.sin_port);
        close(ufd);
        close(own);
        _exit(0);
    }

    /* Parent: wait for A and B to unshare netns, then create & bridge veth pairs. */
    char c;
    CHECK(read(a_ready[0], &c, 1) == 1);
    CHECK(read(b_ready[0], &c, 1) == 1);

    nl_create_veth(nl, "vethA", "eth0", pid_a);
    int va_idx = nl_ifindex(nl, "vethA");
    CHECK(va_idx > 1);
    nl_set_link(nl, va_idx, NULL, 1, br_idx);

    nl_create_veth(nl, "vethB", "eth0", pid_b);
    int vb_idx = nl_ifindex(nl, "vethB");
    CHECK(vb_idx > 1);
    nl_set_link(nl, vb_idx, NULL, 1, br_idx);

    /* Release A first so it starts listening, then release B and also connect from root. */
    CHECK(write(a_go[1], "G", 1) == 1);
    CHECK(read(a_listening[0], &c, 1) == 1);
    CHECK(write(b_go[1], "G", 1) == 1);

    /* Root netns (host / docker-proxy) connects to Container A (10.99.0.2:18080). */
    int hfd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(hfd >= 0);
    struct sockaddr_in hdst = {0};
    hdst.sin_family = AF_INET;
    hdst.sin_port = htons(18080);
    CHECK(inet_pton(AF_INET, "10.99.0.2", &hdst.sin_addr) == 1);
    CHECK(connect(hfd, (struct sockaddr *)&hdst, sizeof(hdst)) == 0);
    CHECK(write(hfd, "fromH", 5) == 5);
    char hrep[16] = {0};
    CHECK(read(hfd, hrep, 5) == 5 && memcmp(hrep, "fromH", 5) == 0);
    close(hfd);

    int status = 0;
    CHECK(waitpid(pid_a, &status, 0) == pid_a && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(waitpid(pid_b, &status, 0) == pid_b && WIFEXITED(status) && WEXITSTATUS(status) == 0);

    /* Cleanup virtual links via RTM_DELLINK. */
    nl_del_link(nl, va_idx);
    nl_del_link(nl, vb_idx);
    nl_del_link(nl, br_idx);
    CHECK(nl_ifindex(nl, "br0") == -1);
    close(nl);
    close(a_ready[0]); close(a_ready[1]); close(a_go[0]); close(a_go[1]);
    close(a_listening[0]); close(a_listening[1]);
    close(b_ready[0]); close(b_ready[1]); close(b_go[0]); close(b_go[1]);
}

int main(void) {
    test_uts_and_setns();
    test_ipc_ns();
    test_net_ns();
    test_mnt_ns_and_ops();
    test_chroot_and_pivot_root();
    test_clone_newuts();
    test_user_ns();
    test_pid_ns();
    test_oci_runtime_primitives();
    test_overlay_mount();
    test_containerd_primitives();
    test_dockerd_primitives();
    test_virtual_networking();
    puts("namespace checks passed");
    return 0;
}
