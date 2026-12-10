#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/memfd.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #cond, errno); \
        _exit(1); \
    } \
} while (0)

static volatile int rt_vals[8];
static volatile int rt_count = 0;

static void rt_handler(int sig, siginfo_t *info, void *uctx) {
    (void)sig;
    (void)uctx;
    if (rt_count < 8) {
        rt_vals[rt_count++] = info->si_value.sival_int;
    }
}

static void test_timerfd(void) {
    int tfd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
    CHECK(tfd >= 0);

    uint64_t exp = 0;
    CHECK(read(tfd, &exp, sizeof(exp)) == -1 && errno == EAGAIN);

    struct itimerspec its = {
        .it_interval = { .tv_sec = 0, .tv_nsec = 20000000 }, /* 20ms */
        .it_value = { .tv_sec = 0, .tv_nsec = 20000000 },
    };
    struct itimerspec old = {0};
    CHECK(timerfd_settime(tfd, 0, &its, &old) == 0);
    CHECK(old.it_value.tv_sec == 0 && old.it_value.tv_nsec == 0);

    struct itimerspec cur = {0};
    CHECK(timerfd_gettime(tfd, &cur) == 0);
    CHECK(cur.it_interval.tv_nsec == 20000000);

    int ep = epoll_create1(EPOLL_CLOEXEC);
    CHECK(ep >= 0);
    struct epoll_event ev = { .events = EPOLLIN, .data.fd = tfd };
    CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, tfd, &ev) == 0);

    struct epoll_event out;
    int n = epoll_wait(ep, &out, 1, 2000);
    CHECK(n == 1 && out.data.fd == tfd && (out.events & EPOLLIN));

    CHECK(read(tfd, &exp, sizeof(exp)) == sizeof(exp));
    CHECK(exp >= 1);

    /* Wait for one more periodic tick. */
    n = epoll_wait(ep, &out, 1, 2000);
    CHECK(n == 1);
    CHECK(read(tfd, &exp, sizeof(exp)) == sizeof(exp));
    CHECK(exp >= 1);

    /* Disarm. */
    struct itimerspec zero = {0};
    CHECK(timerfd_settime(tfd, 0, &zero, &old) == 0);
    CHECK(old.it_interval.tv_nsec == 20000000);
    close(ep);
    close(tfd);
}

static void test_rt_sigqueue(void) {
    int sig = SIGRTMIN + 2;
    sigset_t set, oldset;
    sigemptyset(&set);
    sigaddset(&set, sig);
    CHECK(sigprocmask(SIG_BLOCK, &set, &oldset) == 0);

    struct sigaction sa = {0};
    sa.sa_sigaction = rt_handler;
    sa.sa_flags = SA_SIGINFO;
    CHECK(sigaction(sig, &sa, NULL) == 0);

    /* Queue 3 RT signals with distinct values while blocked. */
    union sigval v;
    v.sival_int = 11;
    CHECK(sigqueue(getpid(), sig, v) == 0);
    v.sival_int = 22;
    CHECK(sigqueue(getpid(), sig, v) == 0);
    v.sival_int = 33;
    CHECK(sigqueue(getpid(), sig, v) == 0);

    /* Unblock: all 3 should be delivered in FIFO order. */
    CHECK(sigprocmask(SIG_SETMASK, &oldset, NULL) == 0);
    CHECK(rt_count == 3);
    CHECK(rt_vals[0] == 11 && rt_vals[1] == 22 && rt_vals[2] == 33);

    /* Now test queued RT signals through signalfd. */
    CHECK(sigprocmask(SIG_BLOCK, &set, NULL) == 0);
    int sfd = signalfd(-1, &set, SFD_NONBLOCK | SFD_CLOEXEC);
    CHECK(sfd >= 0);

    v.sival_int = 101;
    CHECK(sigqueue(getpid(), sig, v) == 0);
    v.sival_int = 202;
    CHECK(sigqueue(getpid(), sig, v) == 0);

    struct signalfd_siginfo ssi[2];
    ssize_t r = read(sfd, ssi, sizeof(ssi));
    CHECK(r == (ssize_t)sizeof(ssi));
    CHECK((int)ssi[0].ssi_signo == sig && ssi[0].ssi_int == 101);
    CHECK((int)ssi[1].ssi_signo == sig && ssi[1].ssi_int == 202);
    close(sfd);
    CHECK(sigprocmask(SIG_SETMASK, &oldset, NULL) == 0);
}

static void test_memfd(void) {
    int fd = syscall(SYS_memfd_create, "nano-test", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    CHECK(fd >= 0);

    char linkpath[64], target[128];
    snprintf(linkpath, sizeof(linkpath), "/proc/self/fd/%d", fd);
    ssize_t len = readlink(linkpath, target, sizeof(target) - 1);
    CHECK(len > 0);
    target[len] = '\0';
    CHECK(strcmp(target, "/memfd:nano-test (deleted)") == 0);

    const char *msg = "hello memfd";
    CHECK(write(fd, msg, strlen(msg)) == (ssize_t)strlen(msg));
    CHECK(ftruncate(fd, 4096) == 0);

    char *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    CHECK(p != MAP_FAILED);
    CHECK(memcmp(p, msg, strlen(msg)) == 0);
    memcpy(p + 16, "mapped!", 7);

    char buf[8] = {0};
    CHECK(pread(fd, buf, 7, 16) == 7);
    CHECK(memcmp(buf, "mapped!", 7) == 0);
    CHECK(munmap(p, 4096) == 0);

    /* Seals */
    CHECK(fcntl(fd, F_GET_SEALS) == 0);
    CHECK(fcntl(fd, F_ADD_SEALS, F_SEAL_GROW | F_SEAL_SHRINK) == 0);
    CHECK(fcntl(fd, F_GET_SEALS) == (F_SEAL_GROW | F_SEAL_SHRINK));
    CHECK(ftruncate(fd, 8192) == -1 && errno == EPERM);
    CHECK(ftruncate(fd, 1024) == -1 && errno == EPERM);

    CHECK(fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_SEAL) == 0);
    CHECK(pwrite(fd, "x", 1, 0) == -1 && errno == EPERM);
    CHECK(fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE) == -1 && errno == EPERM);

    close(fd);
}

static void test_waitid_and_proc_zombie(void) {
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        _exit(37);
    }

    /* Wait with WNOWAIT so child stays a zombie for /proc check. */
    siginfo_t si = {0};
    CHECK(waitid(P_PID, pid, &si, WEXITED | WNOWAIT) == 0);
    CHECK(si.si_signo == SIGCHLD);
    CHECK(si.si_code == CLD_EXITED);
    CHECK(si.si_pid == pid);
    CHECK(si.si_status == 37);

    /* Zombie should appear in /proc/<pid>/stat with state 'Z'. */
    char statpath[64], statbuf[256];
    snprintf(statpath, sizeof(statpath), "/proc/%d/stat", pid);
    int sfd = open(statpath, O_RDONLY);
    CHECK(sfd >= 0);
    ssize_t n = read(sfd, statbuf, sizeof(statbuf) - 1);
    CHECK(n > 0);
    statbuf[n] = '\0';
    close(sfd);
    char *rparen = strrchr(statbuf, ')');
    CHECK(rparen != NULL && rparen[1] == ' ' && rparen[2] == 'Z');

    /* Now actually reap it with waitid. */
    memset(&si, 0, sizeof(si));
    CHECK(waitid(P_PID, pid, &si, WEXITED) == 0);
    CHECK(si.si_pid == pid && si.si_status == 37);

    /* Now waitid should fail with ECHILD. */
    CHECK(waitid(P_PID, pid, &si, WEXITED) == -1 && errno == ECHILD);
}

static void test_vfork(void) {
    volatile int *flag = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(flag != MAP_FAILED);
    *flag = 0;

    pid_t pid = vfork();
    CHECK(pid >= 0);
    if (pid == 0) {
        struct timespec ts = { .tv_sec = 0, .tv_nsec = 40000000 }; /* 40ms */
        nanosleep(&ts, NULL);
        *flag = 12345;
        _exit(0);
    }
    /* Parent must not have resumed until child exited. */
    CHECK(*flag == 12345);
    int st = 0;
    CHECK(waitpid(pid, &st, 0) == pid);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    munmap((void *)flag, 4096);
}

static void test_recvmmsg(void) {
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == 0);

    char *msgs[3] = { "one", "two!", "three" };
    struct iovec siov[3];
    struct mmsghdr smsg[3];
    memset(smsg, 0, sizeof(smsg));
    for (int i = 0; i < 3; i++) {
        siov[i].iov_base = msgs[i];
        siov[i].iov_len = strlen(msgs[i]);
        smsg[i].msg_hdr.msg_iov = &siov[i];
        smsg[i].msg_hdr.msg_iovlen = 1;
    }
    CHECK(sendmmsg(sv[0], smsg, 3, 0) == 3);
    CHECK(smsg[0].msg_len == 3 && smsg[1].msg_len == 4 && smsg[2].msg_len == 5);

    char rbuf[3][16];
    struct iovec riov[3];
    struct mmsghdr rmsg[3];
    memset(rmsg, 0, sizeof(rmsg));
    for (int i = 0; i < 3; i++) {
        riov[i].iov_base = rbuf[i];
        riov[i].iov_len = sizeof(rbuf[i]);
        rmsg[i].msg_hdr.msg_iov = &riov[i];
        rmsg[i].msg_hdr.msg_iovlen = 1;
    }
    int n = recvmmsg(sv[1], rmsg, 3, MSG_WAITFORONE, NULL);
    CHECK(n == 3);
    CHECK(rmsg[0].msg_len == 3 && memcmp(rbuf[0], "one", 3) == 0);
    CHECK(rmsg[1].msg_len == 4 && memcmp(rbuf[1], "two!", 4) == 0);
    CHECK(rmsg[2].msg_len == 5 && memcmp(rbuf[2], "three", 5) == 0);

    /* Timeout with no data returns 0. */
    struct timespec to = { .tv_sec = 0, .tv_nsec = 30000000 };
    n = recvmmsg(sv[1], rmsg, 1, 0, &to);
    CHECK(n == 0);

    close(sv[0]);
    close(sv[1]);
}

static void test_linkat_empty_and_deleted_fd(void) {
    int fd = open("/tmp/orig", O_CREAT | O_RDWR | O_TRUNC, 0644);
    CHECK(fd >= 0);
    CHECK(write(fd, "abc", 3) == 3);

    CHECK(linkat(fd, "", AT_FDCWD, "/tmp/hardlinked", AT_EMPTY_PATH) == 0);

    int fd2 = open("/tmp/hardlinked", O_RDONLY);
    CHECK(fd2 >= 0);
    char buf[4] = {0};
    CHECK(read(fd2, buf, 3) == 3 && memcmp(buf, "abc", 3) == 0);
    close(fd2);

    /* Unlink both names and check /proc/self/fd/<fd> shows " (deleted)". */
    CHECK(unlink("/tmp/orig") == 0);
    CHECK(unlink("/tmp/hardlinked") == 0);

    char linkpath[64], target[128];
    snprintf(linkpath, sizeof(linkpath), "/proc/self/fd/%d", fd);
    ssize_t len = readlink(linkpath, target, sizeof(target) - 1);
    CHECK(len > 0);
    target[len] = '\0';
    CHECK(strcmp(target, "/tmp/orig (deleted)") == 0);

    close(fd);
}

int main(void) {
    test_timerfd();
    test_rt_sigqueue();
    test_memfd();
    test_waitid_and_proc_zombie();
    test_vfork();
    test_recvmmsg();
    test_linkat_empty_and_deleted_fd();
    puts("syscall checks passed");
    return 0;
}
