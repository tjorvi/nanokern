#define _GNU_SOURCE
#include <arpa/inet.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/membarrier.h>
#include <linux/memfd.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/seccomp.h>
#include <mqueue.h>
#include <net/if.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/msg.h>
#include <sys/prctl.h>
#include <sys/sem.h>
#include <sys/shm.h>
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

static void test_capset_and_membarrier(void) {
    struct __user_cap_header_struct hdr = { .version = _LINUX_CAPABILITY_VERSION_3, .pid = 0 };
    struct __user_cap_data_struct data[2];
    memset(data, 0, sizeof(data));
    CHECK(syscall(SYS_capget, &hdr, data) == 0);
    CHECK(data[0].effective != 0 && data[0].permitted != 0);

    /* Drop bit 0 from effective caps, verify capget reflects it. */
    data[0].effective &= ~1u;
    CHECK(syscall(SYS_capset, &hdr, data) == 0);
    struct __user_cap_data_struct check[2];
    memset(check, 0, sizeof(check));
    CHECK(syscall(SYS_capget, &hdr, check) == 0);
    CHECK((check[0].effective & 1u) == 0);

    /* Effective bit not in permitted must fail with EPERM. */
    data[0].permitted &= ~2u;
    data[0].effective |= 2u;
    CHECK(syscall(SYS_capset, &hdr, data) == -1 && errno == EPERM);

    /* membarrier query and commands. */
    int mask = syscall(SYS_membarrier, MEMBARRIER_CMD_QUERY, 0, 0);
    CHECK(mask > 0);
    CHECK((mask & MEMBARRIER_CMD_PRIVATE_EXPEDITED) != 0);
    CHECK(syscall(SYS_membarrier, MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED, 0, 0) == 0);
    CHECK(syscall(SYS_membarrier, MEMBARRIER_CMD_PRIVATE_EXPEDITED, 0, 0) == 0);
    CHECK(syscall(SYS_membarrier, 0x123456, 0, 0) == -1 && errno == EINVAL);
}

static void test_stack_guard_gap(void) {
    /* Trampoline is at (1<<47) - (8<<20) - 16384; 1 MiB below it must be reserved. */
    uintptr_t tramp = (1ULL << 47) - (8ULL << 20) - 16384ULL;
    void *bad = mmap((void *)(tramp - 65536ULL), 16384, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    CHECK(bad == MAP_FAILED && errno == ENOMEM);
}

static volatile sig_atomic_t pdeath_got = 0;
static void pdeath_handler(int sig) { (void)sig; pdeath_got = 1; }

struct pdeath_ctx {
    int pipe_ready[2];
    pid_t child;
};

static void *pdeath_spawner(void *arg) {
    struct pdeath_ctx *ctx = arg;
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        close(ctx->pipe_ready[0]);
        struct sigaction sa = {0};
        sa.sa_handler = pdeath_handler;
        CHECK(sigaction(SIGUSR1, &sa, NULL) == 0);
        CHECK(prctl(PR_SET_PDEATHSIG, SIGUSR1, 0, 0, 0) == 0);
        char c = 'R';
        CHECK(write(ctx->pipe_ready[1], &c, 1) == 1);
        close(ctx->pipe_ready[1]);
        for (int i = 0; i < 100 && !pdeath_got; i++) {
            struct timespec ts = { .tv_sec = 0, .tv_nsec = 10000000 };
            nanosleep(&ts, NULL);
        }
        _exit(pdeath_got ? 44 : 99);
    }
    ctx->child = pid;
    char c = 0;
    CHECK(read(ctx->pipe_ready[0], &c, 1) == 1 && c == 'R');
    /* Now this parent thread exits while the main thread stays alive! */
    return NULL;
}

static void test_pdeathsig_parent_thread(void) {
    struct pdeath_ctx ctx = { .child = -1 };
    CHECK(pipe(ctx.pipe_ready) == 0);
    pthread_t th;
    CHECK(pthread_create(&th, NULL, pdeath_spawner, &ctx) == 0);
    CHECK(pthread_join(th, NULL) == 0);
    close(ctx.pipe_ready[0]);
    close(ctx.pipe_ready[1]);

    int st = 0;
    CHECK(waitpid(ctx.child, &st, 0) == ctx.child);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 44);
}

static void *exec_from_thread_fn(void *arg) {
    const char *self = arg;
    char *argv[] = { (char *)self, "--exec-child", NULL };
    char *envp[] = { NULL };
    execve(self, argv, envp);
    _exit(98);
}

static void test_exec_from_non_leader(const char *self) {
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        pthread_t th;
        CHECK(pthread_create(&th, NULL, exec_from_thread_fn, (void *)self) == 0);
        /* Leader sleeps; non-leader calls execve and takes over leader's PID. */
        struct timespec ts = { .tv_sec = 5, .tv_nsec = 0 };
        nanosleep(&ts, NULL);
        _exit(97);
    }
    int st = 0;
    CHECK(waitpid(pid, &st, 0) == pid);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 55);
}

static void test_proc_auxv_and_oom(void) {
    int fd = open("/proc/self/auxv", O_RDONLY);
    CHECK(fd >= 0);
    uint64_t aux[64];
    ssize_t n = read(fd, aux, sizeof(aux));
    close(fd);
    CHECK(n > 0 && (n % 16) == 0);
    int saw_pagesz = 0;
    for (ssize_t i = 0; i < n / 8; i += 2) {
        if (aux[i] == AT_PAGESZ && aux[i + 1] == 16384) saw_pagesz = 1;
        if (aux[i] == AT_NULL) break;
    }
    CHECK(saw_pagesz);

    /* /proc/self/oom_score_adj read/write */
    int ofd = open("/proc/self/oom_score_adj", O_RDWR);
    CHECK(ofd >= 0);
    char buf[32] = {0};
    ssize_t r = read(ofd, buf, sizeof(buf) - 1);
    CHECK(r > 0 && strcmp(buf, "0\n") == 0);
    CHECK(write(ofd, "-500\n", 5) == 5);
    CHECK(lseek(ofd, 0, SEEK_SET) == 0);
    memset(buf, 0, sizeof(buf));
    r = read(ofd, buf, sizeof(buf) - 1);
    CHECK(r > 0 && strcmp(buf, "-500\n") == 0);
    CHECK(write(ofd, "9999\n", 5) == -1 && errno == EINVAL);
    close(ofd);
}

static void test_pidfd(void) {
    int pfd[2];
    CHECK(pipe(pfd) == 0);
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        close(pfd[0]);
        /* Wait to be killed by pidfd_send_signal(SIGUSR2). */
        for (;;) {
            struct timespec ts = { .tv_sec = 1, .tv_nsec = 0 };
            nanosleep(&ts, NULL);
        }
    }
    close(pfd[1]);
    int pidfd = syscall(SYS_pidfd_open, pid, 0);
    CHECK(pidfd >= 0);

    /* Duplicate child's write-end fd via pidfd_getfd and verify it works. */
    int dupfd = syscall(SYS_pidfd_getfd, pidfd, pfd[1], 0);
    CHECK(dupfd >= 0);
    CHECK(write(dupfd, "Z", 1) == 1);
    char ch = 0;
    CHECK(read(pfd[0], &ch, 1) == 1 && ch == 'Z');
    close(dupfd);
    close(pfd[0]);

    /* Poll pidfd before exit -> not ready. */
    struct pollfd pf = { .fd = pidfd, .events = POLLIN };
    CHECK(poll(&pf, 1, 0) == 0);

    /* Kill child via pidfd_send_signal, then poll pidfd -> ready! */
    CHECK(syscall(SYS_pidfd_send_signal, pidfd, SIGKILL, NULL, 0) == 0);
    CHECK(poll(&pf, 1, 2000) == 1 && (pf.revents & POLLIN));

    /* Reap child via waitid(P_PIDFD, ...). */
    siginfo_t si = {0};
    CHECK(waitid(P_PIDFD, pidfd, &si, WEXITED) == 0);
    CHECK(si.si_pid == pid && si.si_code == CLD_KILLED && si.si_status == SIGKILL);
    close(pidfd);
}

static void *delayed_pipe_writer(void *arg) {
    int wfd = *(int *)arg;
    struct timespec ts = { .tv_sec = 0, .tv_nsec = 30000000 }; /* 30ms */
    nanosleep(&ts, NULL);
    CHECK(write(wfd, "!", 1) == 1);
    return NULL;
}

static void test_nested_epoll(void) {
    int pfd[2];
    CHECK(pipe(pfd) == 0);
    int inner = epoll_create1(EPOLL_CLOEXEC);
    int outer = epoll_create1(EPOLL_CLOEXEC);
    CHECK(inner >= 0 && outer >= 0);

    struct epoll_event ev = { .events = EPOLLIN, .data.fd = pfd[0] };
    CHECK(epoll_ctl(inner, EPOLL_CTL_ADD, pfd[0], &ev) == 0);
    struct epoll_event ev2 = { .events = EPOLLIN, .data.fd = inner };
    CHECK(epoll_ctl(outer, EPOLL_CTL_ADD, inner, &ev2) == 0);

    pthread_t th;
    CHECK(pthread_create(&th, NULL, delayed_pipe_writer, &pfd[1]) == 0);

    struct epoll_event out;
    int n = epoll_wait(outer, &out, 1, 2000);
    CHECK(n == 1 && out.data.fd == inner && (out.events & EPOLLIN));

    CHECK(pthread_join(th, NULL) == 0);
    char b = 0;
    CHECK(read(pfd[0], &b, 1) == 1 && b == '!');

    /* Also test poll() waiting on an epoll fd. */
    CHECK(pthread_create(&th, NULL, delayed_pipe_writer, &pfd[1]) == 0);
    struct pollfd pf = { .fd = inner, .events = POLLIN };
    CHECK(poll(&pf, 1, 2000) == 1 && (pf.revents & POLLIN));
    CHECK(pthread_join(th, NULL) == 0);
    CHECK(read(pfd[0], &b, 1) == 1 && b == '!');

    close(outer);
    close(inner);
    close(pfd[0]);
    close(pfd[1]);
}

static void test_shmctl_info_and_proc_locks_maps(void) {
    int shmid = shmget(IPC_PRIVATE, 16384, IPC_CREAT | 0600);
    CHECK(shmid >= 0);

    struct shminfo sinfo;
    memset(&sinfo, 0, sizeof(sinfo));
    int maxid = shmctl(0, IPC_INFO, (struct shmid_ds *)&sinfo);
    CHECK(maxid >= shmid && sinfo.shmmax > 0);

    struct shm_info info;
    memset(&info, 0, sizeof(info));
    CHECK(shmctl(0, SHM_INFO, (struct shmid_ds *)&info) >= shmid);
    CHECK(info.used_ids >= 1 && info.shm_tot >= 1);

    struct shmid_ds ds;
    memset(&ds, 0, sizeof(ds));
    CHECK(shmctl(shmid, SHM_STAT, &ds) == shmid);
    CHECK(ds.shm_segsz == 16384);
    CHECK(shmctl(shmid, IPC_RMID, NULL) == 0);

    /* /proc/locks */
    int lfd = open("/tmp/lockfile", O_CREAT | O_RDWR | O_TRUNC, 0644);
    CHECK(lfd >= 0);
    CHECK(flock(lfd, LOCK_EX) == 0);
    int plfd = open("/proc/locks", O_RDONLY);
    CHECK(plfd >= 0);
    char lbuf[512] = {0};
    ssize_t ln = read(plfd, lbuf, sizeof(lbuf) - 1);
    close(plfd);
    CHECK(ln > 0 && strstr(lbuf, "FLOCK") != NULL && strstr(lbuf, "WRITE") != NULL);
    close(lfd);
    unlink("/tmp/lockfile");

    /* /proc/self/maps file offset and inode */
    int mfd = open("/tmp/mapfile", O_CREAT | O_RDWR | O_TRUNC, 0644);
    CHECK(mfd >= 0);
    CHECK(ftruncate(mfd, 32768) == 0);
    struct stat mst;
    CHECK(fstat(mfd, &mst) == 0);
    void *mp = mmap(NULL, 16384, PROT_READ, MAP_PRIVATE, mfd, 16384);
    CHECK(mp != MAP_FAILED);
    int pmfd = open("/proc/self/maps", O_RDONLY);
    CHECK(pmfd >= 0);
    char mbuf[4096] = {0};
    ssize_t mn = read(pmfd, mbuf, sizeof(mbuf) - 1);
    close(pmfd);
    CHECK(mn > 0);
    char needle[128];
    snprintf(needle, sizeof(needle), "00004000 ");
    CHECK(strstr(mbuf, needle) != NULL);
    snprintf(needle, sizeof(needle), " %llu ", (unsigned long long)mst.st_ino);
    CHECK(strstr(mbuf, needle) != NULL);
    munmap(mp, 16384);
    close(mfd);
    unlink("/tmp/mapfile");
}

static void test_sysv_sem_and_msg(void) {
    /* System V semaphore: SETVAL, SEM_UNDO across fork, semtimedop timeout. */
    int semid = semget(IPC_PRIVATE, 2, IPC_CREAT | 0600);
    CHECK(semid >= 0);
    CHECK(semctl(semid, 0, SETVAL, 1) == 0);
    CHECK(semctl(semid, 1, SETVAL, 0) == 0);
    CHECK(semctl(semid, 0, GETVAL) == 1);

    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        /* Acquire sem 0 with SEM_UNDO, signal sem 1, then sleep 30ms and exit so SEM_UNDO releases sem 0. */
        struct sembuf ops[2] = {
            { .sem_num = 0, .sem_op = -1, .sem_flg = SEM_UNDO },
            { .sem_num = 1, .sem_op = 1, .sem_flg = 0 },
        };
        CHECK(semop(semid, ops, 2) == 0);
        struct timespec ts = { .tv_sec = 0, .tv_nsec = 30000000 };
        nanosleep(&ts, NULL);
        _exit(0);
    }
    /* Wait for child to acquire sem 0 (signaled via sem 1). */
    struct sembuf wait_child = { .sem_num = 1, .sem_op = -1, .sem_flg = 0 };
    CHECK(semop(semid, &wait_child, 1) == 0);
    /* Re-acquire sem 0: blocks until child exits and SEM_UNDO restores sem 0! */
    struct sembuf acquire = { .sem_num = 0, .sem_op = -1, .sem_flg = 0 };
    struct timespec to = { .tv_sec = 2, .tv_nsec = 0 };
    CHECK(semtimedop(semid, &acquire, 1, &to) == 0);
    int st = 0;
    CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    CHECK(semctl(semid, 0, IPC_RMID) == 0);

    /* System V message queue: msgsnd, msgrcv by type, IPC_STAT, IPC_RMID. */
    int msqid = msgget(IPC_PRIVATE, IPC_CREAT | 0600);
    CHECK(msqid >= 0);
    struct { long mtype; char text[16]; } m1 = { 2, "second" }, m2 = { 1, "first" }, rx = {0};
    CHECK(msgsnd(msqid, &m1, 6, 0) == 0);
    CHECK(msgsnd(msqid, &m2, 5, 0) == 0);

    struct msqid_ds mds;
    memset(&mds, 0, sizeof(mds));
    CHECK(msgctl(msqid, IPC_STAT, &mds) == 0 && mds.msg_qnum == 2);

    /* Receive type 1 first (out of FIFO order), then type 2. */
    CHECK(msgrcv(msqid, &rx, sizeof(rx.text), 1, 0) == 5);
    CHECK(rx.mtype == 1 && memcmp(rx.text, "first", 5) == 0);
    CHECK(msgrcv(msqid, &rx, sizeof(rx.text), 0, 0) == 6);
    CHECK(rx.mtype == 2 && memcmp(rx.text, "second", 6) == 0);
    CHECK(msgrcv(msqid, &rx, sizeof(rx.text), 0, IPC_NOWAIT) == -1 && errno == ENOMSG);
    CHECK(msgctl(msqid, IPC_RMID, NULL) == 0);
}

static void test_scm_credentials_and_siocgif(void) {
    /* SCM_CREDENTIALS over AF_UNIX with SO_PASSCRED. */
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == 0);
    int on = 1;
    CHECK(setsockopt(sv[1], SOL_SOCKET, SO_PASSCRED, &on, sizeof(on)) == 0);

    char msg_out[4] = "hey";
    struct iovec siov = { .iov_base = msg_out, .iov_len = 3 };
    struct msghdr smsg = {0};
    smsg.msg_iov = &siov;
    smsg.msg_iovlen = 1;
    CHECK(sendmsg(sv[0], &smsg, 0) == 3);

    char msg_in[8] = {0};
    char cbuf[CMSG_SPACE(sizeof(struct ucred))];
    memset(cbuf, 0, sizeof(cbuf));
    struct iovec riov = { .iov_base = msg_in, .iov_len = sizeof(msg_in) };
    struct msghdr rmsg = {0};
    rmsg.msg_iov = &riov;
    rmsg.msg_iovlen = 1;
    rmsg.msg_control = cbuf;
    rmsg.msg_controllen = sizeof(cbuf);
    CHECK(recvmsg(sv[1], &rmsg, 0) == 3 && memcmp(msg_in, "hey", 3) == 0);
    struct cmsghdr *cm = CMSG_FIRSTHDR(&rmsg);
    CHECK(cm != NULL && cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_CREDENTIALS);
    struct ucred uc;
    memcpy(&uc, CMSG_DATA(cm), sizeof(uc));
    CHECK(uc.pid == getpid() && uc.uid == geteuid() && uc.gid == getegid());
    close(sv[0]);
    close(sv[1]);

    /* SIOCGIF* socket ioctls on loopback interface lo. */
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(s >= 0);
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strcpy(ifr.ifr_name, "lo");
    CHECK(ioctl(s, SIOCGIFINDEX, &ifr) == 0 && ifr.ifr_ifindex == 1);
    CHECK(ioctl(s, SIOCGIFMTU, &ifr) == 0 && ifr.ifr_mtu == 65536);
    CHECK(ioctl(s, SIOCGIFFLAGS, &ifr) == 0 && (ifr.ifr_flags & IFF_LOOPBACK));
    CHECK(ioctl(s, SIOCGIFADDR, &ifr) == 0);
    struct sockaddr_in *sin = (struct sockaddr_in *)&ifr.ifr_addr;
    CHECK(sin->sin_family == AF_INET && sin->sin_addr.s_addr == htonl(INADDR_LOOPBACK));

    struct ifreq list[16];
    struct ifconf ifc = { .ifc_len = sizeof(list), .ifc_buf = (char *)list };
    CHECK(ioctl(s, SIOCGIFCONF, &ifc) == 0 && ifc.ifc_len >= (int)sizeof(struct ifreq));
    close(s);
}

static void test_proc_net_rtm_route_and_mqueue(void) {
    /* /proc/net/dev and /proc/net/route */
    int dfd = open("/proc/net/dev", O_RDONLY);
    CHECK(dfd >= 0);
    char buf[1024] = {0};
    ssize_t n = read(dfd, buf, sizeof(buf) - 1);
    close(dfd);
    CHECK(n > 0 && strstr(buf, "lo:") != NULL);

    int rfd = open("/proc/net/route", O_RDONLY);
    CHECK(rfd >= 0);
    memset(buf, 0, sizeof(buf));
    n = read(rfd, buf, sizeof(buf) - 1);
    close(rfd);
    CHECK(n > 0 && strstr(buf, "lo\t") != NULL);

    /* AF_NETLINK RTM_GETROUTE */
    int nl = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_ROUTE);
    CHECK(nl >= 0);
    struct {
        struct nlmsghdr hdr;
        struct rtmsg rt;
    } req;
    memset(&req, 0, sizeof(req));
    req.hdr.nlmsg_len = sizeof(req);
    req.hdr.nlmsg_type = RTM_GETROUTE;
    req.hdr.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    req.hdr.nlmsg_seq = 1;
    req.rt.rtm_family = AF_INET;
    CHECK(send(nl, &req, sizeof(req), 0) == (ssize_t)sizeof(req));
    char nlbuf[4096];
    ssize_t nl_len = recv(nl, nlbuf, sizeof(nlbuf), 0);
    CHECK(nl_len >= (ssize_t)sizeof(struct nlmsghdr));
    struct nlmsghdr *nh = (struct nlmsghdr *)nlbuf;
    CHECK(nh->nlmsg_type == RTM_NEWROUTE);
    close(nl);

    /* POSIX message queue: priority ordering, poll(), mq_getattr, mq_unlink. */
    struct mq_attr attr = { .mq_flags = 0, .mq_maxmsg = 4, .mq_msgsize = 64 };
    mqd_t mq = mq_open("/nano_mq", O_CREAT | O_EXCL | O_RDWR, 0600, &attr);
    CHECK(mq != (mqd_t)-1);
    CHECK(mq_send(mq, "low", 3, 1) == 0);
    CHECK(mq_send(mq, "high", 4, 10) == 0);

    struct mq_attr got = {0};
    CHECK(mq_getattr(mq, &got) == 0 && got.mq_curmsgs == 2 && got.mq_msgsize == 64);

    struct pollfd pf = { .fd = (int)mq, .events = POLLIN };
    CHECK(poll(&pf, 1, 0) == 1 && (pf.revents & POLLIN));

    char mbuf[64] = {0};
    unsigned prio = 0;
    CHECK(mq_receive(mq, mbuf, sizeof(mbuf), &prio) == 4 && prio == 10 && memcmp(mbuf, "high", 4) == 0);
    CHECK(mq_receive(mq, mbuf, sizeof(mbuf), &prio) == 3 && prio == 1 && memcmp(mbuf, "low", 3) == 0);
    CHECK(mq_close(mq) == 0);
    CHECK(mq_unlink("/nano_mq") == 0);
}

static volatile int seccomp_trap_nr = 0;
static void seccomp_sigsys_handler(int sig, siginfo_t *info, void *uctx) {
    (void)sig;
    (void)uctx;
    seccomp_trap_nr = info->si_syscall;
}

static void test_seccomp(void) {
    /* SECCOMP_GET_ACTION_AVAIL */
    uint32_t act = SECCOMP_RET_ERRNO;
    CHECK(syscall(SYS_seccomp, SECCOMP_GET_ACTION_AVAIL, 0, &act) == 0);
    CHECK(prctl(PR_GET_SECCOMP, 0, 0, 0, 0) == SECCOMP_MODE_DISABLED);

    /* Fork child to test ERRNO + TRAP filters without restricting parent. */
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        CHECK(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0);
        struct sigaction sa = {0};
        sa.sa_sigaction = seccomp_sigsys_handler;
        sa.sa_flags = SA_SIGINFO;
        CHECK(sigaction(SIGSYS, &sa, NULL) == 0);

        /* Filter: verify arch == AUDIT_ARCH_AARCH64, return EPERM on getuid,
         * TRAP on getgid, ALLOW everything else. */
        struct sock_filter filter[] = {
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)__builtin_offsetof(struct seccomp_data, arch)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 1, 0),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)__builtin_offsetof(struct seccomp_data, nr)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getuid, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getpid, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EACCES),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_nanosleep, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EACCES),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_exit, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EACCES),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getgid, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        };
        struct sock_fprog prog = { .len = (unsigned short)(sizeof(filter) / sizeof(filter[0])), .filter = filter };
        CHECK(syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog) == 0);
        CHECK(prctl(PR_GET_SECCOMP, 0, 0, 0, 0) == SECCOMP_MODE_FILTER);

        /* getuid should fail with EPERM */
        CHECK(syscall(SYS_getuid) == -1 && errno == EPERM);
        /* A denial precedes both EL0 dispatch and lifecycle actions. */
        CHECK(syscall(SYS_getpid) == -1 && errno == EACCES);
        CHECK(syscall(SYS_nanosleep, &(struct timespec){0, 0}, NULL) == -1 && errno == EACCES);
        CHECK(syscall(SYS_exit, 77) == -1 && errno == EACCES);
        /* getgid should trigger SIGSYS handler with si_syscall == SYS_getgid */
        syscall(SYS_getgid);
        CHECK(seccomp_trap_nr == SYS_getgid);
        _exit(66);
    }
    int st = 0;
    CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 66);

    /* Fork child to test SECCOMP_RET_KILL_PROCESS via prctl(PR_SET_SECCOMP). */
    pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        CHECK(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0);
        struct sock_filter kill_filter[] = {
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)__builtin_offsetof(struct seccomp_data, nr)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getuid, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        };
        struct sock_fprog prog = { .len = 4, .filter = kill_filter };
        CHECK(prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog, 0, 0) == 0);
        syscall(SYS_getuid);
        _exit(0);
    }
    CHECK(waitpid(pid, &st, 0) == pid && WIFSIGNALED(st) && WTERMSIG(st) == SIGSYS);
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "--exec-child") == 0) {
        CHECK(getpid() == (pid_t)syscall(SYS_gettid));
        _exit(55);
    }
    test_timerfd();
    test_rt_sigqueue();
    test_memfd();
    test_waitid_and_proc_zombie();
    test_vfork();
    test_recvmmsg();
    test_linkat_empty_and_deleted_fd();
    test_capset_and_membarrier();
    test_stack_guard_gap();
    test_pdeathsig_parent_thread();
    test_exec_from_non_leader("/proc/self/exe");
    test_proc_auxv_and_oom();
    test_pidfd();
    test_nested_epoll();
    test_shmctl_info_and_proc_locks_maps();
    test_sysv_sem_and_msg();
    test_scm_credentials_and_siocgif();
    test_proc_net_rtm_route_and_mqueue();
    test_seccomp();
    puts("syscall checks passed");
    return 0;
}
