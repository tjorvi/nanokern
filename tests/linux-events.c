// Event-loop calls under musl: eventfd, epoll (level, edge, one-shot,
// nested, interrupted, and woken from another thread), AF_UNIX socketpair,
// the generic file ioctls, capget, and clock_getres.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(condition) do { if (!(condition)) return __LINE__; } while (0)

static int link_is(int fd, const char *prefix) {
    char path[64], target[64] = {0};
    snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
    if (readlink(path, target, sizeof target - 1) < 0) return 0;
    return strncmp(target, prefix, strlen(prefix)) == 0;
}

static double now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

static void pause_ms(int ms) {
    struct timespec ts = {0, ms * 1000000L};
    nanosleep(&ts, 0);
}

// Writes after a pause, so the main thread is already waiting.
struct later { int fd; const void *data; size_t size; int signal; pid_t tid; };

static void *write_later(void *arg) {
    struct later *l = arg;
    pause_ms(30);
    if (l->signal) syscall(SYS_tgkill, getpid(), l->tid, l->signal);
    else if (write(l->fd, l->data, l->size) < 0) return (void *)1;
    return 0;
}

static int eventfds(void) {
    uint64_t value;
    int fd = eventfd(3, EFD_NONBLOCK | EFD_CLOEXEC);
    CHECK(fd >= 0);
    CHECK(fcntl(fd, F_GETFD) == FD_CLOEXEC);
    CHECK(fcntl(fd, F_GETFL) & O_NONBLOCK);
    CHECK(link_is(fd, "anon_inode:[eventfd]"));
    struct stat st;
    CHECK(fstat(fd, &st) == 0 && (st.st_mode & 07777) == 0600);
    CHECK(lseek(fd, 0, SEEK_SET) < 0 && errno == ESPIPE);
    CHECK(read(fd, &value, 8) == 8 && value == 3);
    CHECK(read(fd, &value, 8) < 0 && errno == EAGAIN);
    value = 5;
    CHECK(write(fd, &value, 8) == 8);
    value = 2;
    CHECK(write(fd, &value, 8) == 8);
    CHECK(read(fd, &value, 4) < 0 && errno == EINVAL);
    CHECK(read(fd, &value, 8) == 8 && value == 7);
    value = UINT64_MAX;
    CHECK(write(fd, &value, 8) < 0 && errno == EINVAL);
    value = UINT64_MAX - 1;
    CHECK(write(fd, &value, 8) == 8);
    struct pollfd p = {fd, POLLIN | POLLOUT, 0};
    CHECK(poll(&p, 1, 0) == 1 && p.revents == POLLIN);
    value = 1;
    CHECK(write(fd, &value, 8) < 0 && errno == EAGAIN);
    CHECK(read(fd, &value, 8) == 8 && value == UINT64_MAX - 1);
    CHECK(poll(&p, 1, 0) == 1 && p.revents == POLLOUT);
    close(fd);

    fd = eventfd(2, EFD_SEMAPHORE | EFD_NONBLOCK);
    CHECK(read(fd, &value, 8) == 8 && value == 1);
    CHECK(read(fd, &value, 8) == 8 && value == 1);
    CHECK(read(fd, &value, 8) < 0 && errno == EAGAIN);
    close(fd);

    // A blocking read waits for another thread's write.
    fd = eventfd(0, 0);
    uint64_t nine = 9;
    struct later l = {fd, &nine, 8, 0};
    pthread_t thread;
    pthread_create(&thread, 0, write_later, &l);
    CHECK(read(fd, &value, 8) == 8 && value == 9);
    pthread_join(thread, 0);
    // poll blocks on it too.
    p = (struct pollfd){fd, POLLIN, 0};
    pthread_create(&thread, 0, write_later, &l);
    CHECK(poll(&p, 1, 2000) == 1 && p.revents == POLLIN);
    pthread_join(thread, 0);
    close(fd);
    CHECK(eventfd(0, 0x10) < 0 && errno == EINVAL);
    return 0;
}

static volatile sig_atomic_t usr1;
static void on_usr1(int sig) { usr1++; (void)sig; }

static int epolls(void) {
    struct epoll_event event, out[4];
    int ep = epoll_create1(EPOLL_CLOEXEC);
    CHECK(ep >= 0);
    CHECK(fcntl(ep, F_GETFD) == FD_CLOEXEC);
    CHECK(link_is(ep, "anon_inode:[eventpoll]"));
    CHECK(epoll_create1(1) < 0 && errno == EINVAL);
    int pipes[2];
    CHECK(pipe(pipes) == 0);

    // Level-triggered: reported while readable.
    event = (struct epoll_event){EPOLLIN, {.u64 = 7}};
    CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, pipes[0], &event) == 0);
    CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, pipes[0], &event) < 0 && errno == EEXIST);
    CHECK(epoll_ctl(ep, EPOLL_CTL_MOD, pipes[1], &event) < 0 && errno == ENOENT);
    CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, ep, &event) < 0 && errno == EINVAL);
    CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, 99, &event) < 0 && errno == EBADF);
    CHECK(epoll_ctl(pipes[0], EPOLL_CTL_ADD, pipes[1], &event) < 0 && errno == EINVAL);
    int file = open("events-file", O_CREAT | O_RDWR, 0644);
    CHECK(file >= 0);
    CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, file, &event) < 0 && errno == EPERM);
    close(file);
    unlink("events-file");
    CHECK(epoll_wait(ep, out, 4, 0) == 0);
    CHECK(epoll_wait(ep, out, 0, 0) < 0 && errno == EINVAL);
    CHECK(write(pipes[1], "ab", 2) == 2);
    CHECK(epoll_wait(ep, out, 4, 0) == 1 && out[0].events == EPOLLIN && out[0].data.u64 == 7);
    CHECK(epoll_wait(ep, out, 4, 0) == 1);
    char buffer[16];
    CHECK(read(pipes[0], buffer, sizeof buffer) == 2);
    CHECK(epoll_wait(ep, out, 4, 0) == 0);

    // A timeout passes.
    double start = now();
    CHECK(epoll_wait(ep, out, 4, 50) == 0);
    CHECK(now() - start >= 0.045);

    // Another thread's write ends a blocking wait.
    struct later l = {pipes[1], "x", 1, 0};
    pthread_t thread;
    pthread_create(&thread, 0, write_later, &l);
    CHECK(epoll_wait(ep, out, 4, -1) == 1 && out[0].data.u64 == 7);
    pthread_join(thread, 0);
    CHECK(read(pipes[0], buffer, sizeof buffer) == 1);

    // Edge-triggered: once per edge, again after EAGAIN.
    fcntl(pipes[0], F_SETFL, O_NONBLOCK);
    event = (struct epoll_event){EPOLLIN | EPOLLET, {.u64 = 8}};
    CHECK(epoll_ctl(ep, EPOLL_CTL_MOD, pipes[0], &event) == 0);
    CHECK(write(pipes[1], "y", 1) == 1);
    CHECK(epoll_wait(ep, out, 4, 0) == 1 && out[0].data.u64 == 8);
    CHECK(epoll_wait(ep, out, 4, 0) == 0);
    CHECK(read(pipes[0], buffer, sizeof buffer) == 1);
    CHECK(read(pipes[0], buffer, sizeof buffer) < 0 && errno == EAGAIN);
    CHECK(epoll_wait(ep, out, 4, 0) == 0);
    pthread_create(&thread, 0, write_later, &l);
    CHECK(epoll_wait(ep, out, 4, 2000) == 1 && out[0].data.u64 == 8);
    pthread_join(thread, 0);
    CHECK(read(pipes[0], buffer, sizeof buffer) == 1);

    // One-shot: reported once until rearmed.
    event = (struct epoll_event){EPOLLIN | EPOLLONESHOT, {.u64 = 9}};
    CHECK(epoll_ctl(ep, EPOLL_CTL_MOD, pipes[0], &event) == 0);
    CHECK(write(pipes[1], "z", 1) == 1);
    CHECK(epoll_wait(ep, out, 4, 0) == 1 && out[0].data.u64 == 9);
    CHECK(epoll_wait(ep, out, 4, 0) == 0);
    CHECK(epoll_ctl(ep, EPOLL_CTL_MOD, pipes[0], &event) == 0);
    CHECK(epoll_wait(ep, out, 4, 0) == 1);
    CHECK(epoll_ctl(ep, EPOLL_CTL_DEL, pipes[0], 0) == 0);
    CHECK(epoll_ctl(ep, EPOLL_CTL_DEL, pipes[0], 0) < 0 && errno == ENOENT);
    CHECK(epoll_wait(ep, out, 4, 0) == 0);

    // An eventfd, edge-triggered: each write is a new edge.
    int efd = eventfd(0, EFD_NONBLOCK);
    event = (struct epoll_event){EPOLLIN | EPOLLOUT | EPOLLET, {.u64 = 10}};
    CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, efd, &event) == 0);
    CHECK(epoll_wait(ep, out, 4, 0) == 1 && out[0].events == EPOLLOUT);
    CHECK(epoll_wait(ep, out, 4, 0) == 0);
    uint64_t one = 1;
    CHECK(write(efd, &one, 8) == 8);
    CHECK(epoll_wait(ep, out, 4, 0) == 1 && out[0].events == (EPOLLIN | EPOLLOUT));
    CHECK(epoll_wait(ep, out, 4, 0) == 0);
    struct later e = {efd, &one, 8, 0};
    pthread_create(&thread, 0, write_later, &e);
    CHECK(epoll_wait(ep, out, 4, 2000) == 1 && out[0].events & EPOLLIN);
    pthread_join(thread, 0);

    // Nested: an epoll is readable while it has events.
    int outer = epoll_create1(0);
    event = (struct epoll_event){EPOLLIN, {.u64 = 11}};
    CHECK(epoll_ctl(outer, EPOLL_CTL_ADD, ep, &event) == 0);
    CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, outer, &event) < 0 && errno == ELOOP);
    event = (struct epoll_event){EPOLLIN, {.u64 = 10}};
    CHECK(epoll_ctl(ep, EPOLL_CTL_MOD, efd, &event) == 0);
    CHECK(epoll_wait(outer, out, 4, 0) == 1 && out[0].data.u64 == 11);
    uint64_t value;
    CHECK(read(efd, &value, 8) == 8 && value == 2);
    CHECK(epoll_wait(outer, out, 4, 0) == 0);
    close(outer);

    // Closing the last descriptor for a file drops its interest.
    CHECK(epoll_ctl(ep, EPOLL_CTL_DEL, efd, 0) == 0);
    int other[2];
    CHECK(pipe(other) == 0);
    event = (struct epoll_event){EPOLLIN, {.u64 = 12}};
    CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, other[0], &event) == 0);
    CHECK(write(other[1], "w", 1) == 1);
    CHECK(epoll_wait(ep, out, 4, 0) == 1 && out[0].data.u64 == 12);
    close(other[0]);
    CHECK(epoll_wait(ep, out, 4, 0) == 0);
    close(other[1]);

    // A hung-up pipe reports EPOLLHUP without asking.
    event = (struct epoll_event){EPOLLIN, {.u64 = 13}};
    CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, pipes[0], &event) == 0);
    close(pipes[1]);
    CHECK(epoll_wait(ep, out, 4, 1000) == 1 && out[0].events & EPOLLHUP);
    CHECK(epoll_ctl(ep, EPOLL_CTL_DEL, pipes[0], 0) == 0);
    close(pipes[0]);

    // A signal ends a wait with EINTR, even with SA_RESTART.
    struct sigaction act = {0};
    act.sa_handler = on_usr1;
    act.sa_flags = SA_RESTART;
    sigaction(SIGUSR1, &act, 0);
    struct later s = {0, 0, 0, SIGUSR1, gettid()};
    pthread_create(&thread, 0, write_later, &s);
    CHECK(epoll_wait(ep, out, 4, 5000) < 0 && errno == EINTR && usr1 == 1);
    pthread_join(thread, 0);
    // epoll_pwait's mask opens a blocked signal while it waits.
    sigset_t block, empty;
    sigemptyset(&block);
    sigemptyset(&empty);
    sigaddset(&block, SIGUSR1);
    sigprocmask(SIG_BLOCK, &block, 0);
    kill(getpid(), SIGUSR1);
    CHECK(usr1 == 1);
    CHECK(epoll_pwait(ep, out, 4, 5000, &empty) < 0 && errno == EINTR && usr1 == 2);
    sigset_t after;
    sigprocmask(SIG_SETMASK, 0, &after);
    CHECK(sigismember(&after, SIGUSR1));
    sigprocmask(SIG_UNBLOCK, &block, 0);
    close(efd);
    close(ep);
    return 0;
}

static int sockets(void) {
    int sv[2];
    char buffer[16];
    CHECK(socketpair(AF_INET, SOCK_STREAM, 0, sv) < 0 && errno == EAFNOSUPPORT);
    CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv) == 0);
    CHECK(fcntl(sv[0], F_GETFD) == FD_CLOEXEC && fcntl(sv[1], F_GETFL) & O_NONBLOCK);
    CHECK(link_is(sv[0], "socket:["));
    struct stat st;
    CHECK(fstat(sv[0], &st) == 0 && S_ISSOCK(st.st_mode));
    CHECK(recv(sv[1], buffer, sizeof buffer, 0) < 0 && errno == EAGAIN);
    CHECK(send(sv[0], "ping", 4, MSG_NOSIGNAL) == 4);
    CHECK(recv(sv[1], buffer, 2, MSG_PEEK) == 2 && memcmp(buffer, "pi", 2) == 0);
    CHECK(read(sv[1], buffer, sizeof buffer) == 4 && memcmp(buffer, "ping", 4) == 0);
    CHECK(write(sv[1], "pong", 4) == 4);
    struct sockaddr_storage from;
    socklen_t length = sizeof from;
    CHECK(recvfrom(sv[0], buffer, sizeof buffer, 0, (struct sockaddr *)&from, &length) == 4);
    CHECK(length == 2 && from.ss_family == AF_UNIX);
    int type = 0;
    length = sizeof type;
    CHECK(getsockopt(sv[0], SOL_SOCKET, SO_TYPE, &type, &length) == 0 && type == SOCK_STREAM);
    int size = 65536;
    CHECK(setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &size, sizeof size) == 0);
    length = sizeof from;
    CHECK(getsockname(sv[0], (struct sockaddr *)&from, &length) == 0 && length == 2);
    // Readiness through epoll, then end of stream after shutdown.
    int ep = epoll_create1(0);
    struct epoll_event event = {EPOLLIN | EPOLLRDHUP, {.u64 = 1}}, out[2];
    CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, sv[1], &event) == 0);
    CHECK(epoll_wait(ep, out, 2, 0) == 0);
    CHECK(shutdown(sv[0], SHUT_WR) == 0);
    CHECK(epoll_wait(ep, out, 2, 1000) == 1 && out[0].events & EPOLLIN);
    CHECK(recv(sv[1], buffer, sizeof buffer, 0) == 0);
    close(ep);
    close(sv[0]);
    // A closed peer: EPIPE, and SIGPIPE unless MSG_NOSIGNAL.
    CHECK(send(sv[1], "x", 1, MSG_NOSIGNAL) < 0 && errno == EPIPE);
    close(sv[1]);
    // Datagrams keep their boundaries.
    CHECK(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == 0);
    CHECK(send(sv[0], "one", 3, 0) == 3 && send(sv[0], "two", 3, 0) == 3);
    CHECK(recv(sv[1], buffer, sizeof buffer, 0) == 3 && memcmp(buffer, "one", 3) == 0);
    CHECK(recv(sv[1], buffer, sizeof buffer, MSG_DONTWAIT) == 3);
    CHECK(recv(sv[1], buffer, sizeof buffer, MSG_DONTWAIT) < 0 && errno == EAGAIN);
    close(sv[0]);
    close(sv[1]);
    return 0;
}

static int others(void) {
    // FIONBIO, FIONREAD, FIOCLEX, and FIONCLEX.
    int pipes[2], on = 1, count = 0;
    char buffer[8];
    CHECK(pipe(pipes) == 0);
    CHECK(ioctl(pipes[0], FIONBIO, &on) == 0 && fcntl(pipes[0], F_GETFL) & O_NONBLOCK);
    CHECK(read(pipes[0], buffer, sizeof buffer) < 0 && errno == EAGAIN);
    CHECK(write(pipes[1], "abc", 3) == 3);
    CHECK(ioctl(pipes[0], FIONREAD, &count) == 0 && count == 3);
    CHECK(ioctl(pipes[0], FIOCLEX) == 0 && fcntl(pipes[0], F_GETFD) == FD_CLOEXEC);
    CHECK(ioctl(pipes[0], FIONCLEX) == 0 && fcntl(pipes[0], F_GETFD) == 0);
    CHECK(ioctl(pipes[0], TCGETS, buffer) < 0 && errno == ENOTTY);
    close(pipes[0]);
    close(pipes[1]);

    // capget: root's full set, and the preferred version for a bad one.
    struct __user_cap_header_struct header = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct data[2];
    CHECK(syscall(SYS_capget, &header, data) == 0);
    CHECK(data[0].effective == 0xFFFFFFFF && data[0].permitted == 0xFFFFFFFF && data[1].effective == 0x1FF);
    header.version = 1;
    CHECK(syscall(SYS_capget, &header, data) < 0 && errno == EINVAL);
    CHECK(header.version == _LINUX_CAPABILITY_VERSION_3);

    struct timespec resolution;
    CHECK(clock_getres(CLOCK_MONOTONIC, &resolution) == 0);
    CHECK(resolution.tv_sec == 0 && resolution.tv_nsec == 1);
    CHECK(clock_getres(99, &resolution) < 0 && errno == EINVAL);

    // inotify: watch directory for create/modify/close_write/delete + epoll + rm_watch.
    mkdir("/tmp", 0777);
    mkdir("/tmp/ino-test", 0755);
    int ifd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    CHECK(ifd >= 0);
    int wd = inotify_add_watch(ifd, "/tmp/ino-test", IN_CREATE | IN_MODIFY | IN_CLOSE_WRITE | IN_DELETE);
    CHECK(wd > 0);
    int f = open("/tmp/ino-test/hello.txt", O_CREAT | O_WRONLY | O_TRUNC, 0644);
    CHECK(f >= 0);
    CHECK(write(f, "hi", 2) == 2);
    close(f);
    CHECK(unlink("/tmp/ino-test/hello.txt") == 0);
    struct pollfd ipfd = {ifd, POLLIN, 0};
    CHECK(poll(&ipfd, 1, 0) == 1 && (ipfd.revents & POLLIN));
    char ibuf[512];
    ssize_t n = read(ifd, ibuf, sizeof ibuf);
    CHECK(n > 0);
    uint32_t seen_mask = 0;
    for (ssize_t off = 0; off < n; ) {
        struct inotify_event *ev = (struct inotify_event *)(ibuf + off);
        CHECK(ev->wd == wd);
        if (ev->len > 0 && strcmp(ev->name, "hello.txt") == 0)
            seen_mask |= ev->mask;
        off += (ssize_t)sizeof(*ev) + ev->len;
    }
    CHECK((seen_mask & (IN_CREATE | IN_MODIFY | IN_CLOSE_WRITE | IN_DELETE)) ==
          (IN_CREATE | IN_MODIFY | IN_CLOSE_WRITE | IN_DELETE));
    CHECK(inotify_rm_watch(ifd, wd) == 0);
    n = read(ifd, ibuf, sizeof ibuf);
    CHECK(n >= (ssize_t)sizeof(struct inotify_event));
    CHECK((((struct inotify_event *)ibuf)->mask & IN_IGNORED) != 0);
    close(ifd);
    rmdir("/tmp/ino-test");

    // /dev/kmsg: open, lseek, nonblocking read -> EAGAIN, write succeeds.
    int kfd = open("/dev/kmsg", O_RDWR | O_NONBLOCK);
    CHECK(kfd >= 0);
    CHECK(lseek(kfd, 0, SEEK_END) == 0);
    CHECK(read(kfd, buffer, sizeof buffer) < 0 && errno == EAGAIN);
    CHECK(write(kfd, "test\n", 5) == 5);
    close(kfd);

    // PR_SET_KEEPCAPS preserves permitted caps across setresuid to non-zero UID.
    pid_t cp = fork();
    CHECK(cp >= 0);
    if (cp == 0) {
        if (prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) != 0) _exit(10);
        if (setresuid(65534, 65534, 65534) != 0) _exit(11);
        struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
        struct __user_cap_data_struct d[2];
        if (syscall(SYS_capget, &h, d) != 0) _exit(12);
        if (d[0].effective != 0 || d[0].permitted == 0) _exit(13);
        d[0].effective = 1; d[0].permitted = 1; d[0].inheritable = 0;
        d[1].effective = 0; d[1].permitted = 0; d[1].inheritable = 0;
        if (syscall(SYS_capset, &h, d) != 0) _exit(14);
        _exit(0);
    }
    int wstatus = 0;
    CHECK(waitpid(cp, &wstatus, 0) == cp && WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0);
    return 0;
}

int main(void) {
    int line = eventfds();
    if (!line) line = epolls();
    if (!line) line = sockets();
    if (!line) line = others();
    if (line) {
        printf("events check failed at line %d\n", line);
        return 1;
    }
    puts("event checks passed");
    return 0;
}
