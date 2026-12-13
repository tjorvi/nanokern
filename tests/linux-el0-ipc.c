// Pipes, socketpairs, poll, select and epoll with no host service: the
// guest VFS serves them all from one kind of channel (tests/processes).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("failed at line %d: %s (errno %d)\n", __LINE__, #c, errno); return 1; } } while (0)

static int writer_fd;

static void *late_writer(void *arg) {
    (void)arg;
    struct timespec t = {0, 20 * 1000 * 1000};
    nanosleep(&t, 0);
    write(writer_fd, "late", 4);
    return 0;
}

// Fills a pipe past its capacity while main drains it.
static void *bulk_writer(void *arg) {
    char block[10000];
    memset(block, 'x', sizeof block);
    long total = 0;
    while (total < 1000000) {
        ssize_t n = write(writer_fd, block, sizeof block);
        if (n <= 0) break;
        total += n;
    }
    close(writer_fd);
    *(long *)arg = total;
    return 0;
}

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

int main(void) {
    int p[2];
    char buf[64];
    struct stat st;

    // A pipe: bytes through, FIFO type, EOF once the writer closes.
    CHECK(pipe2(p, O_CLOEXEC) == 0);
    CHECK(fstat(p[0], &st) == 0 && S_ISFIFO(st.st_mode));
    CHECK((fcntl(p[1], F_GETFL) & O_ACCMODE) == O_WRONLY);
    CHECK(write(p[1], "hello", 5) == 5);
    int queued = 0;
    CHECK(ioctl(p[0], FIONREAD, &queued) == 0 && queued == 5);
    CHECK(read(p[0], buf, sizeof buf) == 5 && memcmp(buf, "hello", 5) == 0);
    CHECK(read(p[1], buf, 1) == -1 && errno == EBADF);
    CHECK(lseek(p[0], 0, SEEK_SET) == -1 && errno == ESPIPE);
    fcntl(p[0], F_SETFL, O_NONBLOCK);
    CHECK(read(p[0], buf, 1) == -1 && errno == EAGAIN);
    struct pollfd pf = {p[0], POLLIN, 0};
    CHECK(poll(&pf, 1, 0) == 0);
    int d = dup(p[1]);
    close(p[1]);
    CHECK(poll(&pf, 1, 0) == 0); // The dup keeps the write end open.
    close(d);
    CHECK(poll(&pf, 1, 0) == 1 && (pf.revents & POLLHUP));
    CHECK(read(p[0], buf, 1) == 0);
    close(p[0]);

    // Writing with no reader fails.
    CHECK(pipe(p) == 0);
    close(p[0]);
    CHECK(write(p[1], "x", 1) == -1 && errno == EPIPE);
    close(p[1]);

    // A blocking read waits for another thread's write; poll with a
    // timeout waits too, and times out on an empty pipe.
    CHECK(pipe(p) == 0);
    pf = (struct pollfd){p[0], POLLIN, 0};
    double start = now();
    CHECK(poll(&pf, 1, 30) == 0 && now() - start >= 0.025);
    writer_fd = p[1];
    pthread_t th;
    pthread_create(&th, 0, late_writer, 0);
    CHECK(poll(&pf, 1, 5000) == 1 && pf.revents == POLLIN);
    CHECK(read(p[0], buf, sizeof buf) == 4);
    pthread_join(th, 0);
    pthread_create(&th, 0, late_writer, 0);
    CHECK(read(p[0], buf, sizeof buf) == 4 && memcmp(buf, "late", 4) == 0);
    pthread_join(th, 0);

    // More than the pipe holds goes through as the reader drains it.
    long sent = 0, got = 0;
    pthread_create(&th, 0, bulk_writer, &sent);
    char big[7000];
    ssize_t n;
    while ((n = read(p[0], big, sizeof big)) > 0) got += n;
    pthread_join(th, 0);
    CHECK(n == 0 && sent == got && got >= 1000000);
    close(p[0]);

    // select sees the same readiness.
    CHECK(pipe(p) == 0);
    fd_set reads, writes;
    FD_ZERO(&reads); FD_ZERO(&writes);
    FD_SET(p[0], &reads); FD_SET(p[1], &writes);
    struct timeval tv = {0, 0};
    CHECK(select(p[1] + 1, &reads, &writes, 0, &tv) == 1 && FD_ISSET(p[1], &writes) && !FD_ISSET(p[0], &reads));
    write(p[1], "s", 1);
    FD_ZERO(&reads); FD_SET(p[0], &reads);
    CHECK(select(p[0] + 1, &reads, 0, 0, 0) == 1 && FD_ISSET(p[0], &reads));

    // epoll: level and edge triggered, one-shot, and a wait for a thread.
    int ep = epoll_create1(EPOLL_CLOEXEC);
    CHECK(ep >= 0);
    struct epoll_event ev = {.events = EPOLLIN, .data.u64 = 77}, out[4];
    CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, p[0], &ev) == 0);
    CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, p[0], &ev) == -1 && errno == EEXIST);
    CHECK(epoll_wait(ep, out, 4, 0) == 1 && out[0].data.u64 == 77 && out[0].events == EPOLLIN);
    CHECK(epoll_wait(ep, out, 4, 0) == 1);
    ev.events = EPOLLIN | EPOLLET;
    CHECK(epoll_ctl(ep, EPOLL_CTL_MOD, p[0], &ev) == 0);
    CHECK(epoll_wait(ep, out, 4, 0) == 1);
    CHECK(epoll_wait(ep, out, 4, 0) == 0);
    read(p[0], buf, 1);
    ev.events = EPOLLIN | EPOLLONESHOT;
    CHECK(epoll_ctl(ep, EPOLL_CTL_MOD, p[0], &ev) == 0);
    writer_fd = p[1];
    pthread_create(&th, 0, late_writer, 0);
    CHECK(epoll_wait(ep, out, 4, 5000) == 1 && out[0].data.u64 == 77);
    pthread_join(th, 0);
    CHECK(epoll_wait(ep, out, 4, 0) == 0);
    start = now();
    CHECK(epoll_wait(ep, out, 4, 30) == 0 && now() - start >= 0.025);
    CHECK(epoll_ctl(ep, EPOLL_CTL_DEL, p[0], 0) == 0);
    CHECK(epoll_ctl(ep, EPOLL_CTL_DEL, p[0], 0) == -1 && errno == ENOENT);
    close(p[0]); close(p[1]);

    // A stream socketpair carries bytes both ways and sees a shutdown.
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0);
    CHECK(fstat(sv[0], &st) == 0 && S_ISSOCK(st.st_mode));
    int type = 0;
    socklen_t len = sizeof type;
    CHECK(getsockopt(sv[0], SOL_SOCKET, SO_TYPE, &type, &len) == 0 && type == SOCK_STREAM);
    CHECK(fcntl(sv[0], F_GETFL) == O_RDWR);
    CHECK(send(sv[0], "ping", 4, 0) == 4);
    CHECK(recv(sv[1], buf, 2, 0) == 2 && recv(sv[1], buf + 2, 8, 0) == 2 && memcmp(buf, "ping", 4) == 0);
    struct iovec iov[2] = {{"po", 2}, {"ng", 2}};
    CHECK(writev(sv[1], iov, 2) == 4);
    CHECK(recv(sv[0], buf, 8, MSG_PEEK) == 4 && read(sv[0], buf, 8) == 4 && memcmp(buf, "pong", 4) == 0);
    CHECK(recv(sv[0], buf, 8, MSG_DONTWAIT) == -1 && errno == EAGAIN);
    CHECK(shutdown(sv[1], SHUT_WR) == 0);
    CHECK(read(sv[0], buf, 8) == 0);
    CHECK(send(sv[1], "x", 1, MSG_NOSIGNAL) == -1 && errno == EPIPE);
    close(sv[0]); close(sv[1]);

    // Datagram socketpairs keep message boundaries.
    CHECK(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == 0);
    send(sv[0], "one", 3, 0);
    send(sv[0], "three", 5, 0);
    CHECK(recv(sv[1], buf, sizeof buf, 0) == 3);
    struct msghdr mh = {0};
    struct iovec small = {buf, 2};
    mh.msg_iov = &small; mh.msg_iovlen = 1;
    CHECK(recvmsg(sv[1], &mh, 0) == 2 && (mh.msg_flags & MSG_TRUNC) && memcmp(buf, "th", 2) == 0);
    close(sv[0]); close(sv[1]);

    // Something that is not a socket.
    CHECK(pipe(p) == 0);
    CHECK(send(p[1], "x", 1, 0) == -1 && errno == ENOTSOCK);
    printf("ipc checks passed\n");
    return 0;
}
