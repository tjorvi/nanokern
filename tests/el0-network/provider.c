// An ordinary guest process implements a device. No bundled service,
// private guest ABI, or Internet support is involved.
#define _GNU_SOURCE
#include "../../src/nanokern/guest/services.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "provider line %d: %s (errno=%d)\n", __LINE__, #x, errno); _exit(2); } } while (0)
enum { OPEN_TEST = 3806, KEY = 41 };

static void expect(int fd, int bits) {
    struct pollfd p = {.fd=fd, .events=POLLIN | POLLOUT};
    CHECK(poll(&p, 1, 0) == 1 && p.revents == bits);
}

static void client(long listener) {
    struct nano_selector mask = {0};
    long ops[] = {SYS_read, SYS_write, SYS_readv, SYS_writev, SYS_recvfrom};
    for (unsigned i=0; i<sizeof ops / sizeof *ops; ++i)
        mask.calls[ops[i] / 64] |= 1UL << (ops[i] % 64);
    CHECK(nano_install_indexed(listener + 1, 0, OPEN_TEST, 1UL << 3, &mask) == -EPERM);
    CHECK(!nano_install_indexed(listener, 0, OPEN_TEST, 1UL << 3, &mask));
    CHECK(syscall(OPEN_TEST, 4L) == -1 && errno == ENOSYS);
    int fd = syscall(OPEN_TEST, 3L);
    CHECK(fd >= 0 && fcntl(fd, F_GETFD) == FD_CLOEXEC);
    struct stat st;
    CHECK(!fstat(fd, &st) && S_ISCHR(st.st_mode));
    CHECK(send(fd, "a", 1, 0) == -1 && errno == ENOTSOCK);
    CHECK(syscall(3900, 0L) == -1 && errno == ENOSYS);
    expect(fd, POLLIN);
    int copy = dup(fd);
    CHECK(copy >= 0 && close(fd) == 0);
    char b = 0;
    CHECK(read(copy, &b, 1) == 1 && b == 'x');
    expect(copy, POLLOUT);
    CHECK(write(copy, &b, 1) == 1);
    CHECK(!fcntl(copy, F_SETFL, O_NONBLOCK));
    // The first vector aliases the second vector's base. A service must
    // never be able to manufacture permission to write to 'other'.
    char other = 'z';
    struct iovec v[2] = {{&v[1].iov_base, sizeof(void *)}, {&b, 1}};
    CHECK(syscall(SYS_readv, copy, v, 2L, &other) == sizeof(void *)+1);
    CHECK(v[1].iov_base == &other && other == 'z' && b == 'y');
    // The result bytes overwrite socklen. They must not grant access
    // beyond the caller's original single-byte address buffer.
    socklen_t len = 1;
    char name[8] = {0};
    CHECK(syscall(SYS_recvfrom, copy, &len, sizeof len, 0L, name, &len) == sizeof len);
    CHECK(len == sizeof name && name[0] == 'a' && name[1] == 0);
    struct iovec out = { &b, 1 };
    CHECK(writev(copy, &out, 1) == -1 && errno == EOPNOTSUPP);
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        // Deliberately make the inherited read our first descriptor call.
        CHECK(read(copy, &b, 1) == 1 && b == 'f');
        _exit(0);
    }
    int status;
    CHECK(waitpid(pid, &status, 0) == pid && !status);
    CHECK(!close(copy));
    fd = syscall(OPEN_TEST, 3L);
    CHECK(fd >= 0);
    struct pollfd p = {.fd=fd, .events=POLLIN};
    for (int i=0; i<2; ++i) {
        CHECK(poll(&p, 1, 0) == 0);
        CHECK(read(fd, &b, 1) == 0);
        CHECK(poll(&p, 1, 1000) == 1 && p.revents == POLLIN);
        CHECK(read(fd, &b, 1) == 1 && b == 'r');
    }
    CHECK(!close(fd));
    _exit(0);
}

static struct nano_request next(void) {
    struct nano_request r;
    long rc;
    do { rc = nano_receive(&r, 0); } while (rc == -EINTR);
    CHECK(!rc);
    return r;
}

// The listener's exec tears down its mailbox. Existing fds must stop
// waiting for readiness even without an exported status array.
static void owner_exit(long h) {
    int pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        struct nano_selector mask = {0};
        mask.calls[SYS_read / 64] |= 1UL << (SYS_read % 64);
        CHECK(!nano_install_indexed(h, 0, OPEN_TEST, 1, &mask));
        int fd = syscall(OPEN_TEST, 0L);
        CHECK(fd >= 0);
        struct pollfd p = {.fd=fd, .events=POLLIN};
        CHECK(poll(&p, 1, 1000) == 1 && (p.revents & (POLLERR | POLLHUP)) == (POLLERR | POLLHUP));
        char b;
        CHECK(read(fd, &b, 1) == -1 && errno == EPIPE);
        CHECK(!close(fd));
        _exit(0);
    }
    struct nano_request r = next();
    CHECK(r.token && r.number == OPEN_TEST);
    CHECK(!nano_reply_fd(r.token, KEY+1, 0, 0));
    usleep(10000);
    execl("/bin/provider", "provider", "reap", NULL);
    CHECK(0);
}

int main(int argc, char **argv) {
    if (argc > 1) {
        CHECK(argc == 2 && !strcmp(argv[1], "reap"));
        int status;
        CHECK(waitpid(-1, &status, 0) > 0 && status == 0);
        puts("guest provider death wakes poll and invalidates routes");
        return 0;
    }
    long h = nano_listen();
    CHECK(h > 0);
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) client(h);
    struct nano_request r = next();
    CHECK(r.token && r.number == OPEN_TEST && r.args[0] == 3 && !r.key);
    CHECK(nano_reply_fd(r.token, 0, 0, 0) == -EINVAL);
    CHECK(!nano_reply_fd(r.token, KEY, O_CLOEXEC, POLLIN));
    CHECK(nano_reply_fd(r.token, KEY+1, 0, 0) == -EINVAL);
    r = next();
    CHECK(r.token && r.number == SYS_read && r.key == KEY);
    long ticket = r.token;
    CHECK(nano_live(ticket) == 1 && nano_arm(ticket, 1) == 0);
    r = next();
    CHECK(r.token == ticket && r.event != 0 && r.number == SYS_read && r.key == KEY);
    CHECK(nano_interrupt(ticket, -EINTR) == -EINVAL);
    char b = 0;
    CHECK(nano_write(ticket, r.args[1]+1, "x", 1) == -EINVAL);
    CHECK(nano_read(ticket, r.args[1], &b, 1) == -EINVAL);
    CHECK(!nano_write(ticket, r.args[1], "x", 1));
    CHECK(!nano_ready(KEY, POLLOUT));
    CHECK(!nano_reply_receive(&r, ticket, 1));
    CHECK(!nano_live(ticket) && r.token && r.number == SYS_write && r.key == KEY);
    CHECK(!nano_read(r.token, r.args[1], &b, 1) && b == 'x');
    CHECK(!nano_reply(r.token, 1));
    r = next();
    CHECK(!r.token && r.number == 1 && r.args[0] == KEY && r.args[1] == 1 && (r.args[2] & O_NONBLOCK));
    r = next();
    CHECK(r.token && r.number == SYS_readv && r.key == KEY);
    struct iovec v[2];
    CHECK(!nano_read(r.token, r.args[1], v, sizeof v));
    CHECK(!nano_write(r.token, (unsigned long)v[0].iov_base, &r.args[3], sizeof(void *)));
    CHECK(nano_write(r.token, r.args[3], "!", 1) == -EINVAL);
    CHECK(!nano_write(r.token, (unsigned long)v[1].iov_base, "y", 1));
    CHECK(!nano_reply(r.token, sizeof(void *)+1));
    r = next();
    CHECK(r.token && r.number == SYS_recvfrom && r.key == KEY);
    socklen_t len = 8;
    CHECK(!nano_write(r.token, r.args[1], &len, sizeof len));
    CHECK(nano_write(r.token, r.args[4]+1, "!", 1) == -EINVAL);
    CHECK(!nano_write(r.token, r.args[4], "a", 1));
    CHECK(!nano_reply(r.token, sizeof len));
    r = next();
    CHECK(r.token && r.number == SYS_writev && r.key == KEY);
    CHECK(!nano_next(r.token) && nano_next(r.token) == -EINVAL);
    r = next();
    CHECK(r.token && r.number == SYS_read && r.key == KEY);
    CHECK(!nano_write(r.token, r.args[1], "f", 1) && !nano_reply(r.token, 1));
    r = next();
    CHECK(!r.token && r.number == 1 && r.args[0] == KEY && r.args[1] == 0);
    CHECK(nano_ready(KEY, POLLIN) == -EBADF);
    static unsigned long word;
    __atomic_store_n(&word, 0, __ATOMIC_RELEASE);
    CHECK(nano_export(&word, 0) == -EINVAL);
    CHECK(!nano_export(&word, 1) && nano_export(&word, 1) == -EINVAL);
    r = next();
    CHECK(r.token && r.number == OPEN_TEST);
    CHECK(!nano_reply_fd_at(r.token, KEY+2, 0, 0));
    for (int i=0; i<2; ++i) {
        // A zero-timeout sample must not trigger a subscription notice.
        r = next();
        CHECK(r.token && r.number == SYS_read && r.key == KEY+2);
        CHECK(!nano_reply(r.token, 0));
        r = next();
        CHECK(!r.token && r.number == 1 && !r.args[0] && r.args[1] == 2);
        CHECK(nano_ready(0, 0) == 1);
        __atomic_store_n(&word, POLLIN, __ATOMIC_RELEASE);
        CHECK(nano_ready(0, 0) == 0);
        r = next();
        CHECK(r.token && r.number == SYS_read && r.key == KEY+2);
        __atomic_store_n(&word, 0, __ATOMIC_RELEASE);
        CHECK(!nano_write(r.token, r.args[1], "r", 1) && !nano_reply(r.token, 1));
    }
    r = next();
    CHECK(!r.token && r.number == 1 && r.args[0] == KEY+2 && !r.args[1]);
    int status;
    CHECK(waitpid(pid, &status, 0) == pid && status == 0);
    puts("guest provider: fd, dup, poll rearming, timer, flags, bounded vectors and last close passed");
    owner_exit(h);
    return 0;
}
