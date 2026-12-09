// Socket calls under musl: TCP over IPv4 and IPv6 loopback, UDP, Unix
// sockets on paths and abstract names, socket options and timeouts, and
// descriptors passed with SCM_RIGHTS.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(condition) do { if (!(condition)) return __LINE__; } while (0)

static double now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

static int creation(void) {
    CHECK(socket(17, SOCK_RAW, 0) < 0 && errno == EAFNOSUPPORT);  // AF_PACKET
    CHECK(socket(AF_INET, SOCK_RAW, IPPROTO_ICMP) < 0 && errno == ESOCKTNOSUPPORT);
    CHECK(socket(AF_INET, SOCK_STREAM, IPPROTO_UDP) < 0 && errno == EPROTONOSUPPORT);
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    CHECK(fd >= 0 && fcntl(fd, F_GETFD) == FD_CLOEXEC && fcntl(fd, F_GETFL) & O_NONBLOCK);
    int value = 0;
    socklen_t length = sizeof value;
    CHECK(getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &value, &length) == 0 && value == AF_INET);
    CHECK(getsockopt(fd, SOL_SOCKET, SO_PROTOCOL, &value, &length) == 0 && value == IPPROTO_TCP);
    CHECK(getsockopt(fd, SOL_SOCKET, SO_TYPE, &value, &length) == 0 && value == SOCK_STREAM);
    CHECK(read(fd, &value, 1) < 0 && errno == ENOTCONN);
    close(fd);
    return 0;
}

static int tcp(int family) {
    int server = socket(family, SOCK_STREAM, 0);
    CHECK(server >= 0);
    int on = 1, value = 0;
    socklen_t length = sizeof value;
    CHECK(setsockopt(server, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on) == 0);
    CHECK(getsockopt(server, SOL_SOCKET, SO_REUSEADDR, &value, &length) == 0 && value);
    struct sockaddr_storage address = {0}, other;
    socklen_t size;
    if (family == AF_INET) {
        struct sockaddr_in *in = (void *)&address;
        in->sin_family = AF_INET;
        in->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        size = sizeof *in;
    } else {
        struct sockaddr_in6 *in6 = (void *)&address;
        in6->sin6_family = AF_INET6;
        in6->sin6_addr = in6addr_loopback;
        size = sizeof *in6;
    }
    CHECK(bind(server, (void *)&address, size) == 0);
    length = sizeof address;
    CHECK(getsockname(server, (void *)&address, &length) == 0 && length == size);
    CHECK(address.ss_family == family && ((struct sockaddr_in *)&address)->sin_port != 0);
    CHECK(listen(server, 8) == 0);
    CHECK(getsockopt(server, SOL_SOCKET, SO_ACCEPTCONN, &value, &length) == 0 && value);

    // A nonblocking connect finishes in the background; epoll sees the
    // listener become readable.
    int ep = epoll_create1(0);
    struct epoll_event event = {EPOLLIN, {.u64 = 7}}, out;
    CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, server, &event) == 0);
    int client = socket(family, SOCK_STREAM | SOCK_NONBLOCK, 0);
    int started = connect(client, (void *)&address, size);
    CHECK(started == 0 || errno == EINPROGRESS);
    struct pollfd poll_client = {client, POLLOUT, 0};
    CHECK(poll(&poll_client, 1, 5000) == 1 && poll_client.revents & POLLOUT);
    length = sizeof value;
    CHECK(getsockopt(client, SOL_SOCKET, SO_ERROR, &value, &length) == 0 && value == 0);
    CHECK(epoll_wait(ep, &out, 1, 5000) == 1 && out.data.u64 == 7);
    length = sizeof other;
    int accepted = accept4(server, (void *)&other, &length, SOCK_CLOEXEC);
    CHECK(accepted >= 0 && fcntl(accepted, F_GETFD) == FD_CLOEXEC && !(fcntl(accepted, F_GETFL) & O_NONBLOCK));
    CHECK(length == size && other.ss_family == family);
    struct sockaddr_storage local;
    socklen_t local_length = sizeof local;
    CHECK(getsockname(client, (void *)&local, &local_length) == 0 && local_length == size);
    CHECK(memcmp(&local, &other, size) == 0);
    length = sizeof other;
    CHECK(getpeername(client, (void *)&other, &length) == 0 && memcmp(&other, &address, size) == 0);

    CHECK(setsockopt(client, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on) == 0);
    length = sizeof value;
    CHECK(getsockopt(client, IPPROTO_TCP, TCP_NODELAY, &value, &length) == 0 && value);
    CHECK(send(client, "hello", 5, 0) == 5);
    char buffer[16];
    CHECK(recv(accepted, buffer, sizeof buffer, 0) == 5 && memcmp(buffer, "hello", 5) == 0);
    CHECK(write(accepted, "abc", 3) == 3 && write(accepted, "def", 3) == 3);
    struct pollfd wait_client = {client, POLLIN, 0};
    CHECK(poll(&wait_client, 1, 5000) == 1);
    int got = 0;
    while (got < 6) {
        ssize_t n = read(client, buffer + got, 6 - got);
        if (n <= 0) CHECK(errno == EAGAIN);
        else got += n;
    }
    CHECK(memcmp(buffer, "abcdef", 6) == 0);

    // SO_RCVTIMEO ends a blocking read with EAGAIN.
    struct timeval timeout = {0, 100000};
    CHECK(setsockopt(accepted, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout) == 0);
    struct timeval read_back;
    length = sizeof read_back;
    CHECK(getsockopt(accepted, SOL_SOCKET, SO_RCVTIMEO, &read_back, &length) == 0 && read_back.tv_usec == 100000);
    double start = now();
    CHECK(recv(accepted, buffer, sizeof buffer, 0) < 0 && errno == EAGAIN);
    CHECK(now() - start >= 0.09);

    // MSG_WAITALL waits for every byte; shutdown ends the stream.
    CHECK(send(client, "12", 2, 0) == 2);
    if (fork() == 0) {
        usleep(50000);
        send(client, "34", 2, 0);
        _exit(0);
    }
    timeout.tv_usec = 0;
    timeout.tv_sec = 5;
    CHECK(setsockopt(accepted, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout) == 0);
    CHECK(recv(accepted, buffer, 4, MSG_WAITALL) == 4 && memcmp(buffer, "1234", 4) == 0);
    CHECK(wait(0) > 0);
    CHECK(shutdown(client, SHUT_WR) == 0);
    CHECK(recv(accepted, buffer, sizeof buffer, 0) == 0);
    close(accepted);
    close(client);

    // A blocking accept, woken by a child's blocking connect.
    pid_t child = fork();
    if (child == 0) {
        int peer = socket(family, SOCK_STREAM, 0);
        _exit(connect(peer, (void *)&address, size) == 0 && write(peer, "child", 5) == 5 ? 0 : 1);
    }
    accepted = accept(server, 0, 0);
    CHECK(accepted >= 0);
    CHECK(read(accepted, buffer, sizeof buffer) == 5 && memcmp(buffer, "child", 5) == 0);
    int status;
    CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    close(accepted);
    close(server);
    close(ep);

    // Nothing listens on the port any more.
    client = socket(family, SOCK_STREAM, 0);
    CHECK(connect(client, (void *)&address, size) < 0 && errno == ECONNREFUSED);
    close(client);
    return 0;
}

static int udp(void) {
    int a = socket(AF_INET, SOCK_DGRAM, 0), b = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    struct sockaddr_in address = {AF_INET, 0, {htonl(INADDR_LOOPBACK)}}, from;
    socklen_t length = sizeof address;
    CHECK(bind(b, (void *)&address, sizeof address) == 0);
    CHECK(getsockname(b, (void *)&address, &length) == 0);
    char buffer[16];
    CHECK(recv(b, buffer, sizeof buffer, 0) < 0 && errno == EAGAIN);
    CHECK(sendto(a, "datagram", 8, 0, (void *)&address, sizeof address) == 8);
    struct pollfd ready = {b, POLLIN, 0};
    CHECK(poll(&ready, 1, 5000) == 1);
    length = sizeof from;
    CHECK(recvfrom(b, buffer, 4, MSG_TRUNC, (void *)&from, &length) == 8 && memcmp(buffer, "data", 4) == 0);
    CHECK(length == sizeof from && from.sin_family == AF_INET && from.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
    // recvmsg reports truncation and the sender.
    CHECK(sendto(a, "second", 6, 0, (void *)&address, sizeof address) == 6);
    CHECK(poll(&ready, 1, 5000) == 1);
    struct iovec piece = {buffer, 3};
    struct msghdr message = {.msg_name = &from, .msg_namelen = sizeof from, .msg_iov = &piece, .msg_iovlen = 1};
    CHECK(recvmsg(b, &message, 0) == 3 && message.msg_flags & MSG_TRUNC && message.msg_namelen == sizeof from);
    // A connected datagram socket needs no address.
    struct sockaddr_in sender;
    length = sizeof sender;
    CHECK(getsockname(a, (void *)&sender, &length) == 0 && sender.sin_port != 0);
    CHECK(connect(b, (void *)&from, sizeof from) == 0);
    CHECK(send(b, "back", 4, 0) == 4);
    CHECK(recv(a, buffer, sizeof buffer, 0) == 4 && memcmp(buffer, "back", 4) == 0);
    close(a);
    close(b);
    return 0;
}

static socklen_t unix_name(struct sockaddr_un *address, const char *path, size_t size) {
    memset(address, 0, sizeof *address);
    address->sun_family = AF_UNIX;
    memcpy(address->sun_path, path, size);
    return offsetof(struct sockaddr_un, sun_path) + size;
}

static int unix_sockets(void) {
    mkdir("/tmp", 0755);
    unlink("/tmp/nano.sock");
    struct sockaddr_un address, other;
    socklen_t size = unix_name(&address, "/tmp/nano.sock", 15), length;
    int server = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(bind(server, (void *)&address, size) == 0);
    struct stat st;
    CHECK(stat("/tmp/nano.sock", &st) == 0 && S_ISSOCK(st.st_mode));
    length = sizeof other;
    CHECK(getsockname(server, (void *)&other, &length) == 0 && length == size);
    CHECK(strcmp(other.sun_path, "/tmp/nano.sock") == 0);
    CHECK(listen(server, 4) == 0);
    int again = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(bind(again, (void *)&address, size) < 0 && errno == EADDRINUSE);
    close(again);
    // A relative path from the working directory.
    CHECK(chdir("/tmp") == 0);
    struct sockaddr_un relative;
    socklen_t relative_size = unix_name(&relative, "nano.sock", 10);
    int client = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(connect(client, (void *)&relative, relative_size) == 0);
    CHECK(chdir("/") == 0);
    length = sizeof other;
    CHECK(getpeername(client, (void *)&other, &length) == 0 && strcmp(other.sun_path, "nano.sock") == 0);
    int accepted = accept(server, (void *)&other, &(socklen_t){sizeof other});
    CHECK(accepted >= 0);
    length = sizeof other;
    CHECK(getsockname(accepted, (void *)&other, &length) == 0 && strcmp(other.sun_path, "/tmp/nano.sock") == 0);
    CHECK(write(client, "unix", 4) == 4);
    char buffer[16];
    CHECK(read(accepted, buffer, sizeof buffer) == 4 && memcmp(buffer, "unix", 4) == 0);
    close(accepted);
    close(client);
    close(server);
    CHECK(unlink("/tmp/nano.sock") == 0);
    client = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(connect(client, (void *)&address, size) < 0 && errno == ENOENT);
    close(client);

    // Abstract names, which vanish with their socket.
    size = unix_name(&address, "\0nano-abstract", 14);
    server = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(bind(server, (void *)&address, size) == 0 && listen(server, 4) == 0);
    length = sizeof other;
    CHECK(getsockname(server, (void *)&other, &length) == 0 && length == size);
    CHECK(memcmp(other.sun_path, "\0nano-abstract", 14) == 0);
    again = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(bind(again, (void *)&address, size) < 0 && errno == EADDRINUSE);
    client = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(connect(client, (void *)&address, size) == 0);
    accepted = accept(server, 0, 0);
    CHECK(accepted >= 0);
    close(accepted);
    close(client);
    close(server);
    CHECK(bind(again, (void *)&address, size) == 0);
    close(again);
    // An empty address autobinds to five hex digits.
    int autobound = socket(AF_UNIX, SOCK_DGRAM, 0);
    CHECK(bind(autobound, (void *)&address, sizeof(sa_family_t)) == 0);
    length = sizeof other;
    CHECK(getsockname(autobound, (void *)&other, &length) == 0 && length == 8 && other.sun_path[0] == 0);
    close(autobound);

    // Datagrams sent to a path name their sender.
    unlink("/tmp/nano.dgram");
    size = unix_name(&address, "/tmp/nano.dgram", 16);
    int receiver = socket(AF_UNIX, SOCK_DGRAM, 0), sender = socket(AF_UNIX, SOCK_DGRAM, 0);
    CHECK(bind(receiver, (void *)&address, size) == 0);
    struct sockaddr_un sender_name;
    socklen_t sender_size = unix_name(&sender_name, "/tmp/nano.from", 15);
    unlink("/tmp/nano.from");
    CHECK(bind(sender, (void *)&sender_name, sender_size) == 0);
    CHECK(sendto(sender, "note", 4, 0, (void *)&address, size) == 4);
    length = sizeof other;
    CHECK(recvfrom(receiver, buffer, sizeof buffer, 0, (void *)&other, &length) == 4);
    CHECK(strcmp(other.sun_path, "/tmp/nano.from") == 0);
    close(receiver);
    close(sender);
    unlink("/tmp/nano.dgram");
    unlink("/tmp/nano.from");
    return 0;
}

static int send_fds(int socket, const int *fds, int count) {
    char control[CMSG_SPACE(4 * sizeof(int))] = {0};
    struct iovec piece = {"fd", 2};
    struct msghdr message = {.msg_iov = &piece, .msg_iovlen = 1, .msg_control = control,
                             .msg_controllen = CMSG_SPACE(count * sizeof(int))};
    struct cmsghdr *header = CMSG_FIRSTHDR(&message);
    header->cmsg_level = SOL_SOCKET;
    header->cmsg_type = SCM_RIGHTS;
    header->cmsg_len = CMSG_LEN(count * sizeof(int));
    memcpy(CMSG_DATA(header), fds, count * sizeof(int));
    return sendmsg(socket, &message, 0);
}

static int receive_fds(int socket, int *fds, int room, int flags, int *message_flags) {
    char control[CMSG_SPACE(4 * sizeof(int))], data[4];
    struct iovec piece = {data, sizeof data};
    struct msghdr message = {.msg_iov = &piece, .msg_iovlen = 1, .msg_control = control,
                             .msg_controllen = room ? CMSG_LEN(room * sizeof(int)) : 0};
    if (recvmsg(socket, &message, flags) != 2) return -1;
    *message_flags = message.msg_flags;
    int count = 0;
    for (struct cmsghdr *header = CMSG_FIRSTHDR(&message); header; header = CMSG_NXTHDR(&message, header))
        if (header->cmsg_level == SOL_SOCKET && header->cmsg_type == SCM_RIGHTS) {
            count = (header->cmsg_len - CMSG_LEN(0)) / sizeof(int);
            memcpy(fds, CMSG_DATA(header), count * sizeof(int));
        }
    return count;
}

static int rights(void) {
    int sv[2], pipes[2], received[4], flags;
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    CHECK(pipe(pipes) == 0);
    int counter = eventfd(5, 0);
    // A pipe end and an eventfd keep working once passed and closed here.
    int passing[2] = {pipes[1], counter};
    CHECK(send_fds(sv[0], passing, 2) == 2);
    close(pipes[1]);
    close(counter);
    CHECK(receive_fds(sv[1], received, 2, MSG_CMSG_CLOEXEC, &flags) == 2 && !(flags & MSG_CTRUNC));
    CHECK(fcntl(received[0], F_GETFD) == FD_CLOEXEC);
    CHECK(write(received[0], "via", 3) == 3);
    char buffer[8];
    CHECK(read(pipes[0], buffer, sizeof buffer) == 3 && memcmp(buffer, "via", 3) == 0);
    uint64_t count;
    CHECK(read(received[1], &count, sizeof count) == 8 && count == 5);
    close(received[0]);
    close(received[1]);
    // Every writer is closed now.
    CHECK(read(pipes[0], buffer, sizeof buffer) == 0);
    close(pipes[0]);
    // Too little room: the extra descriptor is dropped and MSG_CTRUNC set.
    int two[2] = {0, 1};
    CHECK(send_fds(sv[0], two, 2) == 2);
    CHECK(receive_fds(sv[1], received, 1, 0, &flags) == 1 && flags & MSG_CTRUNC);
    close(received[0]);
    CHECK(send_fds(sv[0], two, 1) == 2);
    CHECK(receive_fds(sv[1], received, 0, 0, &flags) == 0 && flags & MSG_CTRUNC);
    int bad = 99;
    CHECK(send_fds(sv[0], &bad, 1) < 0 && errno == EBADF);
    // A passed descriptor reaches another process.
    CHECK(pipe(pipes) == 0);
    pid_t child = fork();
    if (child == 0) {
        close(pipes[0]);
        _exit(send_fds(sv[0], &pipes[1], 1) == 2 ? 0 : 1);
    }
    close(pipes[1]);
    int status;
    CHECK(waitpid(child, &status, 0) == child && WEXITSTATUS(status) == 0);
    CHECK(receive_fds(sv[1], received, 1, 0, &flags) == 1);
    CHECK(write(received[0], "far", 3) == 3 && read(pipes[0], buffer, sizeof buffer) == 3);
    close(received[0]);
    close(pipes[0]);
    close(sv[0]);
    close(sv[1]);
    return 0;
}

static int peercred_and_netlink(void) {
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0);
    struct { int pid; unsigned uid, gid; } cred = {0, 99, 99};
    socklen_t len = sizeof cred;
    CHECK(getsockopt(sv[0], SOL_SOCKET, 17, &cred, &len) == 0);  // SO_PEERCRED
    CHECK(len == sizeof cred && cred.pid == getpid() && cred.uid == 0 && cred.gid == 0);
    close(sv[0]);
    close(sv[1]);

    int nl = socket(16, SOCK_RAW | SOCK_CLOEXEC, 0);  // AF_NETLINK, NETLINK_ROUTE
    CHECK(nl >= 0);
    struct { unsigned short family, pad; unsigned pid, groups; } sa = {16, 0, 0, 0}, bound = {0};
    CHECK(bind(nl, (struct sockaddr *)&sa, sizeof sa) == 0);
    socklen_t blen = sizeof bound;
    CHECK(getsockname(nl, (struct sockaddr *)&bound, &blen) == 0 && bound.family == 16 && bound.pid == (unsigned)getpid());
    struct { unsigned len; unsigned short type, flags; unsigned seq, pid; unsigned char family; } req = {
        20, 18, 0x301, 1, 0, 0  // RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP
    };
    CHECK(sendto(nl, &req, sizeof req, 0, (struct sockaddr *)&sa, sizeof sa) == sizeof req);
    unsigned char buf[1024];
    ssize_t n = recvfrom(nl, buf, sizeof buf, 0, NULL, NULL);
    CHECK(n >= 16);
    unsigned short rtype = (unsigned short)(buf[4] | (buf[5] << 8));
    CHECK(rtype == 16);  // RTM_NEWLINK
    close(nl);

    // getifaddrs lists lo's 127.0.0.1, and host interfaces' addresses come
    // without macOS's scope ID embedded in IPv6 link-local ones.
    struct ifaddrs *list, *item;
    int loopback = 0;
    CHECK(getifaddrs(&list) == 0);
    for (item = list; item; item = item->ifa_next) {
        if (!item->ifa_addr) continue;
        if (item->ifa_addr->sa_family == AF_INET) {
            struct sockaddr_in *in = (struct sockaddr_in *)item->ifa_addr;
            if (in->sin_addr.s_addr == htonl(INADDR_LOOPBACK))
                loopback += !strcmp(item->ifa_name, "lo") && (item->ifa_flags & IFF_LOOPBACK);
        } else if (item->ifa_addr->sa_family == AF_INET6) {
            unsigned char *a = ((struct sockaddr_in6 *)item->ifa_addr)->sin6_addr.s6_addr;
            CHECK(!(a[0] == 0xfe && (a[1] & 0xc0) == 0x80) || (a[2] == 0 && a[3] == 0));
        }
    }
    freeifaddrs(list);
    CHECK(loopback == 1);
    return 0;
}

int main(void) {
    int line = creation();
    if (!line) line = tcp(AF_INET);
    if (!line) line = tcp(AF_INET6);
    if (!line) line = udp();
    if (!line) line = unix_sockets();
    if (!line) line = rights();
    if (!line) line = peercred_and_netlink();
    if (line) {
        printf("net check failed at line %d\n", line);
        return 1;
    }
    puts("net checks passed");
    return 0;
}
