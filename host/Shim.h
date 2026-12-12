// C helpers for calls Swift cannot make directly.
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

// An anonymous POSIX shared memory object of the given size, or -1. macOS
// commits its pages only when touched. The name is unlinked at once; the
// descriptor is the only handle.
static inline int nano_shared_memory(size_t size) {
    static int counter;
    char name[32];
    snprintf(name, sizeof name, "/nano.%d.%d", getpid(), counter++);
    int fd = shm_open(name, O_CREAT | O_EXCL | O_RDWR, 0600);
    if (fd < 0) return -1;
    shm_unlink(name);
    if (ftruncate(fd, (off_t)size) != 0) { close(fd); return -1; }
    return fd;
}

// Sends one byte carrying the descriptors as SCM_RIGHTS.
static inline int nano_send_fds(int socket, const int *fds, int count) {
    char byte = 0;
    struct iovec io = { &byte, 1 };
    char control[CMSG_SPACE(sizeof(int) * 4)];
    if (count > 4) return -1;
    memset(control, 0, sizeof control);
    struct msghdr message = { 0 };
    message.msg_iov = &io;
    message.msg_iovlen = 1;
    message.msg_control = control;
    message.msg_controllen = (socklen_t)CMSG_SPACE(sizeof(int) * count);
    struct cmsghdr *header = CMSG_FIRSTHDR(&message);
    header->cmsg_level = SOL_SOCKET;
    header->cmsg_type = SCM_RIGHTS;
    header->cmsg_len = (socklen_t)CMSG_LEN(sizeof(int) * count);
    memcpy(CMSG_DATA(header), fds, sizeof(int) * count);
    return sendmsg(socket, &message, 0) == 1 ? 0 : -1;
}
#include "VirtQueue.h"
