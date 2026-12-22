// C helpers for calls Swift cannot make directly.
#include <fcntl.h>
#include <libproc.h>
#include <mach/mach.h>
#include <sys/resource.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

// Process-wide counters in Mach absolute time units. Runnable includes
// executing threads but excludes time blocked on a wait.
static inline int nano_host_cpu(uint64_t *runnable, uint64_t *running) {
    struct rusage_info_v4 usage;
    if (proc_pid_rusage(getpid(), RUSAGE_INFO_V4, (rusage_info_t *)&usage) != 0) return 0;
    *runnable = usage.ri_runnable_time;
    *running = usage.ri_user_time + usage.ri_system_time;
    return 1;
}

// THREAD_BASIC_INFO times are seconds and microseconds, unlike rusage.
static inline int nano_thread_cpu(thread_t thread, uint64_t *ns) {
    thread_basic_info_data_t info;
    mach_msg_type_number_t count = THREAD_BASIC_INFO_COUNT;
    if (thread_info(thread, THREAD_BASIC_INFO, (thread_info_t)&info, &count) != KERN_SUCCESS) return 0;
    *ns = ((uint64_t)info.user_time.seconds + info.system_time.seconds) * 1000000000
        + ((uint64_t)info.user_time.microseconds + info.system_time.microseconds) * 1000;
    return 1;
}

// Pairs with the guest's release store to __capacity.
static inline uint64_t nano_capacity(const void *address) {
    return __atomic_load_n((const uint64_t *)address, __ATOMIC_ACQUIRE);
}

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
    char control[CMSG_SPACE(sizeof(int) * 6)];
    if (count > 6) return -1;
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
// Publishes a word to the guest after everything written before it.
static inline void nano_store_release(void *at, uint32_t value) {
    __atomic_store_n((uint32_t *)at, value, __ATOMIC_RELEASE);
}

#include "VirtQueue.h"
#include <poll.h>
#include <sys/ioctl.h>

static inline void nano_console_size(void *page) {
    struct winsize size = {0};
    if (ioctl(STDIN_FILENO, TIOCGWINSZ, &size) < 0) return;
    uint32_t rows = size.ws_row ? size.ws_row : 24;
    uint32_t cols = size.ws_col ? size.ws_col : 80;
    atomic_store_explicit((_Atomic uint32_t *)page, rows | (cols << 16), memory_order_release);
}

// One producer and one guest consumer. A guest-provided count is only
// tested for zero and never used as a length or address on the host.
static inline void nano_console_input(void *page) {
    _Atomic uint64_t *available = (_Atomic uint64_t *)page + 1;
    for (;;) {
        // A PTY need not be our controlling terminal, so SIGWINCH
        // alone cannot tell us when the host changed its dimensions.
        struct pollfd input = {STDIN_FILENO, POLLIN, 0};
        int ready = poll(&input, 1, 100);
        nano_console_size(page);
        if (!ready || (ready < 0 && errno == EINTR)) continue;
        char chunk[4096];
        ssize_t n = read(STDIN_FILENO, chunk, sizeof chunk);
        if (n < 0 && errno == EINTR) continue;
        while (atomic_load_explicit(available, memory_order_acquire)) {
            usleep(2000);
            nano_console_size(page);
        }
        if (n > 0) memcpy((char *)page + 16, chunk, (size_t)n);
        atomic_store_explicit(available, n > 0 ? (uint64_t)n : UINT64_MAX, memory_order_release);
        if (n <= 0) return;
    }
}

#include <sys/clonefile.h>
static inline int nano_clone_at(int src, int dir, const char *name) {
    return fclonefileat(src, dir, name, CLONE_ACL);
}
static inline int nano_open_clone(int dir, const char *name) {
    return openat(dir, name, O_RDWR | O_NOFOLLOW | O_EXLOCK | O_NONBLOCK | O_CLOEXEC);
}

// dyld has already mapped these signed, page-aligned sections from the
// running executable. Do not reopen argv[0], which can change after exec.
#include <mach-o/dyld.h>
#include <mach-o/getsect.h>
#include <mach/mach_vm.h>
static inline void *nano_payload(const char *name, unsigned long *size) {
    const struct mach_header_64 *header = (const struct mach_header_64 *)_dyld_get_image_header(0);
    return getsectiondata(header, "__GUEST", name, size);
}

// Replace only whole pages in a fresh reservation, before stage-2 mapping.
// VM_PROT_COPY permits private writes without changing the signed mapping.
static inline kern_return_t nano_private_pages(void *dst, const void *src, size_t size) {
    mach_vm_address_t address = (mach_vm_address_t)dst;
    vm_prot_t current, maximum;
    kern_return_t result = mach_vm_remap(mach_task_self(), &address, size, 0,
        VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE, mach_task_self(), (mach_vm_address_t)src,
        TRUE, &current, &maximum, VM_INHERIT_NONE);
    if (result != KERN_SUCCESS) return result;
    return mach_vm_protect(mach_task_self(), address, size, FALSE,
                           VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
}
