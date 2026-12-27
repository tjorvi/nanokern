// A fixed UTS view for the program and its descendants. The listener
// runs in an ordinary Linux process and sees its own inherited view.
#define _GNU_SOURCE
#include "../../nanokern/guest/services.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/utsname.h>
#include <sys/wait.h>

static struct utsname view;
static int missing_ns;
static volatile sig_atomic_t child;

// Answer path metadata with the same identity and size as the opened
// snapshot. All other paths continue through the inherited chain.
static long lookup(const struct nano_request *r) {
    long ticket = r->token;
    char path[sizeof "/proc/sys/kernel/domainname"];
    if (nano_path(ticket, path, sizeof path) < 0) return nano_next(ticket);
    const char *value = NULL;
    unsigned long ino;
    if (!strcmp(path, "/proc/sys/kernel/hostname")) {
        value = view.nodename;
        ino = 1;
    } else if (!strcmp(path, "/proc/sys/kernel/domainname")) {
        value = view.domainname;
        ino = 2;
    } else if (missing_ns && !strcmp(path, "/proc/self/ns")) {
        ino = 3;
    } else {
        return nano_next(ticket);
    }
    size_t len = value ? strlen(value) + 1 : 0;
    mode_t mode = value ? S_IFREG | 0644 : S_IFDIR | 0555;
    if (r->number == SYS_faccessat || r->number == SYS_faccessat2) {
        unsigned long want = r->args[2];
        if (want & ~(R_OK | W_OK | X_OK)) return nano_reply(ticket, -EINVAL);
        if ((want & W_OK) || (value && (want & X_OK))) return nano_reply(ticket, -EACCES);
        return nano_reply(ticket, 0);
    }
    if (r->number == SYS_newfstatat) {
        struct stat st = {.st_ino=ino, .st_mode=mode, .st_nlink=1, .st_size=len};
        return nano_reply_bytes(ticket, &st, sizeof st);
    }
    if (r->number == SYS_statx) {
        struct statx st = {.stx_ino=ino, .stx_mode=mode, .stx_nlink=1, .stx_size=len,
            .stx_mask=STATX_TYPE | STATX_MODE | STATX_NLINK | STATX_INO | STATX_SIZE};
        return nano_reply_bytes(ticket, &st, sizeof st);
    }
    char line[sizeof view.nodename];
    if (value) {
        memcpy(line, value, len-1);
        line[len-1] = '\n';
    }
    return nano_reply_snapshot(ticket, ino, line, len, !value);
}

static long serve(const struct nano_request *r) {
    long ticket = r->token;
    switch (r->number) {
    case SYS_uname:
        return nano_reply_bytes(ticket, &view, sizeof view);
    case SYS_sethostname:
    case SYS_setdomainname:
        return nano_reply(ticket, -EPERM);
    case SYS_unshare:
    case SYS_clone:
        if (r->args[0] & CLONE_NEWUTS) return nano_reply(ticket, -ENOSYS);
        break;
    case SYS_openat:
    case SYS_newfstatat:
    case SYS_statx:
    case SYS_faccessat:
    case SYS_faccessat2:
        return lookup(r);
    }
    return nano_next(ticket);
}

static void completed(int sig) {
    (void)sig;
    int status;
    if (waitpid(child, &status, WNOHANG) == child)
        _exit(WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status));
}

int main(int argc, char **argv) {
    if (argc < 3 || strlen(argv[1]) >= sizeof view.nodename) {
        fputs("usage: withhostname NAME PROGRAM [ARG ...]\n", stderr);
        return 2;
    }
    if (uname(&view) < 0) { perror("uname"); return 1; }
    memset(view.nodename, 0, sizeof view.nodename);
    strcpy(view.nodename, argv[1]);
    view.domainname[sizeof view.domainname - 1] = 0;
    missing_ns = access("/proc/self/ns", F_OK) < 0;
    const long calls[] = {
        SYS_uname, SYS_sethostname, SYS_setdomainname, SYS_unshare, SYS_clone,
        SYS_openat, SYS_newfstatat, SYS_statx, SYS_faccessat, SYS_faccessat2
    };
    long service = nano_listen();
    if (service < 0) { errno = -service; perror("nano_listen"); return 1; }
    for (size_t i=0; i<sizeof calls / sizeof *calls; i++) {
        long rc = nano_install(service, calls[i]);
        if (rc < 0) { errno = -rc; perror("nano_install"); return 1; }
    }
    // Publish the pid before allowing even an immediately exiting child
    // to interrupt receive. Preserve the command's mask and disposition.
    struct sigaction action = {.sa_handler=completed, .sa_flags=SA_NOCLDSTOP}, old;
    sigemptyset(&action.sa_mask);
    sigset_t block, mask;
    sigemptyset(&block);
    sigaddset(&block, SIGCHLD);
    if (sigprocmask(SIG_BLOCK, &block, &mask) || sigaction(SIGCHLD, &action, &old)) {
        perror("SIGCHLD");
        return 1;
    }
    child = fork();
    if (child < 0) { perror("fork"); return 1; }
    if (!child) {
        if (sigaction(SIGCHLD, &old, NULL) || sigprocmask(SIG_SETMASK, &mask, NULL)) _exit(126);
        execvp(argv[2], argv+2);
        perror(argv[2]);
        _exit(127);
    }
    // A wrapper that retains the command's extra descriptors can keep a
    // pipe or socket alive after its intended last close.
    (void)syscall(SYS_close_range, 3U, ~0U, 0);
    if (sigprocmask(SIG_UNBLOCK, &block, NULL)) { perror("SIGCHLD"); return 1; }
    for (;;) {
        struct nano_request r;
        long rc = nano_receive(&r, 0);
        if (rc == -EINTR) continue;
        if (rc < 0) { errno = -rc; perror("nano_receive"); return 1; }
        rc = serve(&r);
        // A client may leave while the file server handles its request.
        if (rc < 0) nano_reply(r.token, rc);
    }
}
