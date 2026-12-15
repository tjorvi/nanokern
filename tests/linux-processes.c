// fork, execve, wait4, and friends against the NANO_ROOT tree tests/processes
// prepares: /bin/procs (this program), /script (#!/bin/procs script-arg),
// and /notexec (no execute bit).
#define _GNU_SOURCE
#include <dirent.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/select.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/sysinfo.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

static int failures;
static volatile int shared = 1;
extern char **environ;

#define CHECK(cond) do { if (!(cond)) { \
    printf("FAIL line %d: %s (errno %d)\n", __LINE__, #cond, errno); failures++; } } while (0)

// A system call made with SP 3 MiB down, far below the 128 KiB mapped at
// exec, into a buffer nothing has touched: the service grows the stack and
// runs the call again. Faulting writes grow it too.
static long deep_call(void) {
    long result;
    __asm__ volatile("mov x9, sp\n"
                     "sub sp, sp, #0x300, lsl #12\n"
                     "mov x0, sp\n"
                     "mov x1, #64\n"
                     "mov x2, #0\n"
                     "mov x8, #278\n"  // getrandom
                     "svc #0\n"
                     "mov sp, x9\n"
                     "mov %0, x0\n"
                     : "=r"(result) : : "x0", "x1", "x2", "x8", "x9", "memory");
    return result;
}

// Frames that stay live until the stack runs past its 8 MiB reservation,
// writing every page so none skips the trampoline page below it.
__attribute__((noinline)) static int recurse(volatile char *above, int depth) {
    volatile char frame[64 << 10];
    for (size_t i = 0; i < sizeof frame; i += 4096) frame[i] = (char)depth;
    int deeper = depth < 1000 ? recurse(frame, depth + 1) : 0;
    return deeper + frame[0] + (above ? above[1] : 0);
}

static int status_of(pid_t pid) {
    int status = -1;
    return waitpid(pid, &status, 0) == pid ? status : -1;
}

// The auxiliary vector: the program headers hold a PT_LOAD with the entry
// point, and AT_EXECFN names the program.
static int auxv_ok(const char *execfn) {
    const Elf64_Ehdr *vdso = (const Elf64_Ehdr *)getauxval(AT_SYSINFO_EHDR);
    if (!vdso || memcmp(vdso->e_ident, ELFMAG, SELFMAG) || vdso->e_type != ET_DYN) return 0;
    const Elf64_Phdr *phdr = (const Elf64_Phdr *)getauxval(AT_PHDR);
    unsigned long count = getauxval(AT_PHNUM), entry = getauxval(AT_ENTRY);
    if (!phdr || !count || getauxval(AT_PHENT) != sizeof *phdr || !entry) return 0;
    int found = 0;
    for (unsigned long i = 0; i < count; i++)
        if (phdr[i].p_type == PT_LOAD && phdr[i].p_vaddr <= entry && entry < phdr[i].p_vaddr + phdr[i].p_memsz)
            found = 1;
    const char *name = (const char *)getauxval(AT_EXECFN);
    return found && name && !strcmp(name, execfn) && getauxval(AT_PAGESZ) == 16384 &&
           getauxval(AT_CLKTCK) == 100 && getauxval(AT_SECURE) == 0;
}

// Runs one instruction for each feature AT_HWCAP claims. An unsupported one
// would end the program with SIGILL.
static int hwcap_ok(void) {
    unsigned long need = HWCAP_FP | HWCAP_ASIMD | HWCAP_AES | HWCAP_PMULL | HWCAP_SHA1 | HWCAP_SHA2 |
        HWCAP_CRC32 | HWCAP_ATOMICS | HWCAP_FPHP | HWCAP_ASIMDHP | HWCAP_ASIMDRDM | HWCAP_JSCVT |
        HWCAP_FCMA | HWCAP_LRCPC | HWCAP_DCPOP | HWCAP_SHA3 | HWCAP_ASIMDDP | HWCAP_SHA512 | HWCAP_ASIMDFHM;
    if (getauxval(AT_HWCAP) != need) return 0;
    static volatile long word = 5;
    long out = 0;
    __asm__ volatile(
        ".arch armv8.4-a+crypto+sha3+fp16+fp16fml\n"
        "aese v0.16b, v1.16b\n"
        "pmull v0.1q, v1.1d, v2.1d\n"
        "sha1h s0, s1\n"
        "sha256h q0, q1, v2.4s\n"
        "crc32x w9, w9, x9\n"
        "ldadd x9, x10, [%1]\n"
        "fadd h0, h1, h2\n"
        "fadd v0.8h, v1.8h, v2.8h\n"
        "sqrdmlah v0.4s, v1.4s, v2.4s\n"
        "fjcvtzs w9, d0\n"
        "fcmla v0.4s, v1.4s, v2.4s, #90\n"
        "ldapr x10, [%1]\n"
        "dc cvap, %1\n"
        "eor3 v0.16b, v1.16b, v2.16b, v3.16b\n"
        "sdot v0.4s, v1.16b, v2.16b\n"
        "sha512h q0, q1, v2.2d\n"
        "fmlal v0.4s, v1.4h, v2.4h\n"
        "mov %0, #1\n"
        : "=r"(out) : "r"(&word) : "x9", "x10", "v0", "v1", "v2", "v3", "memory");
    return out == 1;
}

// A handler installed without SA_RESTORER, as Go installs its own, returns
// through the kernel's trampoline below the stack.
static volatile sig_atomic_t bare_hits;
static void on_bare(int sig) { bare_hits += sig == SIGUSR2; }

static int bare_handler_returns(void) {
    struct { void (*handler)(int); unsigned long flags; void *restorer; unsigned long mask; } act = {on_bare, 0, 0, 0};
    if (syscall(SYS_rt_sigaction, SIGUSR2, &act, 0, 8) != 0) return 0;
    bare_hits = 0;
    syscall(SYS_tkill, gettid(), SIGUSR2);
    syscall(SYS_tkill, gettid(), SIGUSR2);
    signal(SIGUSR2, SIG_DFL);
    return bare_hits == 2;
}

static volatile sig_atomic_t usr1_seen;
static void on_usr1(int sig) { (void)sig; usr1_seen = 1; }
static void exit_12(int sig) { (void)sig; _exit(12); }

// Run by execve and posix_spawn: the environment arrives and close-on-exec
// descriptor 5 is gone while 6 stays.
static int exec_child(void) {
    const char *value = getenv("NANO_TEST");
    if (!value || strcmp(value, "1")) return 1;
    if (fcntl(5, F_GETFD) != -1 || errno != EBADF) return 2;
    if (fcntl(6, F_GETFD) != 0) return 3;
    if (!auxv_ok("/bin/procs")) return 4;
    char name[16] = {0};
    if (prctl(PR_GET_NAME, name) != 0 || strcmp(name, "procs")) return 5;
    if (!bare_handler_returns()) return 6;
    return 7;
}

static ssize_t read_file(const char *path, char *buf, size_t size) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    size_t total = 0;
    ssize_t n;
    while (total + 1 < size && (n = read(fd, buf + total, size - 1 - total)) > 0) total += n;
    close(fd);
    buf[total] = 0;
    return total;
}

static int link_is(const char *path, const char *want) {
    char target[256];
    ssize_t n = readlink(path, target, sizeof target);
    return n == (ssize_t)strlen(want) && !memcmp(target, want, n);
}

static char proc_state(pid_t pid, pid_t *ppid) {
    char path[64], buf[512], state = 0;
    snprintf(path, sizeof path, "/proc/%d/stat", pid);
    if (read_file(path, buf, sizeof buf) <= 0) return 0;
    char *close_paren = strrchr(buf, ')');
    return close_paren && sscanf(close_paren + 1, " %c %d", &state, ppid) == 2 ? state : 0;
}

// /proc, which the service generates. Runs after prctl names the thread.
static void proc_checks(int argc, char **argv) {
    static char buf[16384];
    char path[64], want[64];
    pid_t self = getpid();
    ssize_t n;

    snprintf(want, sizeof want, "%d", self);
    CHECK(link_is("/proc/self", want));
    CHECK(link_is("/proc/self/exe", "/bin/procs"));
    CHECK(link_is("/proc/self/cwd", "/"));
    struct stat st;
    CHECK(lstat("/proc/self/exe", &st) == 0 && S_ISLNK(st.st_mode));
    CHECK(stat("/proc/self/exe", &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0);
    CHECK(stat("/proc/self/status", &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 0777) == 0444);
    CHECK(stat("/proc/self/fd", &st) == 0 && S_ISDIR(st.st_mode));

    size_t expected = 0;
    for (int i = 0; i < argc; i++) expected += strlen(argv[i]) + 1;
    n = read_file("/proc/self/cmdline", buf, sizeof buf);
    CHECK(n == (ssize_t)expected && !strcmp(buf, argv[0]));
    n = read_file("/proc/self/environ", buf, sizeof buf);
    CHECK(n > 0 && memmem(buf, n, "HOME=/", 7));
    CHECK(read_file("/proc/self/comm", buf, sizeof buf) > 0 && !strcmp(buf, "a-very-long-thr\n"));

    pid_t ppid = -1;
    CHECK(proc_state(self, &ppid) == 'R' && ppid == 0);
    CHECK(read_file("/proc/self/stat", buf, sizeof buf) > 0 && !strncmp(buf, want, strlen(want)));
    snprintf(want, sizeof want, "\nPid:\t%d\n", self);
    CHECK(read_file("/proc/self/status", buf, sizeof buf) > 0 && strstr(buf, want) && strstr(buf, "\nVmRSS:"));
    CHECK(read_file("/proc/self/maps", buf, sizeof buf) > 0 && strstr(buf, " r-xp ")
          && strstr(buf, "/bin/procs\n") && strstr(buf, "[stack]\n") && strstr(buf, "[vdso]\n"));
    CHECK(read_file("/proc/self/limits", buf, sizeof buf) > 0 && strstr(buf, "Max open files            1024"));
    snprintf(path, sizeof path, "/proc/self/task/%d/stat", self);
    CHECK(access(path, R_OK) == 0);

    // Descriptor links name the file, and opening one reopens it.
    int fds[2];
    CHECK(pipe(fds) == 0);
    snprintf(path, sizeof path, "/proc/self/fd/%d", fds[0]);
    n = readlink(path, buf, 64);
    CHECK(n > 6 && !memcmp(buf, "pipe:[", 6));
    CHECK(write(fds[1], "via proc", 8) == 8);
    int again = open(path, O_RDONLY);
    CHECK(again >= 0 && read(again, buf, 8) == 8 && !memcmp(buf, "via proc", 8));
    close(again);
    int script = open("/script", O_RDONLY);
    snprintf(path, sizeof path, "/proc/self/fd/%d", script);
    CHECK(link_is(path, "/script"));
    close(script);
    int seen = 0;
    DIR *dir = opendir("/proc/self/fd");
    CHECK(dir != NULL);
    for (struct dirent *entry; dir && (entry = readdir(dir));)
        seen += entry->d_type == DT_LNK && atoi(entry->d_name) == fds[1];
    if (dir) closedir(dir);
    CHECK(seen == 1);

    struct statfs fs;
    CHECK(statfs("/proc", &fs) == 0 && fs.f_type == 0x9fa0);
    CHECK(statfs("/", &fs) == 0 && fs.f_type == 0xef53 && fs.f_blocks > 0);
    int status_fd = open("/proc/self/status", O_RDONLY);
    CHECK(fstatfs(status_fd, &fs) == 0 && fs.f_type == 0x9fa0);
    close(status_fd);

    // /proc takes no new entries, and writes only where Linux does.
    CHECK(open("/proc/self/stat", O_WRONLY) == -1 && errno == EACCES);
    char old_name[32] = {0}, new_name[32] = {0};
    int comm = open("/proc/self/comm", O_RDWR);
    CHECK(comm >= 0 && read(comm, old_name, sizeof(old_name) - 1) > 1);
    CHECK(write(comm, "renamed", 7) == 7 && pread(comm, new_name, sizeof(new_name) - 1, 0) == 8);
    CHECK(strcmp(new_name, "renamed\n") == 0);
    CHECK(write(comm, old_name, strlen(old_name) - 1) == (ssize_t)strlen(old_name) - 1);
    close(comm);
    CHECK(mkdir("/proc/new", 0755) == -1 && errno == EACCES);
    CHECK(open("/proc/self/missing", O_RDONLY) == -1 && errno == ENOENT);

    // chdir follows /proc/self to the process's own directory.
    snprintf(want, sizeof want, "/proc/%d", self);
    CHECK(chdir("/proc/self") == 0 && getcwd(buf, 64) && !strcmp(buf, want));
    CHECK(access("fd", X_OK) == 0 && chdir("/") == 0);

    // A child blocked in read shows as sleeping, with this process as parent.
    pid_t child = fork();
    if (child == 0) {
        close(fds[1]);
        char byte;
        _exit(read(fds[0], &byte, 1) == 1 ? 0 : 1);
    }
    char state = 0;
    for (int i = 0; i < 2000 && state != 'S'; i++) {
        state = proc_state(child, &ppid);
        if (state != 'S') usleep(1000);
    }
    CHECK(state == 'S' && ppid == self);
    snprintf(path, sizeof path, "/proc/%d/exe", child);
    CHECK(link_is(path, "/bin/procs"));
    CHECK(write(fds[1], "x", 1) == 1);
    int status = status_of(child);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    snprintf(path, sizeof path, "/proc/%d", child);
    CHECK(access(path, F_OK) == -1 && errno == ENOENT);
    close(fds[0]);
    close(fds[1]);

    // System-wide files.
    CHECK(read_file("/proc/meminfo", buf, sizeof buf) > 0 && !strncmp(buf, "MemTotal:", 9));
    double up = -1;
    CHECK(read_file("/proc/uptime", buf, sizeof buf) > 0 && sscanf(buf, "%lf", &up) == 1 && up >= 0);
    CHECK(read_file("/proc/sys/kernel/osrelease", buf, sizeof buf) > 0 && !strcmp(buf, "6.1.0-nano\n"));
    CHECK(read_file("/proc/cpuinfo", buf, sizeof buf) > 0 && strstr(buf, "processor\t: 0\n"));
    CHECK(read_file("/proc/mounts", buf, sizeof buf) > 0 && strstr(buf, "proc /proc proc"));
}

// Three generations cannot each have a private copy of this sparse mapping
// in the runner's 6 GiB private window. Only a few pages should be touched.
static void cow_checks(void) {
    const size_t page = 16384, size = 3UL << 30;
    int rw = PROT_READ | PROT_WRITE;
    unsigned char *p = mmap(NULL, size, rw, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(p != MAP_FAILED);
    if (p == MAP_FAILED) return;
    p[0] = 1;
    p[page] = 9;
    p[size - 1] = 2;
    CHECK(mprotect(p, page, PROT_READ) == 0);
    CHECK(mprotect(p + page, page, PROT_NONE) == 0);
    int gate[2];
    CHECK(pipe(gate) == 0);
    pid_t child = fork();
    if (child == 0) {
        char byte;
        if (read(gate[0], &byte, 1) != 1 || p[size - 1] != 2) _exit(1);
        if (getrandom(p, 1, 0) != -1 || errno != EFAULT) _exit(2);
        if (getrandom(p + page, 1, 0) != -1 || errno != EFAULT) _exit(2);
        if (mprotect(p, 2 * page, rw) != 0) _exit(3);
        if (p[page] != 9) _exit(3);
        p[0] = 3;
        p[page] = 10;
        // A syscall writes across two otherwise untouched private pages.
        if (read(gate[0], p + 3 * page - 16, 32) != 32 ||
            memcmp(p + 3 * page - 16, "0123456789abcdef0123456789abcdef", 32)) _exit(4);
        pid_t grandchild = fork();
        if (grandchild == 0) {
            if (p[0] != 3 || p[page] != 10 || p[size - 1] != 2) _exit(5);
            p[0] = 4;
            p[size - 1] = 5;
            _exit(0);
        }
        _exit(grandchild > 0 && status_of(grandchild) == 0 && p[0] == 3 && p[page] == 10 && p[size - 1] == 2 ? 0 : 6);
    }
    p[size - 1] = 7;
    CHECK(write(gate[1], "x0123456789abcdef0123456789abcdef", 33) == 33);
    CHECK(child > 0 && status_of(child) == 0);
    CHECK(p[0] == 1 && p[size - 1] == 7);
    CHECK(!memcmp(p + 3 * page - 16, (char[32]){0}, 32));
    CHECK(mprotect(p, 2 * page, rw) == 0);
    CHECK(p[page] == 9);
    p[0] = 8;
    p[page] = 11;
    CHECK(munmap(p, size) == 0);
    close(gate[0]);
    close(gate[1]);
}

// rt_sigtimedwait, kill permissions and zombies, and extended attributes,
// as Nix uses them when it builds as an unprivileged build user.
static void nix_checks(void) {
    sigset_t set, old;
    siginfo_t info;
    struct timespec brief = {0, 50 * 1000 * 1000};
    sigemptyset(&set);
    sigaddset(&set, SIGUSR1);
    sigaddset(&set, SIGCHLD);
    CHECK(sigprocmask(SIG_BLOCK, &set, &old) == 0);
    // A pending signal is taken at once; with none, the timeout ends the wait.
    raise(SIGUSR1);
    CHECK(sigtimedwait(&set, &info, &brief) == SIGUSR1 && info.si_signo == SIGUSR1);
    CHECK(sigtimedwait(&set, &info, &brief) == -1 && errno == EAGAIN);
    // Another process's signal wakes the wait and is taken, not handled.
    pid_t parent = getpid(), pid = fork();
    if (pid == 0) {
        nanosleep(&brief, 0);
        kill(parent, SIGUSR1);
        _exit(0);
    }
    CHECK(sigtimedwait(&set, &info, 0) == SIGUSR1 && info.si_pid == pid);
    // SIGCHLD is ignored by default, yet a wait that had it blocked gets it.
    CHECK(sigwaitinfo(&set, &info) == SIGCHLD && info.si_pid == pid);
    CHECK(status_of(pid) == 0);
    CHECK(sigprocmask(SIG_SETMASK, &old, 0) == 0);

    // An unprivileged process signals only its own uid's processes, so
    // kill(-1) skips the root-owned sleeper.
    pid_t sleeper = fork();
    if (sleeper == 0) {
        pause();
        _exit(0);
    }
    pid = fork();
    if (pid == 0) {
        if (setuid(30001) != 0) _exit(1);
        if (kill(parent, 0) != -1 || errno != EPERM) _exit(2);
        if (kill(-1, SIGKILL) != -1 || errno != EPERM) _exit(3);
        if (kill(getpid(), 0) != 0) _exit(4);
        _exit(0);
    }
    CHECK(status_of(pid) == 0);
    CHECK(kill(sleeper, SIGKILL) == 0);
    int status = status_of(sleeper);
    CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
    // A zombie, and its process group, can still be signalled.
    pid = fork();
    if (pid == 0) {
        setpgid(0, 0);
        _exit(0);
    }
    nanosleep(&brief, 0);
    CHECK(kill(pid, 0) == 0);
    CHECK(kill(-pid, SIGKILL) == 0);
    CHECK(status_of(pid) == 0);
    CHECK(kill(pid, 0) == -1 && errno == ESRCH);

    // Files carry no extended attributes and take none.
    char names[64];
    CHECK(llistxattr("/bin/procs", names, sizeof names) == 0);
    CHECK(listxattr("/bin/procs", names, sizeof names) == 0);
    CHECK(lgetxattr("/bin/procs", "user.x", names, sizeof names) == -1 && errno == ENODATA);
    CHECK(setxattr("/bin/procs", "user.x", "v", 1, 0) == -1 && errno == EOPNOTSUPP);
    CHECK(lremovexattr("/bin/procs", "user.x") == -1 && errno == ENODATA);
    CHECK(llistxattr("/missing", names, sizeof names) == -1 && errno == ENOENT);
    int fd = open("/bin/procs", O_RDONLY);
    CHECK(fd >= 0 && flistxattr(fd, names, sizeof names) == 0);
    close(fd);
    // Root changes the owner of a read-only file, leaving its mode alone.
    struct stat st;
    fd = open("/readonly", O_CREAT | O_WRONLY | O_TRUNC, 0444);
    CHECK(fd >= 0);
    close(fd);
    CHECK(lchown("/readonly", 123, 456) == 0);
    CHECK(lstat("/readonly", &st) == 0 && st.st_uid == 123 && st.st_gid == 456);
    CHECK((st.st_mode & 07777) == 0444);
    CHECK(unlink("/readonly") == 0);
}

int main(int argc, char **argv) {
    if (argc >= 2 && !strcmp(argv[1], "exec-child")) return exec_child();
    // The kernel runs /script as /bin/procs script-arg /script x.
    if (argc == 4 && !strcmp(argv[1], "script-arg"))
        return !strcmp(argv[2], "/script") && !strcmp(argv[3], "x") ? 9 : 1;

    pid_t self = getpid();
    CHECK(getppid() == 0);
    CHECK(getpgrp() == self);

    // The runner names the catalog app as argv[0] and AT_EXECFN.
    CHECK(auxv_ok(argv[0]));
    CHECK(hwcap_ok());
    CHECK(bare_handler_returns());

    // prctl: the thread name, dumpable flag, and no_new_privs.
    char name[16] = {0};
    CHECK(prctl(PR_SET_NAME, "a-very-long-thread-name") == 0);
    CHECK(prctl(PR_GET_NAME, name) == 0 && !strcmp(name, "a-very-long-thr"));
    CHECK(prctl(PR_GET_DUMPABLE) == 1);
    CHECK(prctl(PR_SET_DUMPABLE, 0) == 0 && prctl(PR_GET_DUMPABLE) == 0);
    CHECK(prctl(PR_SET_DUMPABLE, 1) == 0);
    CHECK(prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 0);
    CHECK(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0 && prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1);
    CHECK(prctl(0x7fff) == -1 && errno == EINVAL);

    proc_checks(argc, argv);

    // The environment a catalog app starts with.
    CHECK(getenv("HOME") && !strcmp(getenv("HOME"), "/"));
    CHECK(getenv("PATH") && !strcmp(getenv("PATH"), "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"));

    // The stack grows on demand within its 8 MiB, and overflowing it faults.
    CHECK(deep_call() == 64);
    pid_t deep = fork();
    if (deep == 0) _exit(recurse(0, 0));
    int deep_status = status_of(deep);
    CHECK(WIFSIGNALED(deep_status) && WTERMSIG(deep_status) == SIGSEGV);

    // Resource limits are stored, reported, and inherited.
    struct rlimit limit;
    CHECK(getrlimit(RLIMIT_STACK, &limit) == 0 && limit.rlim_cur == 8 << 20 && limit.rlim_max == RLIM_INFINITY);
    CHECK(getrlimit(RLIMIT_NOFILE, &limit) == 0 && limit.rlim_cur == 1024 && limit.rlim_max == 1024);
    limit.rlim_cur = 256;
    CHECK(setrlimit(RLIMIT_NOFILE, &limit) == 0);
    limit.rlim_max = 2048;
    CHECK(setrlimit(RLIMIT_NOFILE, &limit) < 0 && errno == EPERM);
    limit.rlim_cur = 300, limit.rlim_max = 200;
    CHECK(setrlimit(RLIMIT_CORE, &limit) < 0 && errno == EINVAL);
    CHECK(prlimit(0, RLIMIT_CORE, NULL, &limit) == 0 && limit.rlim_cur == 0);
    CHECK(prlimit(99999, RLIMIT_CORE, NULL, &limit) < 0 && errno == ESRCH);
    CHECK(getrlimit(99, &limit) < 0 && errno == EINVAL);
    pid_t limited = fork();
    if (limited == 0) _exit(getrlimit(RLIMIT_NOFILE, &limit) == 0 && limit.rlim_cur == 256 ? 4 : 1);
    int limited_status = status_of(limited);
    CHECK(WIFEXITED(limited_status) && WEXITSTATUS(limited_status) == 4);

    // Random bytes, usage, and system information.
    unsigned char random[32] = {0}, none[32] = {0};
    CHECK(getrandom(random, sizeof random, 0) == sizeof random && memcmp(random, none, sizeof random));
    CHECK(getrandom(random, 1, GRND_NONBLOCK | GRND_INSECURE) == 1);
    CHECK(getrandom(random, 1, 0x100) < 0 && errno == EINVAL);
    struct rusage usage;
    CHECK(getrusage(RUSAGE_SELF, &usage) == 0 && getrusage(RUSAGE_CHILDREN, &usage) == 0);
    CHECK(getrusage(5, &usage) < 0 && errno == EINVAL);
    struct sysinfo info;
    CHECK(sysinfo(&info) == 0 && info.totalram == 8UL << 30 && info.mem_unit == 1 && info.procs >= 1);

    // As PID 1, signals without a handler are discarded, SIGKILL included.
    CHECK(kill(self, SIGTERM) == 0 && kill(self, SIGKILL) == 0 && raise(SIGUSR1) == 0);
    signal(SIGUSR1, on_usr1);
    CHECK(raise(SIGUSR1) == 0 && usr1_seen);
    // A process timer interrupts pselect under its temporary signal mask.
    sigset_t blocked, previous;
    sigemptyset(&blocked);
    sigaddset(&blocked, SIGUSR1);
    CHECK(sigprocmask(SIG_BLOCK, &blocked, &previous) == 0);
    usr1_seen = 0;
    struct sigevent event = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGUSR1};
    timer_t timer;
    CHECK(timer_create(CLOCK_MONOTONIC, &event, &timer) == 0);
    struct itimerspec spec = {.it_value = {.tv_nsec = 10000000}};
    CHECK(timer_settime(timer, 0, &spec, NULL) == 0);
    struct timespec timeout = {.tv_sec = 2};
    CHECK(pselect(0, NULL, NULL, NULL, &timeout, &previous) == -1 && errno == EINTR);
    CHECK(usr1_seen && timer_delete(timer) == 0);
    CHECK(sigprocmask(SIG_SETMASK, &previous, NULL) == 0);
    signal(SIGUSR1, SIG_DFL);

    // Exit statuses, and the child's own view of its parent.
    pid_t pid = fork();
    if (pid == 0) _exit(getppid() == self ? 3 : 1);
    CHECK(pid > self);
    int status = status_of(pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 3);

    // Stop and continue reports are consumed once and never reap the child.
    pid = fork();
    if (pid == 0) {
        raise(SIGSTOP);
        for (;;) {}
    }
    CHECK(waitpid(pid, &status, WUNTRACED) == pid && WIFSTOPPED(status) && WSTOPSIG(status) == SIGSTOP);
    CHECK(waitpid(pid, &status, WUNTRACED | WNOHANG) == 0);
    CHECK(kill(pid, SIGCONT) == 0);
    CHECK(waitpid(pid, &status, WCONTINUED) == pid && WIFCONTINUED(status));
    CHECK(kill(pid, SIGTSTP) == 0);
    CHECK(waitpid(pid, &status, WUNTRACED) == pid && WSTOPSIG(status) == SIGTSTP);
    CHECK(kill(pid, SIGKILL) == 0);
    status = status_of(pid);
    CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);

    // The child writes to a copy of memory, heap included, and reports
    // through a shared pipe.
    char *heap = malloc(100000);
    strcpy(heap, "heap");
    int fds[2];
    CHECK(pipe(fds) == 0);
    pid = fork();
    if (pid == 0) {
        shared = 2;
        strcpy(heap, "HEAP");
        char report[8] = {(char)('0' + shared)};
        memcpy(report + 1, heap, 5);
        _exit(write(fds[1], report, 6) == 6 ? 0 : 1);
    }
    char report[8] = {0};
    CHECK(read(fds[0], report, sizeof report) == 6 && !strcmp(report, "2HEAP"));
    CHECK(shared == 1 && !strcmp(heap, "heap"));
    CHECK(status_of(pid) == 0);

    // read copies into a page still shared copy-on-write with a live child,
    // at an odd address, without the process ever storing to it itself.
    unsigned char *odd = mmap(NULL, 16384, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(odd != MAP_FAILED);
    odd[0] = 7;
    int gate[2];
    CHECK(pipe(gate) == 0);
    pid = fork();
    if (pid == 0) {
        char byte;
        _exit(read(gate[0], &byte, 1) == 1 && odd[0] == 7 && odd[1] == 0 ? 0 : 1);
    }
    CHECK(write(fds[1], "abc", 3) == 3);
    CHECK(read(fds[0], odd + 1, 3) == 3 && !memcmp(odd, "\7abc", 4));
    CHECK(write(gate[1], "x", 1) == 1);
    CHECK(status_of(pid) == 0);
    close(gate[0]);
    close(gate[1]);
    munmap(odd, 16384);

    // A fault ends the child as if by SIGSEGV.
    pid = fork();
    if (pid == 0) *(volatile int *)8 = 1;
    status = status_of(pid);
    CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGSEGV);

    // WNOHANG while the child blocks on the pipe, which our close ends.
    pid = fork();
    if (pid == 0) {
        close(fds[1]);
        char byte;
        _exit(read(fds[0], &byte, 1) == 0 ? 0 : 1);
    }
    CHECK(waitpid(pid, &status, WNOHANG) == 0);
    CHECK(kill(pid, 0) == 0);
    close(fds[1]);
    CHECK(status_of(pid) == 0);
    close(fds[0]);

    // A child that is already gone stays collectable, and signalable.
    pid = fork();
    if (pid == 0) _exit(4);
    nanosleep(&(struct timespec){0, 50000000}, NULL);
    CHECK(kill(pid, 0) == 0);
    status = status_of(pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 4);
    CHECK(wait(NULL) == -1 && errno == ECHILD);

    // Process groups: waiting on a group collects its member.
    pid = fork();
    if (pid == 0) {
        nanosleep(&(struct timespec){0, 20000000}, NULL);
        _exit(getpgrp() == getpid() ? 6 : 1);
    }
    CHECK(setpgid(pid, pid) == 0 && getpgid(pid) == pid);
    CHECK(waitpid(-pid, &status, 0) == pid && WEXITSTATUS(status) == 6);

    // Orphans pass to PID 1: one still running, one that has already exited
    // when its parent does, and one ended by its parent-death signal.
    int report_fds[2];
    CHECK(pipe(report_fds) == 0);
    pid = fork();
    if (pid == 0) {
        pid_t running = fork();
        if (running == 0) {
            nanosleep(&(struct timespec){0, 50000000}, NULL);
            _exit(getppid() == 1 ? 11 : 1);
        }
        pid_t done = fork();
        if (done == 0) _exit(13);
        int ready[2];
        pipe(ready);
        pid_t doomed = fork();
        if (doomed == 0) {
            signal(SIGUSR2, exit_12);
            prctl(PR_SET_PDEATHSIG, SIGUSR2);
            int deathsig = 0;
            prctl(PR_GET_PDEATHSIG, &deathsig);
            write(ready[1], "r", 1);
            if (deathsig == SIGUSR2) for (;;) pause();
            _exit(1);
        }
        char byte;
        read(ready[0], &byte, 1);
        nanosleep(&(struct timespec){0, 20000000}, NULL);  // Let done exit.
        pid_t pids[3] = {running, done, doomed};
        write(report_fds[1], pids, sizeof pids);
        _exit(0);
    }
    CHECK(status_of(pid) == 0);
    pid_t orphans[3] = {0};
    CHECK(read(report_fds[0], orphans, sizeof orphans) == sizeof orphans);
    close(report_fds[0]);
    close(report_fds[1]);
    status = status_of(orphans[0]);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 11);
    status = status_of(orphans[1]);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 13);
    status = status_of(orphans[2]);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 12);
    CHECK(wait(NULL) == -1 && errno == ECHILD);

    // execve with an environment and close-on-exec descriptors.
    int file = open("/bin/procs", O_RDONLY);
    CHECK(dup3(file, 5, O_CLOEXEC) == 5 && dup2(file, 6) == 6);
    close(file);
    char *child_argv[] = {"procs", "exec-child", NULL};
    char *child_env[] = {"NANO_TEST=1", NULL};
    pid = fork();
    if (pid == 0) {
        execve("/bin/procs", child_argv, child_env);
        _exit(1);
    }
    status = status_of(pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 7);

    // posix_spawn uses clone with CLONE_VM | CLONE_VFORK.
    CHECK(posix_spawn(&pid, "/bin/procs", NULL, NULL, child_argv, child_env) == 0);
    status = status_of(pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 7);

    pid = vfork();
    if (pid == 0) _exit(5);
    status = status_of(pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 5);

    // Scripts run their #! interpreter.
    pid = fork();
    if (pid == 0) {
        execv("/script", (char *[]){"/script", "x", NULL});
        _exit(1);
    }
    status = status_of(pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 9);

    // Failed execs return.
    CHECK(execv("/notexec", child_argv) == -1 && errno == EACCES);
    CHECK(execv("/missing", child_argv) == -1 && errno == ENOENT);
    CHECK(execv("/bin", child_argv) == -1 && errno == EACCES);

    // The program break grows and shrinks.
    long base = syscall(SYS_brk, 0);
    CHECK(base > 0);
    CHECK(syscall(SYS_brk, base + 100000) == base + 100000);
    memset((void *)base, 0x5a, 100000);
    CHECK(syscall(SYS_brk, base + 10) == base + 10);
    cow_checks();
    nix_checks();

    if (failures) return 1;
    printf("process checks passed\n");
    return 0;
}
