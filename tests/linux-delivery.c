// Signal delivery under musl: handlers and their frames, masks, alternate
// stacks, faults, EINTR and restarts, sigsuspend, SIGCHLD, SIGPIPE, and
// signals that end other processes, running or blocked.
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

static volatile sig_atomic_t hits, last_sig, last_code, blocked_inside;
static volatile pid_t last_pid;
static volatile void *last_addr;
static volatile uintptr_t handler_sp;
static volatile pid_t handler_tid;

static void on_signal(int sig, siginfo_t *info, void *context) {
    sigset_t now;
    sigprocmask(SIG_SETMASK, 0, &now);
    blocked_inside = sigismember(&now, sig);
    hits++;
    last_sig = sig;
    last_code = info->si_code;
    last_pid = info->si_pid;
    last_addr = info->si_addr;
    handler_sp = (uintptr_t)&now;
    handler_tid = gettid();
    (void)context;
}

static int handle(int sig, int flags) {
    struct sigaction act = {0};
    act.sa_sigaction = on_signal;
    act.sa_flags = SA_SIGINFO | flags;
    return sigaction(sig, &act, 0);
}

static sigjmp_buf escape;

static void on_fault(int sig, siginfo_t *info, void *context) {
    last_sig = sig;
    last_addr = info->si_addr;
    last_code = info->si_code;
    (void)context;
    siglongjmp(escape, 1);
}

// Skips the faulting instruction by editing the saved pc, as Go's runtime
// edits contexts, then returns through rt_sigreturn.
static void skip_fault(int sig, siginfo_t *info, void *context) {
    ucontext_t *uc = context;
    last_sig = sig;
    last_addr = (void *)uc->uc_mcontext.fault_address;
    uc->uc_mcontext.pc += 4;
    uc->uc_mcontext.regs[0] = 1234;
    (void)info;
}

static void clobber_fp(int sig) {
    // Changes FP registers that the interrupted code relies on.
    volatile double x = sig * 3.5;
    asm volatile("fmov d8, #1.0\n fmov d0, #2.0\n fmov d16, #3.0" ::: "d0", "d8", "d16");
    (void)x;
}

static int status_of(pid_t pid) {
    int status;
    if (waitpid(pid, &status, 0) != pid) return -1;
    return status;
}

static int basics(void) {
    // A handler runs with its signal blocked and gets siginfo; the mask
    // comes back afterwards.
    if (handle(SIGUSR1, 0)) return 1;
    raise(SIGUSR1);
    if (hits != 1 || last_sig != SIGUSR1 || last_code != SI_TKILL || last_pid != getpid()) return 2;
    if (!blocked_inside) return 3;
    sigset_t set, old;
    sigprocmask(SIG_SETMASK, 0, &old);
    if (sigismember(&old, SIGUSR1)) return 4;
    // A blocked signal waits, shows as pending, and arrives on unblock.
    sigemptyset(&set);
    sigaddset(&set, SIGUSR1);
    sigprocmask(SIG_BLOCK, &set, 0);
    kill(getpid(), SIGUSR1);
    if (hits != 1) return 5;
    sigset_t pending;
    if (sigpending(&pending) || !sigismember(&pending, SIGUSR1)) return 6;
    sigprocmask(SIG_UNBLOCK, &set, 0);
    if (hits != 2 || last_code != SI_USER) return 7;
    // SA_NODEFER leaves the signal open inside its handler.
    handle(SIGUSR2, SA_NODEFER);
    raise(SIGUSR2);
    if (hits != 3 || blocked_inside) return 8;
    // Ignored signals vanish, even when sent while blocked and then ignored.
    signal(SIGUSR2, SIG_IGN);
    raise(SIGUSR2);
    sigaddset(&set, SIGUSR2);
    sigprocmask(SIG_BLOCK, &set, 0);
    handle(SIGUSR2, 0);
    raise(SIGUSR2);
    signal(SIGUSR2, SIG_IGN);
    sigprocmask(SIG_UNBLOCK, &set, 0);
    if (hits != 3) return 9;
    // SA_RESETHAND runs the handler once.
    handle(SIGUSR2, SA_RESETHAND);
    raise(SIGUSR2);
    struct sigaction now;
    sigaction(SIGUSR2, 0, &now);
    if (hits != 4 || now.sa_handler != SIG_DFL) return 10;
    // FP registers survive a handler that changes them.
    signal(SIGUSR2, clobber_fp);
    volatile double before = 1.25;
    double kept = before * 3;
    raise(SIGUSR2);
    if (kept != 3.75) return 11;
    // An alternate stack hosts SA_ONSTACK handlers.
    static char stack[64 * 1024];
    stack_t ss = { .ss_sp = stack, .ss_size = sizeof stack };
    if (sigaltstack(&ss, 0)) return 12;
    handle(SIGUSR1, SA_ONSTACK);
    raise(SIGUSR1);
    if (handler_sp < (uintptr_t)stack || handler_sp >= (uintptr_t)stack + sizeof stack) return 13;
    ss.ss_flags = SS_DISABLE;
    sigaltstack(&ss, 0);
    return 0;
}

static int faults(void) {
    // A fault goes to a handler with the address, and can be escaped.
    struct sigaction act = {0};
    act.sa_sigaction = on_fault;
    act.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &act, 0);
    volatile int *bad = (int *)0x10;
    if (sigsetjmp(escape, 1) == 0) {
        (void)*bad;
        return 20;
    }
    if (last_sig != SIGSEGV || last_addr != (void *)0x10 || last_code != SEGV_MAPERR) return 21;
    // A handler that edits the saved context resumes where it says.
    act.sa_sigaction = skip_fault;
    sigaction(SIGSEGV, &act, 0);
    long result;
    asm volatile("mov x0, #0\n ldr x1, [%1]\n mov %0, x0" : "=r"(result) : "r"(0x20L) : "x0", "x1");
    if (result != 1234 || last_addr != (void *)0x20) return 22;
    // A blocked fault signal kills anyway, as SIGSEGV.
    pid_t pid = fork();
    if (pid == 0) {
        sigset_t all;
        sigfillset(&all);
        sigprocmask(SIG_BLOCK, &all, 0);
        (void)*bad;
        _exit(0);
    }
    int status = status_of(pid);
    if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGSEGV) return 23;
    // An illegal instruction raises SIGILL.
    pid = fork();
    if (pid == 0) {
        asm volatile(".inst 0x00000000");
        _exit(0);
    }
    status = status_of(pid);
    if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGILL) return 24;
    signal(SIGSEGV, SIG_DFL);
    return 0;
}

// Sends sig to the parent after a pause, then exits.
static pid_t later(int sig, int milliseconds) {
    pid_t parent = getpid(), pid = fork();
    if (pid == 0) {
        struct timespec pause = { 0, milliseconds * 1000000L };
        nanosleep(&pause, 0);
        kill(parent, sig);
        _exit(0);
    }
    return pid;
}

static int interruptions(void) {
    int fds[2];
    char byte;
    // A blocking read ends with EINTR for a handler without SA_RESTART...
    handle(SIGUSR1, 0);
    pipe(fds);
    pid_t pid = later(SIGUSR1, 50);
    hits = 0;
    if (read(fds[0], &byte, 1) != -1 || errno != EINTR || hits != 1) return 30;
    status_of(pid);
    // ...and restarts with it, then sees the data written afterwards.
    handle(SIGUSR1, SA_RESTART);
    pid_t parent = getpid();
    pid = fork();
    if (pid == 0) {
        struct timespec pause = { 0, 50000000 };
        nanosleep(&pause, 0);
        kill(parent, SIGUSR1);
        nanosleep(&pause, 0);
        write(fds[1], "x", 1);
        _exit(0);
    }
    if (read(fds[0], &byte, 1) != 1 || byte != 'x' || hits != 2) return 31;
    status_of(pid);
    // Sleeps report EINTR and the time left.
    pid = later(SIGUSR1, 50);
    struct timespec nap = { 5, 0 }, left = { 0, 0 };
    if (nanosleep(&nap, &left) != -1 || errno != EINTR || left.tv_sec < 3) return 32;
    status_of(pid);
    // waitpid restarts after SA_RESTART and still collects the child.
    pid = later(SIGUSR1, 50);
    int status;
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || hits != 4) return 33;
    // ppoll applies its mask only while it waits.
    sigset_t set, empty;
    sigemptyset(&set);
    sigemptyset(&empty);
    sigaddset(&set, SIGUSR1);
    sigprocmask(SIG_BLOCK, &set, 0);
    pid = later(SIGUSR1, 50);
    struct pollfd entry = { fds[0], POLLIN, 0 };
    if (ppoll(&entry, 1, 0, &empty) != -1 || errno != EINTR || hits != 5) return 34;
    sigset_t now;
    sigprocmask(SIG_SETMASK, 0, &now);
    if (!sigismember(&now, SIGUSR1)) return 35;
    status_of(pid);
    // sigsuspend waits for SIGCHLD from an exiting child.
    sigaddset(&set, SIGCHLD);
    sigprocmask(SIG_BLOCK, &set, 0);
    handle(SIGCHLD, 0);
    pid = fork();
    if (pid == 0) _exit(5);
    if (sigsuspend(&empty) != -1 || errno != EINTR || last_sig != SIGCHLD || last_pid != pid) return 36;
    if (last_code != CLD_EXITED) return 37;
    status_of(pid);
    sigprocmask(SIG_UNBLOCK, &set, 0);
    signal(SIGCHLD, SIG_DFL);
    close(fds[0]);
    close(fds[1]);
    return 0;
}

static void *napper(void *unused) {
    struct timespec nap = { 5, 0 };
    int result = nanosleep(&nap, 0);
    (void)unused;
    return (void *)(intptr_t)(result == -1 && errno == EINTR && handler_tid == gettid());
}

static volatile sig_atomic_t stop_spinning;
static void on_stop(int sig) { stop_spinning = sig; }

static int other_processes(void) {
    // A thread-directed signal interrupts that thread's sleep.
    handle(SIGUSR2, 0);
    pthread_t thread;
    pthread_create(&thread, 0, napper, 0);
    struct timespec pause = { 0, 50000000 };
    nanosleep(&pause, 0);
    pthread_kill(thread, SIGUSR2);
    void *ok;
    pthread_join(thread, &ok);
    if (!ok) return 40;
    // Default actions end children: blocked in a sleep, or busy running.
    pid_t pid = fork();
    if (pid == 0) {
        struct timespec nap = { 5, 0 };
        nanosleep(&nap, 0);
        _exit(0);
    }
    nanosleep(&pause, 0);
    kill(pid, SIGTERM);
    int status = status_of(pid);
    if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGTERM) return 41;
    pid = fork();
    if (pid == 0) for (;;) {}
    nanosleep(&pause, 0);
    kill(pid, SIGKILL);
    status = status_of(pid);
    if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) return 42;
    // A running child's handler runs between instructions.
    pid = fork();
    if (pid == 0) {
        signal(SIGINT, on_stop);
        while (!stop_spinning) {}
        _exit(stop_spinning);
    }
    nanosleep(&pause, 0);
    kill(pid, SIGINT);
    status = status_of(pid);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != SIGINT) return 43;
    // A child blocked reading a pipe dies from SIGTERM, and the parent
    // hears SIGCHLD with CLD_KILLED.
    int fds[2];
    pipe(fds);
    handle(SIGCHLD, 0);
    pid = fork();
    if (pid == 0) {
        char byte;
        read(fds[0], &byte, 1);
        _exit(0);
    }
    nanosleep(&pause, 0);
    kill(pid, SIGTERM);
    status = status_of(pid);
    if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGTERM) return 44;
    if (last_sig != SIGCHLD || last_code != CLD_KILLED) return 45;
    signal(SIGCHLD, SIG_DFL);
    // Writing to a pipe nobody reads raises SIGPIPE, or fails with EPIPE
    // when it is ignored.
    close(fds[0]);
    pid = fork();
    if (pid == 0) {
        write(fds[1], "x", 1);
        _exit(0);
    }
    status = status_of(pid);
    if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGPIPE) return 46;
    signal(SIGPIPE, SIG_IGN);
    if (write(fds[1], "x", 1) != -1 || errno != EPIPE) return 47;
    close(fds[1]);
    // A parent ignoring SIGCHLD leaves no child to wait for.
    signal(SIGCHLD, SIG_IGN);
    pid = fork();
    if (pid == 0) _exit(0);
    if (waitpid(pid, &status, 0) != -1 || errno != ECHILD) return 48;
    signal(SIGCHLD, SIG_DFL);
    // abort() ends the process with SIGABRT.
    pid = fork();
    if (pid == 0) abort();
    status = status_of(pid);
    if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGABRT) return 49;
    return 0;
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

int main(void) {
    int status = basics();
    if (!status && !bare_handler_returns()) status = 60;
    if (!status) status = faults();
    if (!status) status = interruptions();
    if (!status) status = other_processes();
    if (status) {
        printf("delivery check %d failed\n", status);
        return status;
    }
    puts("delivery checks passed");
    return 0;
}
