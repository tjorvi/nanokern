// Signals without the host service: handlers with their siginfo and FP
// state, masks, sigsuspend and sigtimedwait, restarting or interrupting
// blocked calls, deaths by signal, SIGCHLD, SIGPIPE, caught faults, the
// alternate stack, waitid, and process groups and sessions. It runs as PID
// 1 from a guest volume, so default actions are tried on children.
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/select.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int failures;
#define CHECK(cond) do { if (!(cond)) { printf("failed: %s (line %d, errno %d)\n", #cond, __LINE__, errno); failures++; } } while (0)

static volatile sig_atomic_t hits, last_sig, last_code, last_pid, last_status;
static volatile void *last_address;

static void handler(int sig, siginfo_t *info, void *context) {
    (void)context;
    hits++;
    last_sig = sig;
    last_code = info->si_code;
    last_pid = info->si_pid;
    last_status = info->si_status;
    last_address = info->si_addr;
}

static void catch(int sig, int flags) {
    struct sigaction sa = { 0 };
    sa.sa_sigaction = handler;
    sa.sa_flags = SA_SIGINFO | flags;
    sigemptyset(&sa.sa_mask);
    sigaction(sig, &sa, 0);
}

// An action without SA_RESTORER, as Go's runtime sets them: the handler
// returns through the vDSO.
static void catch_bare(int sig) {
    struct { void *handler; unsigned long flags; void *restorer; unsigned long mask; } sa = { handler, SA_SIGINFO, 0, 0 };
    syscall(SYS_rt_sigaction, sig, &sa, 0, 8);
}

static void reset(int sig) { signal(sig, SIG_DFL); }

static void block(int sig, int how) {
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, sig);
    sigprocmask(how, &set, 0);
}

static void pause_ms(int ms) {
    struct timespec t = { 0, ms * 1000000L };
    nanosleep(&t, 0);
}

// Waits for a child and returns its wait status.
static int reap(pid_t pid) {
    int status = -1;
    while (waitpid(pid, &status, 0) == -1 && errno == EINTR) {}
    return status;
}

// The handler uses FP registers; the interrupted code's must survive.
static volatile double fp_seen;
static void fp_handler(int sig) {
    volatile double x = 1.5;
    for (int i = 0; i < 10; i++) x = x * 3.25 + sig;
    fp_seen = x;
}

static sigjmp_buf escape;
static void fault_handler(int sig, siginfo_t *info, void *context) {
    (void)context;
    last_sig = sig;
    last_address = info->si_addr;
    siglongjmp(escape, 1);
}

static char altstack[65536];
static volatile int on_altstack;
static void altstack_handler(int sig) {
    (void)sig;
    char here;
    on_altstack = &here >= altstack && &here < altstack + sizeof altstack;
}

static volatile int nested_order[4], nested_n;
static void nested_handler(int sig) {
    nested_order[nested_n++] = sig;
    if (sig == SIGUSR1) raise(SIGUSR2); // Blocked by the action's mask until it returns.
}

static void *blocked_reader(void *arg) {
    int fd = *(int *)arg;
    char c;
    long n = read(fd, &c, 1);
    return (void *)(n == -1 && errno == EINTR ? 1L : 0L);
}

// ppoll, pselect6 and epoll_pwait wait with a mask of their own: a signal it
// lets through ends the wait, whether it came before or during, and the
// thread's mask is back in the handler's return and after the call.
static int masked_wait(int kind, int fd, int epoll, long ms, const sigset_t *mask) {
    struct timespec t = {ms / 1000, ms % 1000 * 1000000};
    struct pollfd p = {fd, POLLIN, 0};
    struct epoll_event event;
    fd_set set;
    FD_ZERO(&set);
    FD_SET(fd, &set);
    if (kind == 0) return ppoll(&p, 1, &t, mask);
    if (kind == 1) return pselect(fd + 1, &set, 0, 0, &t, mask);
    return epoll_pwait(epoll, &event, 1, ms, mask);
}

static void masked_waits(void) {
    int fds[2], epoll = epoll_create1(0);
    CHECK(pipe(fds) == 0);
    struct epoll_event event = {.events = EPOLLIN};
    CHECK(epoll_ctl(epoll, EPOLL_CTL_ADD, fds[0], &event) == 0);
    sigset_t blocked, open, now;
    sigemptyset(&open);
    sigemptyset(&blocked);
    sigaddset(&blocked, SIGCHLD);
    sigaddset(&blocked, SIGUSR1);
    CHECK(sigprocmask(SIG_BLOCK, &blocked, 0) == 0);
    struct sigaction action = {.sa_sigaction = handler, .sa_flags = SA_SIGINFO | SA_RESTART};
    CHECK(sigaction(SIGCHLD, &action, 0) == 0 && sigaction(SIGUSR1, &action, 0) == 0);
    for (int kind = 0; kind < 3; kind++) {
        // A child's exit before the wait, during it, and with no timeout.
        for (int when = 0; when < 3; when++) {
            hits = 0;
            pid_t pid = fork();
            if (pid == 0) { if (when == 1) usleep(30000); _exit(0); }
            if (when != 1) usleep(30000);
            CHECK(hits == 0);
            errno = 0;
            CHECK(masked_wait(kind, fds[0], epoll, when == 2 ? 0 : 5000, &open) == -1 && errno == EINTR);
            CHECK(hits == 1 && last_sig == SIGCHLD);
            CHECK(sigprocmask(0, 0, &now) == 0 && sigismember(&now, SIGCHLD) == 1 && sigismember(&now, SIGUSR1) == 1);
            CHECK(waitpid(pid, 0, 0) == pid);
        }
        // Blocked by the call's mask too, it stays pending past the wait.
        hits = 0;
        raise(SIGUSR1);
        CHECK(masked_wait(kind, fds[0], epoll, 20, &blocked) == 0 && hits == 0);
        CHECK(sigpending(&now) == 0 && sigismember(&now, SIGUSR1) == 1);
        // A descriptor that is ready comes first, and the signal stays.
        CHECK(write(fds[1], "x", 1) == 1);
        CHECK(masked_wait(kind, fds[0], epoll, 5000, &open) == 1 && hits == 0);
        char c;
        CHECK(read(fds[0], &c, 1) == 1);
        CHECK(masked_wait(kind, fds[0], epoll, 5000, &open) == -1 && errno == EINTR && hits == 1 && last_sig == SIGUSR1);
        // An ignored signal does not end the wait, and the mask goes back.
        signal(SIGUSR2, SIG_IGN);
        pid_t parent = getpid(), pid = fork();
        if (pid == 0) { usleep(10000); kill(parent, SIGUSR2); usleep(20000); if (write(fds[1], "y", 1) != 1) _exit(1); _exit(0); }
        sigset_t child;
        sigemptyset(&child);
        sigaddset(&child, SIGCHLD);
        CHECK(masked_wait(kind, fds[0], epoll, 5000, &child) == 1);
        CHECK(read(fds[0], &c, 1) == 1 && waitpid(pid, 0, 0) == pid);
        CHECK(sigprocmask(0, 0, &now) == 0 && sigismember(&now, SIGUSR1) == 1);
        // Leave no SIGCHLD behind.
        while (sigpending(&now) == 0 && sigismember(&now, SIGCHLD)) sigsuspend(&open);
    }
    // As make -j does it: blocked, then only open while it waits.
    for (int i = 0; i < 200; i++) {
        hits = 0;
        pid_t pid = fork();
        if (pid == 0) _exit(0);
        CHECK(masked_wait(i % 3, fds[0], epoll, 5000, &open) == -1 && errno == EINTR && hits == 1);
        CHECK(waitpid(pid, 0, 0) == pid);
    }
    CHECK(syscall(SYS_ppoll, 0, 0, 0, &open, 4) == -1 && errno == EINVAL);
    CHECK(syscall(SYS_ppoll, 0, 0, 0, (void *)8, 8) == -1 && errno == EFAULT);
    close(epoll);
    close(fds[0]);
    close(fds[1]);
    signal(SIGCHLD, SIG_DFL);
    signal(SIGUSR1, SIG_DFL);
    signal(SIGUSR2, SIG_DFL);
    CHECK(sigprocmask(SIG_UNBLOCK, &blocked, 0) == 0);
}

// More processes ending at once than the kernel's queue of notices held.
static void many_exits(void) {
    pid_t group = 0;
    int made = 0, reaped = 0;
    for (; made < 600; made++) {
        pid_t p = fork();
        if (p == 0) for (;;) pause();
        if (p < 0) break;
        if (!group) group = p;
        setpgid(p, group);
    }
    CHECK(made == 600);
    if (group) kill(-group, SIGKILL);
    while (wait(0) > 0) reaped++;
    CHECK(reaped == made);
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    many_exits();

    // A handler runs for a signal the process sends itself, with siginfo.
    catch(SIGUSR1, 0);
    CHECK(raise(SIGUSR1) == 0);
    CHECK(hits == 1 && last_sig == SIGUSR1 && last_code == SI_TKILL && last_pid == getpid());
    CHECK(kill(getpid(), SIGUSR1) == 0);
    CHECK(hits == 2 && last_code == SI_USER);

    catch_bare(SIGUSR1);
    CHECK(raise(SIGUSR1) == 0);
    CHECK(hits == 3 && last_code == SI_TKILL);
    catch_bare(SIGCHLD);
    if (fork() == 0) _exit(0);
    while (wait(0) == -1 && errno == EINTR) {}
    CHECK(hits == 4 && last_sig == SIGCHLD);
    reset(SIGCHLD);
    catch(SIGUSR1, 0);

    // A blocked signal waits, shows as pending, and runs when unblocked.
    hits = 0;
    block(SIGUSR1, SIG_BLOCK);
    raise(SIGUSR1);
    CHECK(hits == 0);
    sigset_t pending;
    CHECK(sigpending(&pending) == 0 && sigismember(&pending, SIGUSR1));
    block(SIGUSR1, SIG_UNBLOCK);
    CHECK(hits == 1);
    CHECK(sigpending(&pending) == 0 && !sigismember(&pending, SIGUSR1));

    // Ignoring a pending signal discards it.
    block(SIGUSR1, SIG_BLOCK);
    raise(SIGUSR1);
    signal(SIGUSR1, SIG_IGN);
    CHECK(sigpending(&pending) == 0 && !sigismember(&pending, SIGUSR1));
    catch(SIGUSR1, 0);
    block(SIGUSR1, SIG_UNBLOCK);
    CHECK(hits == 1);

    // The action's mask holds a second signal until the first handler returns.
    struct sigaction sa = { 0 };
    sa.sa_handler = nested_handler;
    sigemptyset(&sa.sa_mask);
    sigaddset(&sa.sa_mask, SIGUSR2);
    sigaction(SIGUSR1, &sa, 0);
    sigaction(SIGUSR2, &sa, 0);
    raise(SIGUSR1);
    CHECK(nested_n == 2 && nested_order[0] == SIGUSR1 && nested_order[1] == SIGUSR2);

    // FP registers survive a handler that uses its own.
    signal(SIGUSR2, fp_handler);
    volatile double before = 2.0 / 3.0;
    double kept = before * 7.0;
    raise(SIGUSR2);
    CHECK(kept == before * 7.0 && fp_seen != 0);

    // A fault reaches a handler with its address, which can jump out.
    struct sigaction fault = { 0 };
    fault.sa_sigaction = fault_handler;
    fault.sa_flags = SA_SIGINFO | SA_NODEFER;
    sigaction(SIGSEGV, &fault, 0);
    if (sigsetjmp(escape, 1) == 0) {
        *(volatile int *)16 = 1;
        CHECK(0);
    }
    CHECK(last_sig == SIGSEGV && last_address == (void *)16);
    reset(SIGSEGV);

    // SA_ONSTACK runs the handler on the alternate stack.
    stack_t ss = { .ss_sp = altstack, .ss_size = sizeof altstack, .ss_flags = 0 };
    CHECK(sigaltstack(&ss, 0) == 0);
    struct sigaction onstack = { 0 };
    onstack.sa_handler = altstack_handler;
    onstack.sa_flags = SA_ONSTACK;
    sigaction(SIGUSR2, &onstack, 0);
    raise(SIGUSR2);
    CHECK(on_altstack);
    ss.ss_flags = SS_DISABLE;
    CHECK(sigaltstack(&ss, 0) == 0);

    // sigsuspend waits with a temporary mask; the handler runs and the old
    // mask comes back.
    catch(SIGUSR1, 0);
    hits = 0;
    block(SIGUSR1, SIG_BLOCK);
    pid_t parent = getpid();
    pid_t pid = fork();
    if (pid == 0) {
        pause_ms(20);
        kill(parent, SIGUSR1);
        _exit(0);
    }
    sigset_t none;
    sigemptyset(&none);
    CHECK(sigsuspend(&none) == -1 && errno == EINTR && hits == 1 && last_pid == pid);
    sigset_t now;
    sigprocmask(SIG_BLOCK, 0, &now);
    CHECK(sigismember(&now, SIGUSR1));
    CHECK(WIFEXITED(reap(pid)));

    // sigtimedwait takes a blocked signal without a handler running.
    hits = 0;
    pid = fork();
    if (pid == 0) {
        pause_ms(20);
        kill(parent, SIGUSR1);
        _exit(0);
    }
    sigset_t wanted;
    sigemptyset(&wanted);
    sigaddset(&wanted, SIGUSR1);
    siginfo_t info;
    CHECK(sigwaitinfo(&wanted, &info) == SIGUSR1 && info.si_pid == pid && hits == 0);
    struct timespec zero = { 0, 0 };
    CHECK(sigtimedwait(&wanted, &info, &zero) == -1 && errno == EAGAIN);
    struct timespec brief = { 0, 20000000 };
    CHECK(sigtimedwait(&wanted, &info, &brief) == -1 && errno == EAGAIN);
    CHECK(WIFEXITED(reap(pid)));
    block(SIGUSR1, SIG_UNBLOCK);

    // A blocked pipe read: SA_RESTART restarts it, otherwise -EINTR.
    for (int restart = 0; restart < 2; restart++) {
        int fds[2];
        CHECK(pipe(fds) == 0);
        pid = fork();
        if (pid == 0) {
            catch(SIGUSR1, restart ? SA_RESTART : 0);
            hits = 0;
            char c = 0;
            long n = read(fds[0], &c, 1);
            if (restart) _exit(n == 1 && c == 'x' && hits == 1 ? 0 : 1);
            _exit(n == -1 && errno == EINTR && hits == 1 ? 0 : 1);
        }
        pause_ms(30);
        CHECK(kill(pid, SIGUSR1) == 0);
        pause_ms(30);
        CHECK(write(fds[1], "x", 1) == 1);
        int status = reap(pid);
        CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
        close(fds[0]);
        close(fds[1]);
    }

    // A thread blocked in a read, interrupted by pthread_kill.
    {
        int fds[2];
        CHECK(pipe(fds) == 0);
        pthread_t thread;
        CHECK(pthread_create(&thread, 0, blocked_reader, &fds[0]) == 0);
        pause_ms(30);
        CHECK(pthread_kill(thread, SIGUSR1) == 0);
        void *result;
        CHECK(pthread_join(thread, &result) == 0 && result == (void *)1);
        close(fds[0]);
        close(fds[1]);
    }

    // Default actions end children: a pause, a sleep, and a busy loop.
    pid = fork();
    if (pid == 0) { pause(); _exit(1); }
    pause_ms(20);
    CHECK(kill(pid, SIGTERM) == 0);
    int status = reap(pid);
    CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM);
    pid = fork();
    if (pid == 0) { sleep(100); _exit(1); }
    pause_ms(20);
    CHECK(kill(pid, SIGKILL) == 0);
    status = reap(pid);
    CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
    pid = fork();
    if (pid == 0) { for (;;) {} }
    pause_ms(20);
    CHECK(kill(pid, SIGINT) == 0);
    status = reap(pid);
    CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGINT);
    CHECK(kill(pid, 0) == -1 && errno == ESRCH);

    // A child's exit sends SIGCHLD with its PID and status.
    catch(SIGCHLD, 0);
    hits = 0;
    pid = fork();
    if (pid == 0) _exit(7);
    status = reap(pid);
    CHECK(WEXITSTATUS(status) == 7);
    CHECK(hits == 1 && last_sig == SIGCHLD && last_code == CLD_EXITED && last_pid == pid && last_status == 7);
    reset(SIGCHLD);

    // Ignoring SIGCHLD leaves nothing to collect.
    signal(SIGCHLD, SIG_IGN);
    pid = fork();
    if (pid == 0) _exit(0);
    CHECK(waitpid(pid, &status, 0) == -1 && errno == ECHILD);
    reset(SIGCHLD);

    masked_waits();

    // SIGPIPE ends a writer whose pipe has no reader, unless ignored.
    for (int ignore = 0; ignore < 2; ignore++) {
        int fds[2];
        CHECK(pipe(fds) == 0);
        close(fds[0]);
        pid = fork();
        if (pid == 0) {
            if (ignore) signal(SIGPIPE, SIG_IGN);
            long n = write(fds[1], "x", 1);
            _exit(n == -1 && errno == EPIPE ? 3 : 4);
        }
        close(fds[1]);
        status = reap(pid);
        if (ignore) CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 3);
        else CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGPIPE);
    }

    // waitid reports a child's exit, and WNOWAIT leaves it to collect.
    pid = fork();
    if (pid == 0) _exit(9);
    siginfo_t child;
    memset(&child, 0, sizeof child);
    CHECK(waitid(P_PID, pid, &child, WEXITED | WNOWAIT) == 0);
    CHECK(child.si_signo == SIGCHLD && child.si_code == CLD_EXITED && child.si_pid == pid && child.si_status == 9);
    CHECK(waitid(P_ALL, 0, &child, WEXITED) == 0 && child.si_pid == pid);
    CHECK(waitid(P_ALL, 0, &child, WEXITED | WNOHANG) == -1 && errno == ECHILD);

    // Process groups and sessions: kill(-pgid) reaches every member.
    CHECK(getpgid(0) == getpid() && getsid(0) == getpid());
    CHECK(setsid() == -1 && errno == EPERM);
    pid_t first = fork();
    if (first == 0) { setpgid(0, 0); for (;;) pause(); }
    CHECK(setpgid(first, first) == 0);
    pid_t second = fork();
    if (second == 0) { for (;;) pause(); }
    CHECK(setpgid(second, first) == 0);
    CHECK(getpgid(first) == first && getpgid(second) == first);
    CHECK(kill(-first, SIGTERM) == 0);
    CHECK(WTERMSIG(reap(first)) == SIGTERM && WTERMSIG(reap(second)) == SIGTERM);
    pid = fork();
    if (pid == 0) _exit(setsid() == getpid() && getsid(0) == getpid() && getpgid(0) == getpid() ? 0 : 1);
    CHECK(WEXITSTATUS(reap(pid)) == 0);
    CHECK(kill(99999, SIGTERM) == -1 && errno == ESRCH);
    CHECK(kill(-99999, SIGTERM) == -1 && errno == ESRCH);

    if (failures == 0) printf("signal checks passed\n");
    return failures != 0;
}
