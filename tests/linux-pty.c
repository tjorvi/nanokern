// Exercises Unix98 PTYs: /dev/ptmx, /dev/pts, /dev/tty, line discipline,
// controlling terminal acquisition, SIGWINCH, ISIG, poll, and hangup.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

static int failures;
#define CHECK(expr) do { \
    if (!(expr)) { \
        fprintf(stderr, "FAIL line %d: %s (errno=%d)\n", __LINE__, #expr, errno); \
        failures++; \
    } \
} while (0)

static volatile sig_atomic_t got_winch, got_int, got_hup;
static void on_winch(int s) { (void)s; got_winch = 1; }
static void on_int(int s) { (void)s; got_int = 1; }
static void on_hup(int s) { (void)s; got_hup = 1; }

static int has_entry(const char *dir, const char *want) {
    DIR *d = opendir(dir);
    if (!d) return 0;
    int found = 0;
    struct dirent *e;
    while ((e = readdir(d))) {
        if (!strcmp(e->d_name, want)) { found = 1; break; }
    }
    closedir(d);
    return found;
}

static void check_line_discipline(void) {
    int master = open("/dev/ptmx", O_RDWR | O_NOCTTY);
    CHECK(master >= 0);
    unsigned int ptn = 999;
    CHECK(ioctl(master, TIOCGPTN, &ptn) == 0 && ptn == 0);

    char path[32];
    snprintf(path, sizeof path, "/dev/pts/%u", ptn);
    struct stat st;
    CHECK(stat(path, &st) == 0 && S_ISCHR(st.st_mode) && major(st.st_rdev) == 136 && minor(st.st_rdev) == ptn);
    CHECK(has_entry("/dev/pts", "ptmx") && has_entry("/dev/pts", "0"));

    // Locked by default until TIOCSPTLCK(0).
    errno = 0;
    CHECK(open(path, O_RDWR | O_NOCTTY) == -1 && errno == EIO);
    int lock = 0;
    CHECK(ioctl(master, TIOCSPTLCK, &lock) == 0);
    lock = 1;
    CHECK(ioctl(master, TIOCGPTLCK, &lock) == 0 && lock == 0);

    int slave = open(path, O_RDWR | O_NOCTTY);
    CHECK(slave >= 0 && isatty(slave));
    struct statfs sfs;
    CHECK(fstatfs(slave, &sfs) == 0 && sfs.f_type == 0x1cd1);

    // TIOCGPTPEER opens another slave fd directly from master.
    int peer = ioctl(master, TIOCGPTPEER, O_RDWR | O_NOCTTY | O_CLOEXEC);
    CHECK(peer >= 0 && isatty(peer));
    close(peer);

    // Canonical mode: VERASE (\x7f), ICRNL (\r -> \n), ECHO + OPOST|ONLCR.
    CHECK(write(master, "ab\x7f" "cd\r", 6) == 6);
    char buf[64] = {0};
    CHECK(read(slave, buf, sizeof buf) == 4 && !memcmp(buf, "acd\n", 4));
    struct pollfd pfd = { .fd = master, .events = POLLIN };
    CHECK(poll(&pfd, 1, 1000) == 1 && (pfd.revents & POLLIN));
    ssize_t n = read(master, buf, sizeof buf);
    CHECK(n > 0 && memmem(buf, (size_t)n, "\b \b", 3) && memmem(buf, (size_t)n, "\r\n", 2));

    // VEOF (^D): flushes partial line, then returns 0 on empty line.
    CHECK(write(master, "hi\x04\x04", 4) == 4);
    CHECK(read(slave, buf, sizeof buf) == 2 && !memcmp(buf, "hi", 2));
    CHECK(read(slave, buf, sizeof buf) == 0);

    // Raw mode with VMIN=0, VTIME=1 (100ms timeout returns 0 on idle).
    struct termios tio;
    CHECK(tcgetattr(slave, &tio) == 0);
    cfmakeraw(&tio);
    tio.c_cc[VMIN] = 0;
    tio.c_cc[VTIME] = 1;
    CHECK(tcsetattr(slave, TCSANOW, &tio) == 0);
    CHECK(read(slave, buf, sizeof buf) == 0);
    CHECK(write(master, "\x03\x04", 2) == 2);
    CHECK(read(slave, buf, sizeof buf) == 2 && buf[0] == 3 && buf[1] == 4);

    // Closing last slave produces POLLHUP; draining buffered echo yields "hi", then EIO.
    close(slave);
    pfd.events = POLLIN;
    CHECK(poll(&pfd, 1, 1000) == 1 && (pfd.revents & POLLHUP));
    CHECK(read(master, buf, sizeof buf) == 2 && !memcmp(buf, "hi", 2));
    errno = 0;
    CHECK(read(master, buf, sizeof buf) == -1 && errno == EIO);

    close(master);
    errno = 0;
    CHECK(stat(path, &st) == -1 && errno == ENOENT);
}

static void check_session_and_signals(void) {
    int master = open("/dev/ptmx", O_RDWR | O_NOCTTY);
    CHECK(master >= 0);
    unsigned int ptn = 999;
    int lock = 0;
    CHECK(ioctl(master, TIOCGPTN, &ptn) == 0 && ioctl(master, TIOCSPTLCK, &lock) == 0);
    char path[32];
    snprintf(path, sizeof path, "/dev/pts/%u", ptn);

    int ready[2];
    CHECK(pipe(ready) == 0);
    pid_t child = fork();
    if (child == 0) {
        close(master);
        close(ready[0]);
        if (setsid() != getpid()) _exit(1);
        // No controlling terminal yet after setsid().
        if (open("/dev/tty", O_RDWR) != -1 || errno != ENXIO) _exit(2);
        int slave = open(path, O_RDWR);
        if (slave < 0) _exit(3);
        int tty = open("/dev/tty", O_RDWR);
        if (tty < 0) _exit(4);
        if (tcgetpgrp(tty) != getpid() || tcgetsid(tty) != getpid()) _exit(5);
        struct sigaction sa = {0};
        sa.sa_handler = on_winch;
        sigaction(SIGWINCH, &sa, NULL);
        sa.sa_handler = on_int;
        sigaction(SIGINT, &sa, NULL);
        sa.sa_handler = on_hup;
        sigaction(SIGHUP, &sa, NULL);
        if (write(ready[1], "R", 1) != 1) _exit(6);
        close(ready[1]);

        // Wait for SIGWINCH and verify new window size.
        while (!got_winch) pause();
        struct winsize ws = {0};
        if (ioctl(tty, TIOCGWINSZ, &ws) != 0 || ws.ws_row != 40 || ws.ws_col != 120) _exit(7);
        if (write(slave, "W", 1) != 1) _exit(8);

        // Wait for SIGINT from ^C on master.
        while (!got_int) pause();
        if (write(slave, "I", 1) != 1) _exit(9);

        // Wait for SIGHUP when master closes.
        while (!got_hup) pause();
        // Detach controlling terminal with TIOCNOTTY.
        if (ioctl(tty, TIOCNOTTY, 0) != 0) _exit(10);
        if (open("/dev/tty", O_RDWR) != -1 || errno != ENXIO) _exit(11);
        close(tty);
        close(slave);
        _exit(0);
    }
    close(ready[1]);
    char ch = 0;
    CHECK(read(ready[0], &ch, 1) == 1 && ch == 'R');
    close(ready[0]);

    struct winsize ws = { .ws_row = 40, .ws_col = 120 };
    CHECK(ioctl(master, TIOCSWINSZ, &ws) == 0);
    CHECK(read(master, &ch, 1) == 1 && ch == 'W');

    CHECK(write(master, "\x03", 1) == 1);
    // Drain echoed ^C if present until we see 'I'.
    do { CHECK(read(master, &ch, 1) == 1); } while (ch != 'I');

    close(master);
    int status = 0;
    CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

int main(void) {
    check_line_discipline();
    check_session_and_signals();
    if (failures) return 1;
    printf("pty checks passed\n");
    return 0;
}
