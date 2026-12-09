// File locks under musl: process-owned record locks with F_GETLK, splitting,
// release on any close, blocking waits, deadlock detection, and signals;
// OFD locks; and flock.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(condition) do { if (!(condition)) return __LINE__; } while (0)
#define PATH "/locked"

static int range(int fd, int command, short type, off_t start, off_t length) {
    struct flock lock = {.l_type = type, .l_whence = SEEK_SET, .l_start = start, .l_len = length};
    return fcntl(fd, command, &lock);
}

static struct flock probe(int fd, short type, off_t start, off_t length) {
    struct flock lock = {.l_type = type, .l_whence = SEEK_SET, .l_start = start, .l_len = length};
    if (fcntl(fd, F_GETLK, &lock) < 0) lock.l_type = -1;
    return lock;
}

static int reaped(pid_t child) {
    int status;
    return waitpid(child, &status, 0) == child && WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static double now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

// Runs check in a child, which sees the parent's locks as another process's.
static int in_child(int (*check)(int), int fd) {
    pid_t child = fork();
    if (child == 0) _exit(check(fd));
    return reaped(child);
}

static int sees_parent_lock(int fd) {
    CHECK(range(fd, F_SETLK, F_WRLCK, 5, 10) < 0 && (errno == EAGAIN || errno == EACCES));
    struct flock found = probe(fd, F_RDLCK, 5, 1);
    CHECK(found.l_type == F_WRLCK && found.l_pid == getppid() && found.l_start == 0 && found.l_len == 10);
    CHECK(range(fd, F_SETLK, F_RDLCK, 10, 10) == 0);  // Past the parent's range.
    return 0;
}

static int sees_split(int fd) {
    CHECK(probe(fd, F_WRLCK, 45, 5).l_type == F_UNLCK);
    struct flock found = probe(fd, F_WRLCK, 30, 20);
    CHECK(found.l_type == F_WRLCK && found.l_start == 0 && found.l_len == 40);
    found = probe(fd, F_WRLCK, 70, 1);
    CHECK(found.l_type == F_RDLCK && found.l_start == 60 && found.l_len == 0);
    CHECK(range(fd, F_SETLK, F_RDLCK, 70, 1) == 0);  // Read locks share.
    return 0;
}

static int sees_nothing(int fd) {
    CHECK(probe(fd, F_WRLCK, 0, 0).l_type == F_UNLCK);
    return 0;
}

static int posix(void) {
    int fd = open(PATH, O_RDWR | O_CREAT | O_TRUNC, 0644);
    CHECK(fd >= 0);
    CHECK(range(fd, F_SETLK, F_WRLCK, 0, 10) == 0);
    CHECK(probe(fd, F_WRLCK, 0, 10).l_type == F_UNLCK);  // A process never conflicts with itself.
    CHECK(in_child(sees_parent_lock, fd) == 0);

    // Locks split and change type in place.
    CHECK(range(fd, F_SETLK, F_WRLCK, 0, 100) == 0);
    CHECK(range(fd, F_SETLK, F_UNLCK, 40, 20) == 0);
    CHECK(range(fd, F_SETLK, F_RDLCK, 60, 0) == 0);
    CHECK(in_child(sees_split, fd) == 0);

    // Closing any descriptor for the file drops the process's locks.
    int other = open(PATH, O_RDONLY);
    CHECK(other >= 0 && close(other) == 0);
    CHECK(in_child(sees_nothing, fd) == 0);

    // Write locks need a writable descriptor, read locks a readable one.
    other = open(PATH, O_RDONLY);
    CHECK(range(other, F_SETLK, F_WRLCK, 0, 1) < 0 && errno == EBADF);
    close(other);
    struct flock bad = {.l_type = 7, .l_whence = SEEK_SET};
    CHECK(fcntl(fd, F_SETLK, &bad) < 0 && errno == EINVAL);
    close(fd);
    return 0;
}

static void ignore(int sig) { (void)sig; }

static int waits(void) {
    int fd = open(PATH, O_RDWR);
    int ready[2];
    CHECK(fd >= 0 && pipe(ready) == 0);
    CHECK(range(fd, F_SETLK, F_WRLCK, 0, 1) == 0);
    pid_t child = fork();
    if (child == 0) {
        double start = now();
        if (range(fd, F_SETLKW, F_WRLCK, 0, 1) < 0) _exit(1);
        _exit(now() - start > 0.04 ? 0 : 2);
    }
    usleep(60000);
    CHECK(range(fd, F_SETLK, F_UNLCK, 0, 1) == 0);
    CHECK(reaped(child) == 0);

    // Two processes each waiting on the other: the second wait fails.
    CHECK(range(fd, F_SETLK, F_WRLCK, 0, 1) == 0);
    child = fork();
    if (child == 0) {
        if (range(fd, F_SETLK, F_WRLCK, 1, 1) < 0) _exit(1);
        write(ready[1], "x", 1);
        _exit(range(fd, F_SETLKW, F_WRLCK, 0, 1) == 0 ? 0 : 2);
    }
    char byte;
    CHECK(read(ready[0], &byte, 1) == 1);
    usleep(30000);  // Let the child start waiting.
    CHECK(range(fd, F_SETLKW, F_WRLCK, 1, 1) < 0 && errno == EDEADLK);
    CHECK(range(fd, F_SETLK, F_UNLCK, 0, 0) == 0);
    CHECK(reaped(child) == 0);

    // A signal ends a wait with EINTR when its handler lacks SA_RESTART.
    CHECK(range(fd, F_SETLK, F_WRLCK, 0, 1) == 0);
    child = fork();
    if (child == 0) {
        struct sigaction action = {.sa_handler = ignore};
        sigaction(SIGUSR1, &action, NULL);
        write(ready[1], "x", 1);
        _exit(range(fd, F_SETLKW, F_WRLCK, 0, 1) < 0 && errno == EINTR ? 0 : 1);
    }
    CHECK(read(ready[0], &byte, 1) == 1);
    usleep(30000);
    CHECK(kill(child, SIGUSR1) == 0);
    CHECK(reaped(child) == 0);
    close(ready[0]);
    close(ready[1]);
    close(fd);
    return 0;
}

static int ofd(void) {
    int first = open(PATH, O_RDWR), second = open(PATH, O_RDWR);
    CHECK(first >= 0 && second >= 0);
    CHECK(range(first, F_OFD_SETLK, F_WRLCK, 0, 10) == 0);
    // Another description conflicts, even in the same process, and so do POSIX locks.
    CHECK(range(second, F_OFD_SETLK, F_WRLCK, 5, 1) < 0 && errno == EAGAIN);
    CHECK(range(second, F_SETLK, F_RDLCK, 5, 1) < 0 && errno == EAGAIN);
    struct flock found = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 0, .l_len = 1};
    CHECK(fcntl(second, F_OFD_GETLK, &found) == 0 && found.l_type == F_WRLCK && found.l_pid == -1);
    struct flock bad = {.l_type = F_RDLCK, .l_whence = SEEK_SET, .l_pid = 1};
    CHECK(fcntl(second, F_OFD_SETLK, &bad) < 0 && errno == EINVAL);
    // A dup shares the description and its lock; the last close ends it.
    int copy = dup(first);
    CHECK(close(first) == 0 && range(second, F_OFD_SETLK, F_WRLCK, 0, 1) < 0);
    CHECK(close(copy) == 0 && range(second, F_OFD_SETLK, F_WRLCK, 0, 1) == 0);
    close(second);
    return 0;
}

static int flocks(void) {
    int first = open(PATH, O_RDWR), second = open(PATH, O_RDONLY);
    CHECK(first >= 0 && second >= 0);
    CHECK(flock(first, LOCK_EX) == 0);
    CHECK(flock(second, LOCK_EX | LOCK_NB) < 0 && errno == EWOULDBLOCK);
    CHECK(flock(second, LOCK_SH | LOCK_NB) < 0 && errno == EWOULDBLOCK);
    // Record locks are separate.
    CHECK(range(second, F_SETLK, F_RDLCK, 0, 0) == 0 && range(second, F_SETLK, F_UNLCK, 0, 0) == 0);
    // A forked child shares the description, so the lock is its own.
    pid_t child = fork();
    if (child == 0) _exit(flock(first, LOCK_EX | LOCK_NB) == 0 ? 0 : 1);
    CHECK(reaped(child) == 0);
    // Converting to shared lets other shared locks in; a waiter gets in on unlock.
    CHECK(flock(first, LOCK_SH) == 0 && flock(second, LOCK_SH | LOCK_NB) == 0);
    CHECK(flock(second, LOCK_UN) == 0);
    CHECK(flock(first, LOCK_EX) == 0);
    child = fork();
    if (child == 0) {
        int mine = open(PATH, O_RDONLY);
        _exit(flock(mine, LOCK_SH) == 0 ? 0 : 1);
    }
    usleep(30000);
    CHECK(flock(first, LOCK_UN) == 0);
    CHECK(reaped(child) == 0);
    CHECK(flock(first, 99) < 0 && errno == EINVAL);
    CHECK(flock(first, LOCK_EX) == 0 && close(first) == 0);
    CHECK(flock(second, LOCK_EX | LOCK_NB) == 0);
    close(second);
    CHECK(unlink(PATH) == 0);
    return 0;
}

int main(void) {
    int line = posix();
    if (!line) line = waits();
    if (!line) line = ofd();
    if (!line) line = flocks();
    if (line) {
        printf("lock check failed at line %d\n", line);
        return 1;
    }
    puts("lock checks passed");
    return 0;
}
