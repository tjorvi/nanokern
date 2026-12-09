// Memory shared between processes under musl: anonymous MAP_SHARED across
// fork, process-shared semaphores, MAP_SHARED file mappings kept in step
// with read and write, POSIX named semaphores and shm_open in /dev/shm, and
// System V segments.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <semaphore.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/shm.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(condition) do { if (!(condition)) return __LINE__; } while (0)
#define PAGE 16384

static int reaped(pid_t child) {
    int status;
    return waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static int in_maps(const char *needle) {
    char buffer[16384];
    int fd = open("/proc/self/maps", O_RDONLY);
    ssize_t length = read(fd, buffer, sizeof buffer - 1);
    close(fd);
    if (length < 0) return 0;
    buffer[length] = 0;
    return strstr(buffer, needle) != NULL;
}

static int anonymous(void) {
    char *shared = mmap(NULL, 3 * PAGE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    char *private = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(shared != MAP_FAILED && private != MAP_FAILED);
    CHECK(in_maps("rw-s") && in_maps("/dev/zero (deleted)"));
    pid_t child = fork();
    if (child == 0) {
        shared[0] = 1;
        shared[2 * PAGE] = 2;
        private[0] = 9;
        _exit(0);
    }
    CHECK(reaped(child));
    CHECK(shared[0] == 1 && shared[2 * PAGE] == 2 && private[0] == 0);

    // A process-shared semaphore: the parent waits in the futex first.
    sem_t *ready = (sem_t *)(shared + 64);
    CHECK(sem_init(ready, 1, 0) == 0);
    child = fork();
    if (child == 0) {
        usleep(50000);
        shared[200] = 42;
        sem_post(ready);
        _exit(0);
    }
    CHECK(sem_wait(ready) == 0 && shared[200] == 42);
    CHECK(reaped(child));
    CHECK(sem_destroy(ready) == 0);

    // What stays mapped stays shared, through mprotect and madvise too.
    CHECK(munmap(shared + PAGE, PAGE) == 0);
    CHECK(mprotect(shared, PAGE, PROT_READ) == 0 && shared[0] == 1);
    CHECK(mprotect(shared, PAGE, PROT_READ | PROT_WRITE) == 0);
    CHECK(madvise(shared, PAGE, MADV_DONTNEED) == 0 && shared[0] == 1);
    child = fork();
    if (child == 0) {
        shared[0] = 5;
        shared[2 * PAGE] = 6;
        _exit(0);
    }
    CHECK(reaped(child));
    CHECK(shared[0] == 5 && shared[2 * PAGE] == 6);
    CHECK(munmap(shared, 3 * PAGE) == 0 && munmap(private, PAGE) == 0);
    return 0;
}

static int files(void) {
    char buffer[16];
    int fd = open("/shared.bin", O_RDWR | O_CREAT | O_TRUNC, 0644);
    CHECK(fd >= 0 && ftruncate(fd, 2 * PAGE) == 0);
    char *map = mmap(NULL, 2 * PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    CHECK(map != MAP_FAILED);
    CHECK(in_maps("rw-s") && in_maps("/shared.bin"));

    // Writes through the mapping reach read, and writes reach the mapping.
    memcpy(map, "hello", 5);
    CHECK(pread(fd, buffer, 5, 0) == 5 && memcmp(buffer, "hello", 5) == 0);
    CHECK(pwrite(fd, "WORLD", 5, PAGE) == 5 && memcmp(map + PAGE, "WORLD", 5) == 0);
    char *second = mmap(NULL, PAGE, PROT_READ, MAP_SHARED, fd, PAGE);
    CHECK(second != MAP_FAILED && second[0] == 'W');
    map[PAGE] = 'w';
    CHECK(second[0] == 'w');

    // Another process mapping the same file shares its pages.
    pid_t child = fork();
    if (child == 0) {
        int other = open("/shared.bin", O_RDWR);
        char *view = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, other, 0);
        if (view == MAP_FAILED) _exit(1);
        close(other);
        memcpy(view + 10, "child", 5);
        _exit(msync(view, PAGE, MS_SYNC) == 0 ? 0 : 2);
    }
    CHECK(reaped(child));
    CHECK(memcmp(map + 10, "child", 5) == 0);

    // A private mapping copies what the shared ones wrote; its writes stay put.
    char *copy = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    CHECK(copy != MAP_FAILED && memcmp(copy, "hello", 5) == 0 && memcmp(copy + 10, "child", 5) == 0);
    copy[0] = 'J';
    CHECK(map[0] == 'h');
    CHECK(msync(map, 2 * PAGE, MS_ASYNC | MS_SYNC) < 0 && errno == EINVAL);
    CHECK(munmap(copy, PAGE) == 0 && munmap(second, PAGE) == 0 && munmap(map, 2 * PAGE) == 0);
    close(fd);

    // The last unmap leaves the file holding the pages.
    struct stat info;
    fd = open("/shared.bin", O_RDONLY);
    CHECK(fd >= 0 && fstat(fd, &info) == 0 && info.st_size == 2 * PAGE);
    CHECK(pread(fd, buffer, 15, 0) == 15 && memcmp(buffer, "hello\0\0\0\0\0child", 15) == 0);

    // A read-only descriptor gives shared mappings that cannot write.
    CHECK(mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0) == MAP_FAILED && errno == EACCES);
    map = mmap(NULL, PAGE, PROT_READ, MAP_SHARED, fd, 0);
    CHECK(map != MAP_FAILED && map[0] == 'h');
    CHECK(mprotect(map, PAGE, PROT_READ | PROT_WRITE) < 0 && errno == EACCES);
    CHECK(munmap(map, PAGE) == 0);
    close(fd);
    CHECK(unlink("/shared.bin") == 0);
    return 0;
}

static int named(void) {
    sem_unlink("/nano-sem");
    sem_t *semaphore = sem_open("/nano-sem", O_CREAT | O_EXCL, 0600, 0);
    CHECK(semaphore != SEM_FAILED);
    int fd = shm_open("/nano-shm", O_CREAT | O_RDWR | O_TRUNC, 0600);
    CHECK(fd >= 0 && ftruncate(fd, PAGE) == 0);
    char *map = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    CHECK(map != MAP_FAILED);
    close(fd);
    pid_t child = fork();
    if (child == 0) {
        sem_t *mine = sem_open("/nano-sem", 0);
        int other = shm_open("/nano-shm", O_RDWR, 0);
        char *view = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, other, 0);
        if (mine == SEM_FAILED || view == MAP_FAILED) _exit(1);
        usleep(50000);
        strcpy(view, "posix");
        _exit(sem_post(mine) == 0 ? 0 : 2);
    }
    CHECK(sem_wait(semaphore) == 0 && strcmp(map, "posix") == 0);
    CHECK(reaped(child));
    CHECK(sem_close(semaphore) == 0 && sem_unlink("/nano-sem") == 0);
    CHECK(munmap(map, PAGE) == 0 && shm_unlink("/nano-shm") == 0);
    CHECK(sem_open("/nano-sem", 0) == SEM_FAILED && errno == ENOENT);
    return 0;
}

static int sysv(void) {
    int id = shmget(IPC_PRIVATE, 20000, IPC_CREAT | 0600);
    CHECK(id >= 0);
    char *segment = shmat(id, NULL, 0);
    CHECK(segment != (void *)-1);
    strcpy(segment, "sysv");
    CHECK(in_maps("rw-s") && in_maps("/SYSV00000000 (deleted)"));
    pid_t child = fork();
    if (child == 0) {
        char *again = shmat(id, NULL, 0);
        if (again == (void *)-1) _exit(1);
        segment[0] = 'S';
        again[1] = 'Y';
        _exit(shmdt(again) == 0 ? 0 : 2);
    }
    CHECK(reaped(child));
    CHECK(strcmp(segment, "SYsv") == 0);
    struct shmid_ds info;
    CHECK(shmctl(id, IPC_STAT, &info) == 0);
    CHECK(info.shm_segsz == 20000 && info.shm_nattch == 1 && (info.shm_perm.mode & 0777) == 0600);
    CHECK(shmat(id, segment + 1, 0) == (void *)-1 && errno == EINVAL);
    CHECK(shmdt(segment) == 0);
    CHECK(shmdt(segment) < 0 && errno == EINVAL);

    int keyed = shmget(0x1234, PAGE, IPC_CREAT | 0600);
    CHECK(keyed >= 0 && keyed != id);
    CHECK(shmget(0x1234, PAGE, IPC_CREAT | IPC_EXCL | 0600) < 0 && errno == EEXIST);
    CHECK(shmget(0x1234, 0, 0) == keyed);
    CHECK(shmget(0x1234, 2 * PAGE, 0) < 0 && errno == EINVAL);
    CHECK(shmctl(keyed, IPC_RMID, NULL) == 0);
    CHECK(shmget(0x1234, 0, 0) < 0 && errno == ENOENT);
    CHECK(shmctl(id, IPC_RMID, NULL) == 0);
    CHECK(shmat(id, NULL, 0) == (void *)-1 && errno == EINVAL);
    return 0;
}

int main(void) {
    int line = anonymous();
    if (!line) line = files();
    if (!line) line = named();
    if (!line) line = sysv();
    if (line) {
        printf("shared memory check failed at line %d\n", line);
        return 1;
    }
    puts("shared memory checks passed");
    return 0;
}
