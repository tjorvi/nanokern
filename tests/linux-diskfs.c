/* Verifies persistent SQLite+data DiskFS mounted at /data across two VM runs:
 *   argv[1] == "write":  populates files, sparse holes, MAP_SHARED across fork + msync,
 *                        MAP_PRIVATE COW, hardlinks, symlinks, open-unlinked, ftruncate, fsync.
 *   argv[1] == "verify": checks everything persisted across VM restart on a read-only mount.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <dirent.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/wait.h>
#include <unistd.h>

static void die(const char *msg) {
    fprintf(stderr, "FAIL: %s (errno=%d: %s)\n", msg, errno, strerror(errno));
    exit(1);
}

#define CHECK(cond, msg) do { if (!(cond)) die(msg); } while (0)

static void descriptions(void) {
    static unsigned char data[2 * 131072 + 17], copy[sizeof data];
    for (size_t i = 0; i < sizeof data; ++i) data[i] = (i % 251) + 1;
    int fd = open("/data/Dir/bulk", O_RDWR | O_CREAT | O_EXCL, 0600);
    CHECK(fd >= 0 && write(fd, data, sizeof data) == sizeof data, "bulk write");
    DIR *dir = opendir("/data/Dir");
    CHECK(dir != NULL, "opendir");
    int seen = 0;
    struct dirent *entry;
    while ((entry = readdir(dir))) if (!strcmp(entry->d_name, "bulk")) seen++;
    CHECK(!closedir(dir) && seen == 1, "enumerate");
    int second = open("/data/Dir/bulk", O_RDONLY), alias = dup(fd);
    CHECK(second >= 0 && alias >= 0, "two descriptions");
    CHECK(lseek(alias, 7, SEEK_SET) == 7, "seek alias");
    CHECK(pread(fd, copy, 3, 1) == 3 && !memcmp(copy, data + 1, 3), "pread");
    pid_t child = fork();
    CHECK(child >= 0, "fork with dup");
    if (!child) _exit(read(alias, copy, 4) == 4 && !memcmp(copy, data + 7, 4) ? 0 : 2);
    int status;
    CHECK(waitpid(child, &status, 0) == child && status == 0, "inherited offset");
    CHECK(lseek(fd, 0, SEEK_CUR) == 11, "shared offset");
    CHECK(read(second, copy, sizeof copy) == sizeof copy && !memcmp(copy, data, sizeof data),
          "independent offset and bulk read");
    close(alias);
    close(second);
    int other = open("/data/replaced", O_RDWR | O_CREAT | O_APPEND, 0600);
    CHECK(other >= 0 && write(other, "a", 1) == 1 && lseek(other, 0, SEEK_SET) == 0 &&
          write(other, "b", 1) == 1, "append");
    CHECK(rename("/data/Dir/bulk", "/data/replaced") == 0, "replace");
    CHECK(pread(other, copy, 2, 0) == 2 && !memcmp(copy, "ab", 2), "replaced handle");
    close(other);
    CHECK(ftruncate(fd, 5) == 0 && ftruncate(fd, 16385) == 0, "shrink and extend");
    CHECK(pread(fd, copy, 16385, 0) == 16385 && !memcmp(copy, data, 5), "truncate prefix");
    for (int i = 5; i < 16385; i++) CHECK(!copy[i], "zeroed tail");
    close(fd);
    CHECK(unlink("/data/replaced") == 0, "unlink moved file");
}

static void phase_write(void) {
    struct statvfs vfs;
    CHECK(statvfs("/data", &vfs) == 0, "statvfs /data");
    CHECK(vfs.f_frsize == 16384, "diskfs block size 16384");

    /* 1. Sparse file + fsync + chown + chmod */
    int fd = open("/data/sparse.bin", O_RDWR | O_CREAT | O_TRUNC, 0640);
    CHECK(fd >= 0, "create /data/sparse.bin");
    CHECK(pwrite(fd, "HEAD", 4, 0) == 4, "pwrite head");
    CHECK(pwrite(fd, "TAIL", 4, 49152) == 4, "pwrite tail at 48K");
    CHECK(fchmod(fd, 0644) == 0, "fchmod");
    CHECK(fchown(fd, 1234, 5678) == 0, "fchown");
    CHECK(fsync(fd) == 0, "fsync sparse.bin");
    close(fd);

    /* 2. Hardlink + symlink + case-sensitive directories */
    CHECK(link("/data/sparse.bin", "/data/sparse-link.bin") == 0, "hardlink");
    CHECK(mkdir("/data/Dir", 0755) == 0, "mkdir Dir");
    CHECK(mkdir("/data/dir", 0755) == 0, "mkdir dir");
    CHECK(symlink("../sparse.bin", "/data/dir/sym") == 0, "symlink");

    /* 3. MAP_SHARED across fork + write into a sparse hole + msync + MAP_PRIVATE COW */
    int mfd = open("/data/mapped.bin", O_RDWR | O_CREAT | O_TRUNC, 0600);
    CHECK(mfd >= 0, "create /data/mapped.bin");
    CHECK(ftruncate(mfd, 32768) == 0, "ftruncate 32K");
    CHECK(pwrite(mfd, "INIT", 4, 0) == 4, "pwrite INIT");

    char *shared = mmap(NULL, 32768, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
    CHECK(shared != MAP_FAILED, "mmap MAP_SHARED");
    CHECK(memcmp(shared, "INIT", 4) == 0, "shared sees INIT");

    char *priv = mmap(NULL, 16384, PROT_READ | PROT_WRITE, MAP_PRIVATE, mfd, 0);
    CHECK(priv != MAP_FAILED, "mmap MAP_PRIVATE");
    memcpy(priv, "PRIV", 4);
    CHECK(memcmp(shared, "INIT", 4) == 0, "private COW does not alter shared");

    pid_t pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        if (memcmp(shared, "INIT", 4) != 0) _exit(10);
        memcpy(shared + 4, "CHILD", 5);
        /* Write into page 1 (which was a sparse hole!) */
        memcpy(shared + 16384 + 100, "HOLE_WRITTEN", 12);
        if (msync(shared, 32768, MS_SYNC) != 0) _exit(11);
        _exit(0);
    }
    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0, "child mmap write");
    CHECK(memcmp(shared + 4, "CHILD", 5) == 0, "parent sees child MAP_SHARED write");
    CHECK(memcmp(shared + 16384 + 100, "HOLE_WRITTEN", 12) == 0, "parent sees child hole write");

    /* Coherent read() sees MAP_SHARED writes immediately */
    char buf[16] = {0};
    CHECK(pread(mfd, buf, 9, 0) == 9 && memcmp(buf, "INITCHILD", 9) == 0, "pread coherent with MAP_SHARED");
    CHECK(pread(mfd, buf, 12, 16384 + 100) == 12 && memcmp(buf, "HOLE_WRITTEN", 12) == 0, "pread hole coherent");
    memcpy(shared + 20, "dirty", 5);
    CHECK(pwrite(mfd, "added", 5, 25) == 5 && !memcmp(shared + 20, "dirtyadded", 10), "mapped write coherence");
    CHECK(pread(mfd, buf, 10, 20) == 10 && !memcmp(buf, "dirtyadded", 10), "mapped read coherence");
    CHECK(munmap(priv, 16384) == 0, "munmap priv");
    CHECK(munmap(shared, 32768) == 0, "munmap shared");
    CHECK(fsync(mfd) == 0, "fsync mapped.bin");
    close(mfd);

    /* 4. Open-unlinked file lifecycle + ftruncate */
    int ufd = open("/data/unlinked.bin", O_RDWR | O_CREAT | O_TRUNC, 0600);
    CHECK(ufd >= 0, "create unlinked.bin");
    CHECK(write(ufd, "EPHEMERAL", 9) == 9, "write unlinked.bin");
    CHECK(unlink("/data/unlinked.bin") == 0, "unlink unlinked.bin");
    CHECK(pread(ufd, buf, 9, 0) == 9 && memcmp(buf, "EPHEMERAL", 9) == 0, "read open-unlinked");
    close(ufd);

    /* 5. Directory fsync */
    int dfd = open("/data", O_RDONLY | O_DIRECTORY);
    CHECK(dfd >= 0, "open /data dir");
    CHECK(fsync(dfd) == 0, "fsync /data dir");
    close(dfd);

    descriptions();
    /* The VM must write back a live mapping before PID 1 stops the worker. */
    int last = open("/data/last", O_RDWR | O_CREAT | O_TRUNC, 0600);
    CHECK(last >= 0 && ftruncate(last, 16384) == 0, "live mapping size");
    char *live = mmap(NULL, 16384, PROT_READ | PROT_WRITE, MAP_SHARED, last, 0);
    CHECK(live != MAP_FAILED, "live mapping");
    close(last);
    memcpy(live, "exit", 4);
    puts("diskfs write phase passed");
}

static void phase_verify(void) {
    struct stat st1, st2;
    CHECK(stat("/data/sparse.bin", &st1) == 0, "stat sparse.bin");
    CHECK(stat("/data/sparse-link.bin", &st2) == 0, "stat sparse-link.bin");
    CHECK(st1.st_ino == st2.st_ino && st1.st_nlink == 2, "hardlink persisted");
    CHECK((st1.st_mode & 0777) == 0644, "mode persisted");
    CHECK(st1.st_uid == 1234 && st1.st_gid == 5678, "uid/gid persisted");
    CHECK(st1.st_size == 49156, "sparse size persisted");

    int fd = open("/data/sparse.bin", O_RDONLY);
    CHECK(fd >= 0, "open sparse.bin ro");
    char buf[16] = {0};
    CHECK(pread(fd, buf, 4, 0) == 4 && memcmp(buf, "HEAD", 4) == 0, "sparse HEAD persisted");
    CHECK(pread(fd, buf, 4, 49152) == 4 && memcmp(buf, "TAIL", 4) == 0, "sparse TAIL persisted");
    CHECK(pread(fd, buf, 16, 16384) == 16, "read sparse hole");
    for (int i = 0; i < 16; i++) CHECK(buf[i] == 0, "sparse hole is zero");
    close(fd);

    /* Symlink & case-sensitive dirs persisted */
    char target[64] = {0};
    ssize_t n = readlink("/data/dir/sym", target, sizeof(target) - 1);
    CHECK(n == 13 && strcmp(target, "../sparse.bin") == 0, "symlink persisted");
    CHECK(stat("/data/Dir", &st1) == 0 && S_ISDIR(st1.st_mode), "case-sensitive Dir persisted");
    CHECK(stat("/data/unlinked.bin", &st1) == -1 && errno == ENOENT, "unlinked file stayed gone");

    /* MAP_SHARED writes persisted across VM restart */
    int mfd = open("/data/mapped.bin", O_RDONLY);
    CHECK(mfd >= 0, "open mapped.bin ro");
    CHECK(pread(mfd, buf, 9, 0) == 9 && memcmp(buf, "INITCHILD", 9) == 0, "mapped.bin page 0 persisted");
    CHECK(pread(mfd, buf, 12, 16384 + 100) == 12 && memcmp(buf, "HOLE_WRITTEN", 12) == 0, "mapped.bin hole write persisted");
    close(mfd);

    /* Read-only enforcement */
    CHECK(open("/data/ro-fail", O_WRONLY | O_CREAT, 0644) == -1 && errno == EROFS, "ro open EROFS");
    CHECK(mkdir("/data/ro-dir", 0755) == -1 && errno == EROFS, "ro mkdir EROFS");
    CHECK(unlink("/data/sparse.bin") == -1 && errno == EROFS, "ro unlink EROFS");

    int last = open("/data/last", O_RDONLY);
    CHECK(last >= 0 && read(last, buf, 4) == 4 && !memcmp(buf, "exit", 4), "exit flush");
    close(last);
    puts("diskfs verify phase passed");
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "verify") == 0) {
        phase_verify();
    } else {
        phase_write();
    }
    return 0;
}
