#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <unistd.h>

#define PAGE 16384
#define TMPFS_MAGIC 0x01021994

static void die(const char *msg) {
    perror(msg);
    exit(1);
}

static void check(int cond, const char *msg) {
    if (!cond) {
        fprintf(stderr, "FAIL: %s (errno=%d)\n", msg, errno);
        exit(1);
    }
}

int main(void) {
    struct statfs sf;
    if (statfs("/tmp", &sf) != 0) die("statfs /tmp");
    check((unsigned long)sf.f_type == TMPFS_MAGIC, "TMPFS_MAGIC");
    check(sf.f_bsize == PAGE, "f_bsize == 16384");
    check(sf.f_blocks == 64 && sf.f_bfree == 64, "64 blocks (1 MiB) free");

    /* 1. Sparse write + pread + zero-copy MAP_SHARED across fork */
    int fd = open("/tmp/shared.bin", O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) die("open shared.bin");
    if (ftruncate(fd, 2 * PAGE) != 0) die("ftruncate 2 pages");

    char *map = mmap(NULL, 2 * PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (map == MAP_FAILED) die("mmap MAP_SHARED");

    pid_t pid = fork();
    if (pid < 0) die("fork");
    if (pid == 0) {
        memcpy(map, "from-child-mmap", 15);
        if (pwrite(fd, "from-child-pwrite", 17, PAGE) != 17) _exit(2);
        _exit(0);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0)
        die("child failed");

    /* Parent immediately sees child's mmap write via pread() and child's pwrite() via mmap */
    char buf[32] = {0};
    check(pread(fd, buf, 15, 0) == 15, "pread after child mmap write");
    check(memcmp(buf, "from-child-mmap", 15) == 0, "pread matches child mmap write");
    check(memcmp(map + PAGE, "from-child-pwrite", 17) == 0, "mmap matches child pwrite");

    /* 2. MAP_PRIVATE COW does not modify tmpfs file */
    char *priv = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    if (priv == MAP_FAILED) die("mmap MAP_PRIVATE");
    memcpy(priv, "private-edit!!!", 15);
    memset(buf, 0, sizeof(buf));
    check(pread(fd, buf, 15, 0) == 15, "pread after MAP_PRIVATE write");
    check(memcmp(buf, "from-child-mmap", 15) == 0, "MAP_PRIVATE did not alter file");
    munmap(priv, PAGE);
    munmap(map, 2 * PAGE);

    /* 3. Open-unlinked file keeps working and frees pages on close */
    if (unlink("/tmp/shared.bin") != 0) die("unlink shared.bin");
    check(access("/tmp/shared.bin", F_OK) != 0 && errno == ENOENT, "unlinked path gone");
    struct stat st;
    check(fstat(fd, &st) == 0 && st.st_nlink == 0 && st.st_size == 2 * PAGE, "unlinked fstat");
    check(fchmod(fd, 0600) == 0, "fchmod on unlinked fd");
    check(fstat(fd, &st) == 0 && (st.st_mode & 0777) == 0600, "fchmod persisted");
    close(fd);

    if (statfs("/tmp", &sf) != 0) die("statfs after close");
    check(sf.f_bfree == 64, "pages reclaimed after closing unlinked fd");

    /* 4. Size cap (-ENOSPC) and reclamation via ftruncate */
    int big = open("/tmp/big.bin", O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (big < 0) die("open big.bin");
    char page_buf[PAGE];
    memset(page_buf, 0x5A, PAGE);
    for (int i = 0; i < 64; i++) {
        check(write(big, page_buf, PAGE) == PAGE, "fill 64 pages");
    }
    errno = 0;
    check(write(big, page_buf, PAGE) == -1 && errno == ENOSPC, "65th page returns ENOSPC");
    check(ftruncate(big, PAGE) == 0, "ftruncate to 1 page");
    if (statfs("/tmp", &sf) != 0) die("statfs after truncate");
    check(sf.f_bfree == 63, "63 pages reclaimed after ftruncate");
    close(big);
    unlink("/tmp/big.bin");

    /* 5. flock advisory locking on tmpfs */
    int lfd = open("/tmp/lock.bin", O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (lfd < 0) die("open lock.bin");
    check(flock(lfd, LOCK_EX | LOCK_NB) == 0, "parent flock LOCK_EX");
    pid = fork();
    if (pid < 0) die("fork flock");
    if (pid == 0) {
        int cfd = open("/tmp/lock.bin", O_RDWR);
        if (cfd < 0) _exit(2);
        int r = flock(cfd, LOCK_EX | LOCK_NB);
        _exit((r == -1 && errno == EWOULDBLOCK) ? 0 : 3);
    }
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0)
        die("flock child check failed");
    close(lfd);
    unlink("/tmp/lock.bin");

    puts("tmpfs checks passed");
    return 0;
}
