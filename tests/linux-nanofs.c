#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static void die(const char *msg) {
    fprintf(stderr, "FAIL %s: errno=%d (%s)\n", msg, errno, strerror(errno));
    exit(1);
}

#define CHECK(cond, msg) do { if (!(cond)) die(msg); } while (0)

static void write_all(int fd, const void *buf, size_t n) {
    const uint8_t *p = buf;
    while (n > 0) {
        ssize_t w = write(fd, p, n);
        CHECK(w > 0, "write_all");
        p += w;
        n -= (size_t)w;
    }
}

static void read_exact(int fd, void *buf, size_t n) {
    uint8_t *p = buf;
    while (n > 0) {
        ssize_t r = read(fd, p, n);
        CHECK(r > 0, "read_exact");
        p += r;
        n -= (size_t)r;
    }
}

static void *fp_worker(void *arg) {
    int id = (int)(intptr_t)arg;
    double acc = (double)id + 0.125;
    char path[64];
    snprintf(path, sizeof(path), "/work/fp_%d", id);
    for (int i = 0; i < 64; i++) {
        acc = acc * 1.0001 + 0.5;
        int fd = open(path, O_CREAT | O_RDWR | O_TRUNC, 0644);
        CHECK(fd >= 0, "fp_worker open");
        write_all(fd, &acc, sizeof(acc));
        struct stat st;
        CHECK(fstat(fd, &st) == 0 && st.st_size == sizeof(acc), "fp_worker fstat");
        close(fd);
    }
    double expect = (double)id + 0.125;
    for (int i = 0; i < 64; i++) expect = expect * 1.0001 + 0.5;
    CHECK(acc == expect, "fp_worker precision");
    CHECK(unlink(path) == 0, "fp_worker unlink");
    return NULL;
}

static void test_asid_fp_wx(void) {
    // 1. Multi-threaded lazy FP across VFS syscalls.
    pthread_t th[4];
    for (int i = 0; i < 4; i++) CHECK(pthread_create(&th[i], NULL, fp_worker, (void *)(intptr_t)(i + 1)) == 0, "pthread_create");
    for (int i = 0; i < 4; i++) CHECK(pthread_join(th[i], NULL) == 0, "pthread_join");

    // 2. fork() COW isolation (ASID flush on parent).
    volatile int *shared_or_cow = mmap(NULL, 16384, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(shared_or_cow != MAP_FAILED, "mmap cow");
    *shared_or_cow = 111;
    pid_t pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        *shared_or_cow = 222;
        _exit(*shared_or_cow == 222 ? 0 : 2);
    }
    *shared_or_cow = 333;
    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0, "fork child");
    CHECK(*shared_or_cow == 333, "fork parent COW");
    munmap((void *)shared_or_cow, 16384);

    // 3. PROT_NONE -> RW -> RX (W^X JIT transition, NG on PROT_NONE + batched ic iallu).
    void *code = mmap(NULL, 16384, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(code != MAP_FAILED, "mmap PROT_NONE");
    CHECK(mprotect(code, 16384, PROT_READ | PROT_WRITE) == 0, "mprotect RW");
    uint32_t *insns = (uint32_t *)code;
    insns[0] = 0xd28009a0u; // mov x0, #77
    insns[1] = 0xd65f03c0u; // ret
    CHECK(mprotect(code, 16384, PROT_READ | PROT_EXEC) == 0, "mprotect RX");
    int (*fn)(void) = (int (*)(void))code;
    CHECK(fn() == 77, "wx call");
    munmap(code, 16384);
}

// A small write to a file that truncate already grew past the inline area.
static void test_sparse_small(const char *path) {
    char buf[1000];
    struct stat st;
    int fd = open(path, O_CREAT | O_RDWR | O_TRUNC, 0644);
    CHECK(fd >= 0 && ftruncate(fd, 1000) == 0, "grow empty file");
    CHECK(pwrite(fd, "x", 1, 0) == 1, "small write to sparse file");
    memset(buf, 7, sizeof(buf));
    CHECK(pread(fd, buf, sizeof(buf), 0) == 1000 && buf[0] == 'x', "read sparse file");
    for (int i = 1; i < 1000; i++) CHECK(buf[i] == 0, "sparse file hole");
    CHECK(ftruncate(fd, 10) == 0 && ftruncate(fd, 1000) == 0, "shrink and grow sparse file");
    CHECK(fstat(fd, &st) == 0 && st.st_size == 1000, "sparse file size");
    CHECK(pread(fd, buf, sizeof(buf), 0) == 1000 && buf[0] == 'x' && buf[999] == 0, "reread sparse file");
    close(fd);
}

static void do_write(void) {
    CHECK(mkdir("/work", 0755) == 0 || errno == EEXIST, "mkdir /work");

    // An unlinked inode at a higher slot must survive holes and slot reuse.
    int low = open("/work/low", O_CREAT | O_RDWR, 0600);
    int high = open("/work/high", O_CREAT | O_RDWR, 0600);
    CHECK(low >= 0 && high >= 0, "open pin test");
    write_all(high, "held", 4);
    CHECK(close(low) == 0 && unlink("/work/low") == 0, "leave handle hole");
    CHECK(unlink("/work/high") == 0, "unlink open file");
    low = open("/work/high", O_CREAT | O_EXCL | O_RDWR, 0600);
    CHECK(low >= 0, "reuse lower handle");
    write_all(low, "new!", 4);
    char held[4];
    CHECK(pread(high, held, 4, 0) == 4 && !memcmp(held, "held", 4), "old inode pinned");
    CHECK(close(high) == 0 && close(low) == 0 && !unlink("/work/high"), "release handles");

    // 1. Inline file (<= 40 B) and inline->page promotion.
    int fd = open("/work/inline", O_CREAT | O_RDWR | O_TRUNC, 0644);
    CHECK(fd >= 0, "open inline");
    write_all(fd, "hello-inline", 12);
    close(fd);

    fd = open("/work/promoted", O_CREAT | O_RDWR | O_TRUNC, 0644);
    CHECK(fd >= 0, "open promoted");
    write_all(fd, "short", 5);
    char big200[200];
    for (int i = 0; i < 200; i++) big200[i] = (char)('A' + (i % 26));
    CHECK(lseek(fd, 0, SEEK_SET) == 0, "lseek promoted");
    write_all(fd, big200, sizeof(big200));
    close(fd);

    test_sparse_small("/work/sparse");

    // 2. Depth-1 file (64 KiB contiguous zero-copy write + readback).
    size_t sz64 = 65536;
    uint8_t *b64 = malloc(sz64);
    for (size_t i = 0; i < sz64; i++) b64[i] = (uint8_t)((i * 31 + 7) & 0xff);
    fd = open("/work/file64k", O_CREAT | O_RDWR | O_TRUNC, 0644);
    CHECK(fd >= 0, "open file64k");
    write_all(fd, b64, sz64);
    uint8_t *r64 = malloc(sz64);
    CHECK(lseek(fd, 0, SEEK_SET) == 0, "lseek 64k");
    read_exact(fd, r64, sz64);
    CHECK(memcmp(b64, r64, sz64) == 0, "verify 64k");
    close(fd);
    free(b64);
    free(r64);

    // 3. Depth-2 file (> 2 MiB: 2.5 MiB write, verify, truncate shrink & grow).
    size_t sz2m = 2621440; // 2.5 MiB
    uint8_t *b2m = malloc(sz2m);
    for (size_t i = 0; i < sz2m; i++) b2m[i] = (uint8_t)((i * 13 + 3) & 0xff);
    fd = open("/work/file2m", O_CREAT | O_RDWR | O_TRUNC, 0644);
    CHECK(fd >= 0, "open file2m");
    write_all(fd, b2m, sz2m);
    CHECK(ftruncate(fd, 2200000) == 0, "ftruncate shrink");
    struct stat st;
    CHECK(fstat(fd, &st) == 0 && st.st_size == 2200000, "fstat shrunk");
    uint8_t tail[64];
    CHECK(pread(fd, tail, sizeof(tail), 2200000 - 64) == 64, "pread shrunk tail");
    CHECK(memcmp(tail, b2m + 2200000 - 64, 64) == 0, "verify shrunk tail");
    close(fd);
    free(b2m);

    // 4. Directory hash promotion (> 100 entries), rename, link, unlink, rmdir.
    CHECK(mkdir("/work/many", 0755) == 0, "mkdir /work/many");
    CHECK(mkdir("/work/other", 0755) == 0, "mkdir /work/other");
    for (int i = 0; i < 140; i++) {
        char p[64];
        snprintf(p, sizeof(p), "/work/many/entry_%03d", i);
        fd = open(p, O_CREAT | O_WRONLY | O_TRUNC, 0644);
        CHECK(fd >= 0, "create many");
        write_all(fd, p, strlen(p));
        close(fd);
    }
    CHECK(rmdir("/work/many") == -1 && errno == ENOTEMPTY, "rmdir non-empty");
    CHECK(rename("/work/many/entry_000", "/work/many/renamed_000") == 0, "rename within dir");
    CHECK(rename("/work/many/entry_001", "/work/other/moved_001") == 0, "rename across dir");
    CHECK(link("/work/many/entry_002", "/work/other/hard_002") == 0, "link across dir");
    CHECK(stat("/work/many/entry_002", &st) == 0 && st.st_nlink == 2, "nlink == 2");
    CHECK(unlink("/work/many/entry_003") == 0, "unlink entry_003");
    CHECK(stat("/work/many/entry_003", &st) == -1 && errno == ENOENT, "unlinked ENOENT");

    // 5. Symlinks (inline <= 40 B and external > 40 B).
    CHECK(symlink("inline", "/work/sym_short") == 0, "symlink short");
    const char *long_target = "/work/many/renamed_000_padding_to_exceed_40_bytes_inline_limit";
    CHECK(symlink(long_target, "/work/sym_long") == 0, "symlink long");

    // 6. ASID + lazy-FP + W^X stress.
    test_asid_fp_wx();

    printf("nanofs write passed\n");
}

static void do_verify(void) {
    // 1. Verify persisted files after VM reboot.
    char buf[256];
    int fd = open("/work/inline", O_RDONLY);
    CHECK(fd >= 0, "verify open inline");
    read_exact(fd, buf, 12);
    CHECK(memcmp(buf, "hello-inline", 12) == 0, "verify inline content");
    close(fd);

    fd = open("/work/promoted", O_RDONLY);
    CHECK(fd >= 0, "verify open promoted");
    read_exact(fd, buf, 200);
    for (int i = 0; i < 200; i++) CHECK(buf[i] == (char)('A' + (i % 26)), "verify promoted content");
    close(fd);

    struct stat st;
    CHECK(stat("/work/file64k", &st) == 0 && st.st_size == 65536, "verify file64k stat");
    CHECK(stat("/work/file2m", &st) == 0 && st.st_size == 2200000, "verify file2m stat");
    uint8_t tail[64];
    fd = open("/work/file2m", O_RDONLY);
    CHECK(fd >= 0 && pread(fd, tail, 64, 2200000 - 64) == 64, "verify file2m pread");
    for (int i = 0; i < 64; i++) CHECK(tail[i] == (uint8_t)(((2200000 - 64 + i) * 13 + 3) & 0xff), "verify file2m tail");
    close(fd);

    fd = open("/work/sparse", O_RDONLY);
    CHECK(fd >= 0 && pread(fd, buf, 200, 0) == 200 && buf[0] == 'x' && buf[199] == 0, "verify sparse");
    close(fd);

    // 2. Verify hash-promoted directory, renames, hardlinks, unlinks.
    DIR *d = opendir("/work/many");
    CHECK(d != NULL, "opendir /work/many");
    int count = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") && strcmp(de->d_name, "..")) count++;
    }
    closedir(d);
    CHECK(count == 138, "verify /work/many count"); // 140 - moved_001 - unlinked_003
    CHECK(stat("/work/many/renamed_000", &st) == 0, "verify renamed_000");
    CHECK(stat("/work/other/moved_001", &st) == 0, "verify moved_001");
    struct stat st2;
    CHECK(stat("/work/many/entry_002", &st) == 0 && stat("/work/other/hard_002", &st2) == 0, "verify hardlink");
    CHECK(st.st_ino == st2.st_ino && st.st_nlink == 2, "verify hardlink ino/nlink");

    // 3. Verify symlinks.
    ssize_t rl = readlink("/work/sym_short", buf, sizeof(buf));
    CHECK(rl == 6 && memcmp(buf, "inline", 6) == 0, "verify sym_short");
    const char *long_target = "/work/many/renamed_000_padding_to_exceed_40_bytes_inline_limit";
    rl = readlink("/work/sym_long", buf, sizeof(buf));
    CHECK(rl == (ssize_t)strlen(long_target) && memcmp(buf, long_target, (size_t)rl) == 0, "verify sym_long");

    // 4. Verify :ro enforces EROFS.
    CHECK(open("/work/ro_fail", O_CREAT | O_WRONLY, 0644) == -1 && errno == EROFS, "ro open EROFS");
    CHECK(mkdir("/work/ro_dir", 0755) == -1 && errno == EROFS, "ro mkdir EROFS");
    CHECK(unlink("/work/inline") == -1 && errno == EROFS, "ro unlink EROFS");
    CHECK(rename("/work/inline", "/work/inline2") == -1 && errno == EROFS, "ro rename EROFS");
    CHECK(link("/work/inline", "/work/inline_link") == -1 && errno == EROFS, "ro link EROFS");

    printf("nanofs verify passed\n");
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: linux-nanofs write|verify\n"); return 2; }
    if (strcmp(argv[1], "write") == 0) do_write();
    else if (strcmp(argv[1], "verify") == 0) do_verify();
    else if (!strcmp(argv[1], "publish-error")) {
        int fd = open("/committed", O_WRONLY);
        CHECK(fd >= 0 && write(fd, "wrong", 5) == 5, "dirty before publication failure");
        puts("replace path");
        fflush(stdout);
        CHECK(fsync(fd) == -1 && errno == EIO, "report failed publication");
        puts("observed EIO");
        fflush(stdout);
    } else if (!strcmp(argv[1], "barrier")) {
        int fd = open("/committed", O_CREAT | O_WRONLY, 0600);
        CHECK(fd >= 0, "create durable");
        write_all(fd, "first", 5);
        CHECK(!fsync(fd), "fsync durable");
        CHECK(pwrite(fd, "saved", 5, 0) == 5 && !fdatasync(fd), "fdatasync durable");
        int dir = open("/", O_RDONLY | O_DIRECTORY);
        CHECK(dir >= 0 && !fsync(dir), "sync directory");
        CHECK(pwrite(fd, "dirty", 5, 0) == 5, "uncommitted overwrite");
        puts("kill now");
        fflush(stdout);
        sleep(30);
        return 3;
    } else if (argc == 4 && strlen(argv[3]) == 5 && !strcmp(argv[1], "write-through")) {
        int flags = !strcmp(argv[2], "sync") ? O_SYNC : O_DSYNC;
        int fd = open("/committed", O_WRONLY | flags);
        CHECK(fd >= 0 && write(fd, argv[3], 5) == 5, "synchronous write");
        puts("kill now");
        fflush(stdout);
        sleep(30);
        return 3;
    } else if (argc == 3 && strlen(argv[2]) == 5 && !strcmp(argv[1], "recover")) {
        int fd = open("/committed", O_RDONLY);
        char value[5];
        CHECK(fd >= 0 && read(fd, value, 5) == 5 && !memcmp(value, argv[2], 5), "recover barrier");
        puts("durable recovery passed");
    } else return 2;
    return 0;
}
