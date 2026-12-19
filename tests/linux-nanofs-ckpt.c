#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

static void die(const char *msg) {
    fprintf(stderr, "FAIL %s: errno=%d (%s)\n", msg, errno, strerror(errno));
    exit(1);
}
#define CHECK(cond, msg) do { if (!(cond)) die(msg); } while (0)

static void write_file(const char *path, const void *buf, size_t n) {
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    CHECK(fd >= 0, path);
    const uint8_t *p = buf;
    while (n > 0) {
        ssize_t w = write(fd, p, n);
        CHECK(w > 0, "write");
        p += w; n -= (size_t)w;
    }
    close(fd);
}

static void check_file(const char *path, const void *expected, size_t n) {
    int fd = open(path, O_RDONLY);
    CHECK(fd >= 0, path);
    uint8_t *buf = malloc(n + 1);
    size_t got = 0;
    while (got < n + 1) {
        ssize_t r = read(fd, buf + got, n + 1 - got);
        if (r == 0) break;
        CHECK(r > 0, "read");
        got += (size_t)r;
    }
    close(fd);
    CHECK(got == n && memcmp(buf, expected, n) == 0, path);
    free(buf);
}

static int exists(const char *path) {
    struct stat st;
    return stat(path, &st) == 0;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    uint8_t big_v1[16384], big_v2[16384];
    for (size_t i = 0; i < sizeof(big_v1); i++) {
        big_v1[i] = (uint8_t)((i * 31 + 7) & 0xff);
        big_v2[i] = (uint8_t)((i * 13 + 99) & 0xff);
    }

    if (!strcmp(argv[1], "reuse")) {
        // A post-rollback promotion must start with empty hash buckets.
        for (int i = 0; i < 256; i++) {
            char path[32];
            snprintf(path, sizeof(path), "/entry-%d", i);
            CHECK(!mkdir(path, 0700), "stale entry after rollback");
        }
        puts("page reuse passed");
        return 0;
    }

    if (strcmp(argv[1], "run") == 0) {
        CHECK(mkdir("/app", 0755) == 0, "mkdir /app");
        CHECK(mkdir("/app/olddir", 0755) == 0, "mkdir /app/olddir");
        write_file("/app/keep.txt", "original-keep", 13);
        write_file("/app/modify.txt", "before-v1", 9);
        write_file("/app/big.bin", big_v1, sizeof(big_v1));
        write_file("/app/delete_me.txt", "bye", 3);
        write_file("/app/olddir/stale.txt", "stale", 5);

        // Trigger guest checkpoint via setxattr("user.nanofs.checkpoint")
        CHECK(setxattr("/", "user.nanofs.checkpoint", "after-base", 10, 0) == 0, "setxattr checkpoint");
        char cid[16] = {0};
        ssize_t clen = getxattr("/", "user.nanofs.checkpoint", cid, sizeof(cid) - 1);
        CHECK(clen > 0 && strcmp(cid, "2") == 0, "getxattr checkpoint == 2");

        // Post-checkpoint mutations: modify inline + multi-page, delete, opaque dir replace, temp file
        write_file("/app/modify.txt", "after-v2", 8);
        write_file("/app/big.bin", big_v2, sizeof(big_v2));
        CHECK(unlink("/app/delete_me.txt") == 0, "unlink delete_me");
        CHECK(unlink("/app/olddir/stale.txt") == 0, "unlink stale");
        CHECK(rmdir("/app/olddir") == 0, "rmdir olddir");
        CHECK(mkdir("/app/olddir", 0755) == 0, "mkdir olddir");
        write_file("/app/olddir/fresh.txt", "fresh", 5);
        write_file("/app/new.txt", "brand-new", 9);
        write_file("/app/tmp.tmp", "ephemeral", 9);
        CHECK(unlink("/app/tmp.tmp") == 0, "unlink tmp.tmp");
        printf("ckpt run passed\n");
        return 0;
    }

    if (strcmp(argv[1], "verify-v1") == 0) {
        check_file("/app/keep.txt", "original-keep", 13);
        check_file("/app/modify.txt", "before-v1", 9);
        check_file("/app/big.bin", big_v1, sizeof(big_v1));
        check_file("/app/delete_me.txt", "bye", 3);
        check_file("/app/olddir/stale.txt", "stale", 5);
        CHECK(!exists("/app/olddir/fresh.txt"), "fresh.txt should be gone after rollback");
        CHECK(!exists("/app/new.txt"), "new.txt should be gone after rollback");
        printf("verify-v1 passed\n");
        return 0;
    }

    if (strcmp(argv[1], "verify-v2") == 0) {
        check_file("/app/keep.txt", "original-keep", 13);
        check_file("/app/modify.txt", "after-v2", 8);
        check_file("/app/big.bin", big_v2, sizeof(big_v2));
        CHECK(!exists("/app/delete_me.txt"), "delete_me should be gone in v2");
        CHECK(!exists("/app/olddir/stale.txt"), "stale.txt should be gone in v2");
        check_file("/app/olddir/fresh.txt", "fresh", 5);
        check_file("/app/new.txt", "brand-new", 9);
        printf("verify-v2 passed\n");
        return 0;
    }
    return 2;
}
