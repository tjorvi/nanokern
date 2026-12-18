#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

static void die(const char *what) {
    fprintf(stderr, "fsbench: %s: %s\n", what, strerror(errno));
    exit(1);
}

int main(int argc, char **argv) {
    const char *root = argc > 1 ? argv[1] : "/bench";
    char path[256], path2[256];
    static char buf[4096];
    static char big[65536];
    memset(buf, 'A', sizeof(buf));
    memset(big, 'B', sizeof(big));

    if (mkdir(root, 0755) < 0 && errno != EEXIST) die("mkdir root");

    double total = 0.0, t0, dt;

    /* 1. mkdir (128 dirs) */
    t0 = now_ms();
    for (int i = 0; i < 128; i++) {
        snprintf(path, sizeof(path), "%s/d%03d", root, i);
        if (mkdir(path, 0755) < 0) die("mkdir");
    }
    dt = now_ms() - t0; total += dt;
    printf("%-32s %7.1f ms\n", "mkdir (128 dirs)", dt);

    /* 2. create + 4K write + close (10k files) */
    t0 = now_ms();
    for (int i = 0; i < 10000; i++) {
        snprintf(path, sizeof(path), "%s/d%03d/f%05d", root, i & 127, i);
        int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
        if (fd < 0) die("create");
        if (write(fd, buf, sizeof(buf)) != (ssize_t)sizeof(buf)) die("write 4k");
        close(fd);
    }
    dt = now_ms() - t0; total += dt;
    printf("%-32s %7.1f ms\n", "create + 4K write + close (10k)", dt);

    /* 3. stat (10k files) */
    struct stat st;
    t0 = now_ms();
    for (int i = 0; i < 10000; i++) {
        snprintf(path, sizeof(path), "%s/d%03d/f%05d", root, i & 127, i);
        if (stat(path, &st) < 0) die("stat");
    }
    dt = now_ms() - t0; total += dt;
    printf("%-32s %7.1f ms\n", "stat (10k)", dt);

    /* 4. open + 4K read + close (10k files) */
    t0 = now_ms();
    for (int i = 0; i < 10000; i++) {
        snprintf(path, sizeof(path), "%s/d%03d/f%05d", root, i & 127, i);
        int fd = open(path, O_RDONLY);
        if (fd < 0) die("open read");
        if (read(fd, buf, sizeof(buf)) != (ssize_t)sizeof(buf)) die("read 4k");
        close(fd);
    }
    dt = now_ms() - t0; total += dt;
    printf("%-32s %7.1f ms\n", "open + 4K read + close (10k)", dt);

    /* 5. link (10k files) */
    t0 = now_ms();
    for (int i = 0; i < 10000; i++) {
        snprintf(path, sizeof(path), "%s/d%03d/f%05d", root, i & 127, i);
        snprintf(path2, sizeof(path2), "%s/d%03d/l%05d", root, i & 127, i);
        if (link(path, path2) < 0) die("link");
    }
    dt = now_ms() - t0; total += dt;
    printf("%-32s %7.1f ms\n", "link (10k)", dt);

    /* 6. rename (10k files) */
    t0 = now_ms();
    for (int i = 0; i < 10000; i++) {
        snprintf(path, sizeof(path), "%s/d%03d/l%05d", root, i & 127, i);
        snprintf(path2, sizeof(path2), "%s/d%03d/r%05d", root, i & 127, i);
        if (rename(path, path2) < 0) die("rename");
    }
    dt = now_ms() - t0; total += dt;
    printf("%-32s %7.1f ms\n", "rename (10k)", dt);

    /* 7. unlink (20k files) */
    t0 = now_ms();
    for (int i = 0; i < 10000; i++) {
        snprintf(path, sizeof(path), "%s/d%03d/f%05d", root, i & 127, i);
        if (unlink(path) < 0) die("unlink f");
        snprintf(path2, sizeof(path2), "%s/d%03d/r%05d", root, i & 127, i);
        if (unlink(path2) < 0) die("unlink r");
    }
    dt = now_ms() - t0; total += dt;
    printf("%-32s %7.1f ms\n", "unlink (20k)", dt);

    /* 8. seq write 100 MiB */
    snprintf(path, sizeof(path), "%s/seq.bin", root);
    t0 = now_ms();
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fd < 0) die("open seq write");
    for (int i = 0; i < 1600; i++) {
        if (write(fd, big, sizeof(big)) != (ssize_t)sizeof(big)) die("seq write");
    }
    close(fd);
    dt = now_ms() - t0; total += dt;
    printf("%-32s %7.1f ms\n", "seq write 100 MiB", dt);

    /* 9. seq read 100 MiB */
    t0 = now_ms();
    fd = open(path, O_RDONLY);
    if (fd < 0) die("open seq read");
    for (int i = 0; i < 1600; i++) {
        if (read(fd, big, sizeof(big)) != (ssize_t)sizeof(big)) die("seq read");
    }
    close(fd);
    dt = now_ms() - t0; total += dt;
    printf("%-32s %7.1f ms\n", "seq read 100 MiB", dt);

    printf("%-32s %7.1f ms\n", "TOTAL", total);
    return 0;
}
