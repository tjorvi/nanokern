#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static void die(const char *msg) {
    fprintf(stderr, "FAIL %s: errno=%d (%s)\n", msg, errno, strerror(errno));
    exit(1);
}

#define CHECK(cond, msg) do { if (!(cond)) die(msg); } while (0)

static void sleep_ms(int ms) {
    struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
}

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

static void wait_file(const char *path) {
    struct stat st;
    for (int i = 0; i < 5000; i++) {
        if (stat(path, &st) == 0) return;
        sleep_ms(1);
    }
    die("timeout waiting for peer file");
}

static void race_lock(int id) {
    char tmp[64];
    snprintf(tmp, sizeof(tmp), "/work/counter.tmp.%d", id);
    for (int iter = 0; iter < 50; iter++) {
        int lfd;
        for (;;) {
            lfd = open("/work/index.lock", O_CREAT | O_EXCL | O_WRONLY, 0644);
            if (lfd >= 0) break;
            CHECK(errno == EEXIST, "lock EEXIST");
            sleep_ms(1);
        }
        close(lfd);

        // Read current counter (local RO read), increment, atomically replace via rename.
        int val = 0;
        int cfd = open("/work/counter", O_RDONLY);
        if (cfd >= 0) {
            char buf[32] = {0};
            ssize_t n = read(cfd, buf, sizeof(buf) - 1);
            if (n > 0) val = atoi(buf);
            close(cfd);
        }
        val += 1;
        char out[32];
        int len = snprintf(out, sizeof(out), "%d\n", val);
        int tfd = open(tmp, O_CREAT | O_WRONLY | O_TRUNC, 0644);
        CHECK(tfd >= 0, "open counter.tmp");
        write_all(tfd, out, (size_t)len);
        close(tfd);
        CHECK(rename(tmp, "/work/counter") == 0, "rename counter");
        CHECK(unlink("/work/index.lock") == 0, "unlink index.lock");
    }
}

static int run_watch(void) {
    if (mkdir("/watch", 0755) < 0) CHECK(errno == EEXIST, "mkdir /watch");
    int ifd = inotify_init1(IN_NONBLOCK);
    CHECK(ifd >= 0, "inotify_init1");
    int wd = inotify_add_watch(ifd, "/watch", IN_CREATE | IN_MODIFY | IN_MOVED_FROM | IN_MOVED_TO | IN_DELETE);
    CHECK(wd >= 0, "inotify_add_watch");

    int ep = epoll_create1(0);
    CHECK(ep >= 0, "epoll_create1");
    struct epoll_event ev = { .events = EPOLLIN, .data.fd = ifd };
    CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, ifd, &ev) == 0, "epoll_ctl");

    // Signal readiness outside /watch so we only receive remote events.
    int rfd = open("/watch.ready", O_CREAT | O_WRONLY | O_TRUNC, 0644);
    CHECK(rfd >= 0, "open /watch.ready");
    close(rfd);

    int got_create = 0, got_modify = 0, got_moved_from = 0, got_moved_to = 0, got_delete = 0;
    uint32_t from_cookie = 0, to_cookie = 0;
    uint8_t buf[4096] __attribute__((aligned(8)));

    while (!(got_create && got_modify && got_moved_from && got_moved_to && got_delete)) {
        struct epoll_event out;
        int n = epoll_wait(ep, &out, 1, 5000);
        CHECK(n == 1, "epoll_wait timeout waiting for remote inotify");
        for (;;) {
            ssize_t r = read(ifd, buf, sizeof(buf));
            if (r < 0 && errno == EAGAIN) break;
            CHECK(r > 0, "read inotify");
            ssize_t pos = 0;
            while (pos < r) {
                const struct inotify_event *e = (const struct inotify_event *)(buf + pos);
                const char *name = e->len ? e->name : "";
                if ((e->mask & IN_CREATE) && strcmp(name, "a.txt") == 0) got_create = 1;
                if ((e->mask & IN_MODIFY) && strcmp(name, "a.txt") == 0) got_modify = 1;
                if ((e->mask & IN_MOVED_FROM) && strcmp(name, "a.txt") == 0) { got_moved_from = 1; from_cookie = e->cookie; }
                if ((e->mask & IN_MOVED_TO) && strcmp(name, "b.txt") == 0) { got_moved_to = 1; to_cookie = e->cookie; }
                if ((e->mask & IN_DELETE) && strcmp(name, "b.txt") == 0) got_delete = 1;
                pos += (ssize_t)(sizeof(struct inotify_event) + e->len);
            }
        }
    }
    CHECK(from_cookie != 0 && from_cookie == to_cookie, "rename cookie match");
    close(ep);
    close(ifd);
    printf("watch passed (create+modify+move+delete)\n");
    return 0;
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

static int run_poke(void) {
    test_sparse_small("/sparse");
    wait_file("/watch.ready");
    sleep_ms(30);
    int fd = open("/watch/a.txt", O_CREAT | O_WRONLY | O_TRUNC, 0644);
    CHECK(fd >= 0, "poke open a.txt");
    write_all(fd, "from-vm2", 8);
    close(fd);
    sleep_ms(10);
    CHECK(rename("/watch/a.txt", "/watch/b.txt") == 0, "poke rename");
    sleep_ms(10);
    CHECK(unlink("/watch/b.txt") == 0, "poke unlink");
    printf("poke passed\n");
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    if (strcmp(argv[1], "watch") == 0) return run_watch();
    if (strcmp(argv[1], "poke") == 0) return run_poke();
    int id = atoi(argv[1]);
    CHECK(id == 1 || id == 2, "id must be 1 or 2");

    // Ensure /work exists (either VM may create it first).
    if (mkdir("/work", 0755) < 0) CHECK(errno == EEXIST, "mkdir /work");

    // 1. Cross-VM live read/write visibility.
    if (id == 1) {
        int fd = open("/work/from_vm1", O_CREAT | O_WRONLY | O_TRUNC, 0644);
        CHECK(fd >= 0, "vm1 open inline");
        write_all(fd, "hello-from-vm1", 14);
        close(fd);

        size_t sz = 65536;
        uint8_t *buf = malloc(sz);
        for (size_t i = 0; i < sz; i++) buf[i] = (uint8_t)((i * 17 + 5) & 0xff);
        fd = open("/work/big_from_vm1", O_CREAT | O_WRONLY | O_TRUNC, 0644);
        CHECK(fd >= 0, "vm1 open big");
        write_all(fd, buf, sz);
        close(fd);
        free(buf);

        fd = open("/work/ready1.tmp", O_CREAT | O_WRONLY | O_TRUNC, 0644);
        CHECK(fd >= 0, "vm1 ready.tmp");
        close(fd);
        CHECK(rename("/work/ready1.tmp", "/work/ready1") == 0, "vm1 rename ready1");

        wait_file("/work/ready2");
        char msg[32] = {0};
        fd = open("/work/from_vm2", O_RDONLY);
        CHECK(fd >= 0, "vm1 open from_vm2");
        read_exact(fd, msg, 14);
        close(fd);
        CHECK(memcmp(msg, "hello-from-vm2", 14) == 0, "vm1 verify from_vm2");
    } else {
        wait_file("/work/ready1");
        char msg[32] = {0};
        int fd = open("/work/from_vm1", O_RDONLY);
        CHECK(fd >= 0, "vm2 open from_vm1");
        read_exact(fd, msg, 14);
        close(fd);
        CHECK(memcmp(msg, "hello-from-vm1", 14) == 0, "vm2 verify from_vm1");

        size_t sz = 65536;
        uint8_t *buf = malloc(sz);
        fd = open("/work/big_from_vm1", O_RDONLY);
        CHECK(fd >= 0, "vm2 open big_from_vm1");
        read_exact(fd, buf, sz);
        close(fd);
        for (size_t i = 0; i < sz; i++) {
            CHECK(buf[i] == (uint8_t)((i * 17 + 5) & 0xff), "vm2 verify big_from_vm1");
        }
        free(buf);

        fd = open("/work/from_vm2", O_CREAT | O_WRONLY | O_TRUNC, 0644);
        CHECK(fd >= 0, "vm2 open from_vm2");
        write_all(fd, "hello-from-vm2", 14);
        close(fd);

        fd = open("/work/ready2.tmp", O_CREAT | O_WRONLY | O_TRUNC, 0644);
        CHECK(fd >= 0, "vm2 ready.tmp");
        close(fd);
        CHECK(rename("/work/ready2.tmp", "/work/ready2") == 0, "vm2 rename ready2");
    }

    // 2. Concurrent O_CREAT|O_EXCL lock race across both VMs (50 iterations each = 100 total).
    race_lock(id);

    // Barrier: mark done and let VM 1 verify final counter == 100.
    char done_tmp[32], done_path[32];
    snprintf(done_tmp, sizeof(done_tmp), "/work/done%d.tmp", id);
    snprintf(done_path, sizeof(done_path), "/work/done%d", id);
    int dfd = open(done_tmp, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    CHECK(dfd >= 0, "done tmp");
    close(dfd);
    CHECK(rename(done_tmp, done_path) == 0, "done rename");

    if (id == 1) {
        wait_file("/work/done2");
        int cfd = open("/work/counter", O_RDONLY);
        CHECK(cfd >= 0, "open final counter");
        char buf[32] = {0};
        ssize_t n = read(cfd, buf, sizeof(buf) - 1);
        close(cfd);
        CHECK(n > 0 && atoi(buf) == 100, "final counter == 100");
        // Fill a directory page with 170 aligned 24-byte records. The
        // destination insert then promotes the directory during rename.
        CHECK(!mkdir("/promote", 0755), "mkdir promote");
        for (int i = 0; i < 170; ++i) {
            snprintf(buf, sizeof(buf), "/promote/f%03d", i);
            int fd = open(buf, O_CREAT | O_EXCL | O_WRONLY, 0600);
            CHECK(fd >= 0 && !close(fd), "fill directory");
        }
        CHECK(!rename(buf, "/promote/f000"), "rename during promotion");
        struct stat st;
        CHECK(stat(buf, &st) < 0 && errno == ENOENT, "stale rename source");
        CHECK(!stat("/promote/f000", &st), "lost rename target");
        printf("vm1 shared passed (counter=100)\n");
    } else {
        wait_file("/work/done1");
        printf("vm2 shared passed\n");
    }
    return 0;
}
