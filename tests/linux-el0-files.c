// Files with no host service: the guest VFS's own volumes, a DiskFS volume
// at /data and a tmpfs at /ram. Run "write" first, then "read" against the
// same image to see the volume persist.
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

static void check(int cond, const char *what) {
    if (!cond) {
        printf("FAIL: %s (errno=%d)\n", what, errno);
        exit(1);
    }
}

static void put(const char *path, const char *text) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    check(fd >= 0, path);
    check(write(fd, text, strlen(text)) == (ssize_t)strlen(text), "write");
    check(close(fd) == 0, "close");
}

static void expect(const char *path, const char *text) {
    char buf[256] = {0};
    int fd = open(path, O_RDONLY);
    check(fd >= 0, path);
    ssize_t n = read(fd, buf, sizeof buf - 1);
    check(n == (ssize_t)strlen(text) && memcmp(buf, text, n) == 0, "contents");
    struct stat st;
    check(fstat(fd, &st) == 0 && st.st_size == n && S_ISREG(st.st_mode), "fstat");
    check(lseek(fd, 2, SEEK_SET) == 2 && read(fd, buf, 3) == 3 && memcmp(buf, text + 2, 3) == 0, "lseek");
    check(close(fd) == 0, "close");
}

static int count(const char *dir) {
    DIR *d = opendir(dir);
    check(d != NULL, dir);
    int n = 0;
    for (struct dirent *e; (e = readdir(d));)
        if (strcmp(e->d_name, ".") && strcmp(e->d_name, "..")) n++;
    closedir(d);
    return n;
}

int main(int argc, char **argv) {
    if (argc == 2 && !strncmp(argv[1], "branch-", 7)) {
        expect("/src/sub/file", "lower");
        if (!strcmp(argv[1], "branch-noop")) {
            put("/src/sub/file", "lower");
            put("/src/remove", "temporary");
            check(unlink("/src/remove") == 0, "undo create");
            return 0;
        }
        put("/src/sub/file", "changed");
        expect("/src/link", "changed");
        check(unlink("/src/duplicate") == 0, "delete");
        check(mkdir("/src/new", 0700) == 0, "new directory");
        put("/src/new/tmp", "created");
        check(rename("/src/new/tmp", "/src/new/program") == 0, "rename");
        check(chmod("/src/new/program", 0755) == 0, "executable");
        check(symlink("new/program", "/src/tool") == 0, "symlink");
        expect("/src/tool", "created");
        int fd = open("/src/sub/a\tb", O_RDWR);
        check(fd >= 0 && pwrite(fd, "ig", 2, 1) == 2 && close(fd) == 0, "partial write");
        expect("/src/sub/a\tb", "tigbed");
        if (!strcmp(argv[1], "branch-fail")) return 42;
        if (!strcmp(argv[1], "branch-race")) {
            put("/alias/sub/file", "modified");
            expect("/other/sub/file", "lower");
            put("/other/sub/file", "independent");
            put("/signal/ready", "ready");
            while (access("/signal/go", F_OK)) usleep(10000);
            expect("/src/sub/file", "changed");
        }
        return 0;
    }
    if (argc == 2 && !strcmp(argv[1], "mixed")) {
        struct stat first, second;
        expect("/a/value", "first");
        expect("/b/value", "second");
        check(stat("/a/value", &first) == 0 && stat("/b/value", &second) == 0 &&
              first.st_dev != second.st_dev, "independent image devices");
        put("/a/value", "first edited");
        put("/b/value", "second edited");
        check(rename("/a/value", "/b/value") < 0 && errno == EXDEV, "cross-image rename");
        expect("/a/value", "first edited");
        expect("/b/value", "second edited");
        expect("/tree/sub/file", "lower");
        put("/tree/sub/file", "edited git");
        expect("/tree/sub/file", "edited git");
        expect("/host/value", "first");
        put("/host/value", "edited host");
        expect("/host/value", "edited host");
        expect("/layer/value", "second");
        put("/layer/value", "edited image");
        expect("/layer/value", "edited image");
        expect("/original/value", "second");
        put("/tmp1/file", "private");
        check(access("/tmp2/file", F_OK) < 0 && errno == ENOENT, "tmpfs isolation");
        puts("mixed mounts passed");
        return 0;
    }
    if (argc == 2 && !strcmp(argv[1], "mixed-read")) {
        expect("/b/value", "second edited");
        expect("/a/value", "first edited");
        expect("/original/value", "second");
        expect("/host/value", "first");
        expect("/tree/sub/file", "lower");
        puts("independent persistence passed");
        return 0;
    }
    if (argc == 2 && !strcmp(argv[1], "git-committed")) {
        expect("/saved/local", "Upper");
        expect("/saved/new", "created");
        expect("/saved/truncate", "short");
        expect("/base/sub/file", "lower");
        check(access("/saved/sub/gone", F_OK) < 0 && errno == ENOENT, "saved nested whiteout");
        check(access("/saved/remove", F_OK) < 0 && errno == ENOENT, "saved root whiteout");
        puts("git overlay commit passed");
        return 0;
    }
    if (argc == 2 && !strcmp(argv[1], "git")) {
        expect("/base/sub/file", "lower");
        expect("/old/sub/file", "older");
        expect("/old/duplicate", "older");
        expect("/base/link", "lower");
        expect("/base/sub/a\tb", "tabbed");
        struct stat st;
        check(stat("/base/sub/file", &st) == 0 && (st.st_mode & 0111), "executable");
        check(count("/base/sub") == 2, "git readdir");
        check(access("/base/.git", F_OK) < 0 && errno == ENOENT, "hidden metadata");
        check(access("/base/untracked", F_OK) < 0 && errno == ENOENT, "untracked");
        check(open("/base/sub/file", O_WRONLY | O_TRUNC) < 0 && errno == EROFS, "readonly");
        check(unlink("/old/sub/file") < 0 && errno == EROFS, "readonly commit");
        check(mkdir("/ram/view", 0755) == 0 && mkdir("/ram/upper", 0755) == 0 &&
              mkdir("/ram/work", 0755) == 0, "overlay directories");
        check(mount("overlay", "/ram/view", "overlay", 0,
                    "lowerdir=/base,upperdir=/ram/upper,workdir=/ram/work") == 0, "git lower");
        put("/ram/view/sub/file", "changed");
        expect("/ram/view/sub/file", "changed");
        expect("/base/sub/file", "lower");
        puts("git mounts passed");
        return 0;
    }
    if (argc == 2 && !strncmp(argv[1], "overlay-", 8)) {
        check(mkdir("/ram/view", 0700) == 0, "view");
        int result = mount("overlay", "/ram/view", "overlay", 0,
                           "lowerdir=/base,upperdir=/data/upper,workdir=/data/work");
        if (!strcmp(argv[1], "overlay-invalid")) {
            check(result < 0 && errno == ENOTDIR, "reject symlink in workdir");
            return 0;
        }
        check(result == 0, "mount host upper");
        if (!strcmp(argv[1], "overlay-marker")) {
            check(unlink("/ram/view/truncate") < 0 && errno == ENOTDIR, "reject symlink in marker path");
            return 0;
        }
        if (!strcmp(argv[1], "overlay-write")) {
            int fd = open("/ram/view/sub/file", O_RDWR);
            check(fd >= 0 && pwrite(fd, "Upp", 3, 0) == 3 && close(fd) == 0, "copy up file and parent");
            put("/ram/view/truncate", "short");
            put("/ram/view/new", "created");
            check(unlink("/ram/view/sub/gone") == 0, "hide lower file");
            check(unlink("/ram/view/remove") == 0, "root whiteout");
        }
        expect("/ram/view/sub/file", "Upper");
        expect("/ram/view/local", "Upper");
        expect("/ram/view/truncate", "short");
        expect("/ram/view/new", "created");
        expect("/base/sub/file", "lower");
        expect("/base/truncate", "longer text");
        expect("/base/sub/gone", "hidden");
        check(access("/ram/view/sub/gone", F_OK) < 0 && errno == ENOENT, "persistent whiteout");
        check(access("/ram/view/remove", F_OK) < 0 && errno == ENOENT, "persistent root whiteout");
        check(open("/ram/view/escape", O_RDONLY) < 0, "relative symlink read");
        check(open("/ram/view/escape", O_WRONLY | O_TRUNC) < 0, "relative symlink write");
        check(open("/ram/view/out/new", O_WRONLY | O_CREAT, 0600) < 0, "absolute symlink parent");
        check(rename("/ram/view/new", "/ram/view/out/moved") < 0, "symlink rename");
        expect("/ram/view/new", "created");
        puts(argv[1]);
        return 0;
    }
    if (argc == 2 && !strcmp(argv[1], "write")) {
        for (const char *root = "/data"; root; root = strcmp(root, "/data") ? NULL : "/ram") {
            char dir[64], a[64], b[64];
            snprintf(dir, sizeof dir, "%s/dir", root);
            snprintf(a, sizeof a, "%s/a", dir);
            snprintf(b, sizeof b, "%s/b", dir);
            check(mkdir(dir, 0755) == 0, "mkdir");
            put(a, "hello from the guest vfs\n");
            check(rename(a, b) == 0, "rename");
            put(a, "second\n");
            expect(b, "hello from the guest vfs\n");
            check(count(dir) == 2, "readdir");
            check(unlink(a) == 0 && access(a, F_OK) != 0 && errno == ENOENT, "unlink");
            printf("%s passed\n", root);
        }
        check(chdir("/data/dir") == 0, "chdir");
        char cwd[64];
        check(getcwd(cwd, sizeof cwd) && !strcmp(cwd, "/data/dir"), "getcwd");
        expect("b", "hello from the guest vfs\n");
        // Nothing serves paths outside the guest volumes.
        check(open("/etc/passwd", O_RDONLY) < 0 && errno == ENOENT, "no root filesystem");
        printf("paths passed\n");
        return 0;
    }
    if (argc == 2 && !strcmp(argv[1], "read")) {
        expect("/data/dir/b", "hello from the guest vfs\n");
        check(count("/data/dir") == 1, "persisted directory");
        printf("persisted\n");
        return 0;
    }
    if (argc == 2 && !strcmp(argv[1], "host")) {
        expect("/data/input", "from host");
        expect("/data/relative", "from host");
        expect("/data/absolute", "from host");
        check(open("/data/escape", O_RDONLY) < 0, "host symlink escaped");
        check(open("/data/out/file", O_CREAT | O_WRONLY, 0644) < 0, "host parent escaped");
        check(open("/ro/input", O_WRONLY | O_TRUNC) < 0 && errno == EROFS, "read-only file");
        check(unlink("/ro/input") < 0 && errno == EROFS, "read-only unlink");
        check(open("/ro/new", O_CREAT | O_WRONLY, 0644) < 0 && errno == EROFS, "read-only create");
        check(link("/data/input", "/data/link") == 0, "hardlink");
        check(symlink("link", "/data/sym") == 0, "symlink");
        expect("/data/sym", "from host");
        check(rename("/data/link", "/ro/link") < 0 && errno == EXDEV, "cross mount");
        int fd = open("/data/tmp", O_CREAT | O_RDWR, 0644);
        check(fd >= 0 && unlink("/data/tmp") == 0, "unlink open");
        static char bytes[256 * 1024];
        memset(bytes, 'x', sizeof bytes);
        check(write(fd, bytes, sizeof bytes) == sizeof bytes, "large write");
        memset(bytes, 0, sizeof bytes);
        check(pread(fd, bytes, sizeof bytes, 0) == sizeof bytes, "large read");
        for (size_t i = 0; i < sizeof bytes; i++) check(bytes[i] == 'x', "read back");
        check(ftruncate(fd, 1) == 0 && fsync(fd) == 0, "resize and sync");
        struct stat st;
        check(fstat(fd, &st) == 0 && st.st_size == 1 && !st.st_nlink, "unlinked stat");
        close(fd);
        puts("host passed");
        return 0;
    }
    return 2;
}
