// Files with no host service: the guest VFS's own volumes, a DiskFS volume
// at /data and a tmpfs at /ram. Run "write" first, then "read" against the
// same image to see the volume persist.
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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
    return 2;
}
