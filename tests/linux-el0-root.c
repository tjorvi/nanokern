// A guest volume as the root, with no host service: absolute, relative and
// directory-relative paths, the working directory and listings of /. Run
// "write" on a fresh root, then "read" against the same DiskFS image to see
// it persist. With "tmp" as a second argument, a guest tmpfs at /tmp sits on
// the root volume.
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

static void put(int dir, const char *path, const char *text) {
    int fd = openat(dir, path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    check(fd >= 0, path);
    check(write(fd, text, strlen(text)) == (ssize_t)strlen(text), "write");
    check(close(fd) == 0, "close");
}

static void expect(int dir, const char *path, const char *text) {
    char buf[256] = {0};
    int fd = openat(dir, path, O_RDONLY);
    check(fd >= 0, path);
    ssize_t n = read(fd, buf, sizeof buf - 1);
    check(n == (ssize_t)strlen(text) && memcmp(buf, text, n) == 0, path);
    check(close(fd) == 0, "close");
}

static int listed(const char *dir, const char *name) {
    DIR *d = opendir(dir);
    check(d != NULL, dir);
    int found = 0;
    for (struct dirent *e; (e = readdir(d));) found |= !strcmp(e->d_name, name);
    closedir(d);
    return found;
}

static void cwd_is(const char *want) {
    char cwd[256];
    check(getcwd(cwd, sizeof cwd) && !strcmp(cwd, want), want);
}

int main(int argc, char **argv) {
    int tmp = argc == 3 && !strcmp(argv[2], "tmp");
    struct stat root, st;
    check(stat("/", &root) == 0 && S_ISDIR(root.st_mode), "stat /");
    if (argc >= 2 && !strcmp(argv[1], "write")) {
        cwd_is("/");
        check(mkdir("/usr", 0755) == 0 && mkdir("usr/lib", 0755) == 0, "mkdir");
        check(mkdir("/usr/lib/python3", 0755) == 0, "nested mkdir");
        put(AT_FDCWD, "/usr/lib/python3/site.py", "import os\n");
        check(listed("/", "usr") && listed("/usr/lib", "python3"), "listing");
        check(chdir("/usr/lib") == 0, "chdir");
        cwd_is("/usr/lib");
        expect(AT_FDCWD, "python3/site.py", "import os\n");
        expect(AT_FDCWD, "../lib/./python3/site.py", "import os\n");
        expect(AT_FDCWD, "../../../usr/lib/python3/site.py", "import os\n");
        check(chdir("python3") == 0, "relative chdir");
        cwd_is("/usr/lib/python3");
        check(chdir("..") == 0 && chdir("/") == 0, "chdir /");
        cwd_is("/");
        check(chdir("..") == 0, "chdir above /");
        cwd_is("/");
        int dir = open("/usr", O_RDONLY | O_DIRECTORY);
        check(dir >= 0, "open dir");
        put(dir, "lib/python3/os.py", "sep = '/'\n");
        expect(AT_FDCWD, "usr/lib/python3/os.py", "sep = '/'\n");
        check(symlinkat("lib/python3", dir, "py") == 0, "symlink");
        expect(AT_FDCWD, "/usr/py/os.py", "sep = '/'\n");
        check(fchdir(dir) == 0, "fchdir");
        cwd_is("/usr");
        check(close(dir) == 0 && chdir("/") == 0, "close dir");
        check(rename("/usr/lib/python3/os.py", "/os.py") == 0 && access("/os.py", R_OK) == 0, "rename");
        check(unlink("/os.py") == 0 && access("/os.py", F_OK) < 0 && errno == ENOENT, "unlink");
        check(open("/etc/passwd", O_RDONLY) < 0 && errno == ENOENT, "missing file");
        if (tmp) {
            put(AT_FDCWD, "/tmp/scratch", "fast\n");
            expect(AT_FDCWD, "/tmp/../tmp/scratch", "fast\n");
            check(stat("/tmp", &st) == 0 && st.st_dev != root.st_dev, "tmpfs device");
            check(listed("/", "tmp"), "listing the tmpfs mount point");
        }
        printf("root passed\n");
        return 0;
    }
    if (argc >= 2 && !strcmp(argv[1], "read")) {
        expect(AT_FDCWD, "/usr/py/site.py", "import os\n");
        check(access("/os.py", F_OK) < 0, "unlink persisted");
        if (tmp) check(access("/tmp/scratch", F_OK) < 0 && errno == ENOENT, "tmpfs is fresh");
        printf("persisted\n");
        return 0;
    }
    return 2;
}
