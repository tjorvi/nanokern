// File syscalls against the NANO_ROOT tree tests/processes prepares:
// /hello.txt, /up -> ../.. (must stay inside the root), /abs -> /hello.txt.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures;

#define CHECK(cond) do { if (!(cond)) { \
    printf("FAIL line %d: %s (errno %d)\n", __LINE__, #cond, errno); failures++; } } while (0)

static int slurp(const char *path, char *buffer, size_t size) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buffer, size - 1);
    close(fd);
    if (n < 0) return -1;
    buffer[n] = 0;
    return (int)n;
}

int main(int argc, char **argv) {
    char buffer[256];

    printf("argc %d:", argc);
    for (int i = 0; i < argc; i++) printf(" %s", argv[i]);
    printf("\n");

    // Reading, and symlinks resolved inside the root.
    CHECK(slurp("/hello.txt", buffer, sizeof buffer) == 6 && !strcmp(buffer, "hello\n"));
    CHECK(slurp("/abs", buffer, sizeof buffer) == 6);
    CHECK(slurp("/up/up/hello.txt", buffer, sizeof buffer) == 6);
    CHECK(slurp("/../../../hello.txt", buffer, sizeof buffer) == 6);
    CHECK(open("/missing", O_RDONLY) < 0 && errno == ENOENT);
    CHECK(open("/hello.txt/x", O_RDONLY) < 0 && errno == ENOTDIR);
    CHECK(open("/abs", O_RDONLY | O_NOFOLLOW) < 0 && errno == ELOOP);
    char target[64];
    ssize_t length = readlink("/abs", target, sizeof target);
    CHECK(length == 10 && !memcmp(target, "/hello.txt", 10));

    // Writing, seeking, and stat.
    CHECK(mkdir("/work", 0755) == 0);
    CHECK(mkdir("/work", 0755) < 0 && errno == EEXIST);
    CHECK(chdir("/work") == 0);
    CHECK(getcwd(buffer, sizeof buffer) && !strcmp(buffer, "/work"));
    int fd = open("data", O_RDWR | O_CREAT | O_EXCL, 0644);
    CHECK(fd >= 0);
    CHECK(write(fd, "0123456789", 10) == 10);
    CHECK(lseek(fd, 2, SEEK_SET) == 2);
    CHECK(read(fd, buffer, 3) == 3 && !memcmp(buffer, "234", 3));
    CHECK(pread(fd, buffer, 2, 8) == 2 && !memcmp(buffer, "89", 2));
    struct stat st;
    CHECK(fstat(fd, &st) == 0 && st.st_size == 10 && S_ISREG(st.st_mode));
    CHECK(ftruncate(fd, 4) == 0);
    CHECK(stat("/work/data", &st) == 0 && st.st_size == 4);
    int copy = dup(fd);
    CHECK(copy > fd);
    CHECK(lseek(copy, 0, SEEK_CUR) == lseek(fd, 0, SEEK_CUR));
    CHECK(fcntl(copy, F_GETFD) == 0);
    CHECK(close(copy) == 0 && close(copy) < 0 && errno == EBADF);
    CHECK(close(fd) == 0);
    CHECK(open("data", O_CREAT | O_EXCL | O_WRONLY, 0644) < 0 && errno == EEXIST);
    CHECK(access("data", R_OK | W_OK) == 0);

    // stdio through the descriptor table.
    FILE *f = fopen("/work/notes", "w");
    CHECK(f != NULL);
    fprintf(f, "line %d\n", 1);
    fprintf(f, "line %d\n", 2);
    CHECK(fclose(f) == 0);
    f = fopen("/work/notes", "r");
    int lines = 0;
    while (fgets(buffer, sizeof buffer, f)) lines++;
    fclose(f);
    CHECK(lines == 2);

    // Directories, relative lookups, rename, and removal.
    int dir = open("/work", O_RDONLY | O_DIRECTORY);
    CHECK(dir >= 0);
    CHECK(renameat(dir, "notes", dir, "renamed") == 0);
    CHECK(faccessat(dir, "renamed", F_OK, 0) == 0);
    CHECK(close(dir) == 0);
    DIR *listing = opendir("/work");
    int seen = 0;
    struct dirent *entry;
    while ((entry = readdir(listing))) {
        if (!strcmp(entry->d_name, "data") && entry->d_type == DT_REG) seen |= 1;
        if (!strcmp(entry->d_name, "renamed")) seen |= 2;
        if (!strcmp(entry->d_name, "notes")) seen |= 4;
    }
    closedir(listing);
    CHECK(seen == 3);
    CHECK(rmdir("/work") < 0 && errno == ENOTEMPTY);
    CHECK(unlink("data") == 0 && unlink("renamed") == 0);
    CHECK(chdir("..") == 0);
    CHECK(rmdir("/work") == 0);
    CHECK(stat("/work", &st) < 0 && errno == ENOENT);

    // Symlinks, hard links, FIFOs, and statx. Targets resolve in the guest.
    CHECK(symlink("/hello.txt", "/sym") == 0);
    CHECK(symlink("/hello.txt", "/sym") < 0 && errno == EEXIST);
    CHECK(slurp("/sym", buffer, sizeof buffer) == 6);
    CHECK(symlink("up/up/hello.txt", "/rel") == 0);
    CHECK(slurp("/rel", buffer, sizeof buffer) == 6);
    CHECK(link("/hello.txt", "/hard") == 0);
    CHECK(stat("/hard", &st) == 0 && st.st_nlink == 2);
    CHECK(link("/sym", "/hardsym") == 0);  // The link itself, not its target.
    CHECK(lstat("/hardsym", &st) == 0 && S_ISLNK(st.st_mode));
    CHECK(linkat(AT_FDCWD, "/sym", AT_FDCWD, "/hardfollow", AT_SYMLINK_FOLLOW) == 0);
    CHECK(lstat("/hardfollow", &st) == 0 && S_ISREG(st.st_mode) && st.st_nlink == 3);
    CHECK(link("/", "/rootlink") < 0 && errno == EPERM);
    CHECK(mknod("/fifo", S_IFIFO | 0600, 0) == 0);
    CHECK(stat("/fifo", &st) == 0 && S_ISFIFO(st.st_mode));
    CHECK(mknod("/plain", S_IFREG | 0600, 0) == 0);
    CHECK(stat("/plain", &st) == 0 && S_ISREG(st.st_mode) && st.st_size == 0);
    CHECK(mknod("/dev0", S_IFCHR | 0600, 0) < 0 && errno == EPERM);
    struct statx sx;
    CHECK(statx(AT_FDCWD, "/sym", 0, STATX_BASIC_STATS, &sx) == 0);
    CHECK((sx.stx_mask & STATX_BASIC_STATS) == STATX_BASIC_STATS && S_ISREG(sx.stx_mode));
    CHECK(sx.stx_size == 6 && sx.stx_nlink == 3 && sx.stx_mtime.tv_sec > 1000000000);
    CHECK(statx(AT_FDCWD, "/sym", AT_SYMLINK_NOFOLLOW, STATX_BASIC_STATS, &sx) == 0 && S_ISLNK(sx.stx_mode));
    CHECK(statx(AT_FDCWD, "/missing", 0, STATX_BASIC_STATS, &sx) < 0 && errno == ENOENT);
    fd = open("/hello.txt", O_RDONLY);
    CHECK(statx(fd, "", AT_EMPTY_PATH, STATX_BASIC_STATS, &sx) == 0 && sx.stx_size == 6);
    close(fd);
    const char *made[] = {"/sym", "/rel", "/hard", "/hardsym", "/hardfollow", "/fifo", "/plain"};
    for (size_t i = 0; i < sizeof made / sizeof *made; i++) CHECK(unlink(made[i]) == 0);

    // File-backed mmap: private copies, offsets, the zeroed tail past the
    // end of the file, PROT_NONE opened later, and the errors.
    fd = open("/mapped", O_RDWR | O_CREAT | O_TRUNC, 0644);
    CHECK(fd >= 0);
    static char page[16384 + 5];
    memset(page, 'a', 16384);
    memcpy(page + 16384, "tail!", 5);
    CHECK(write(fd, page, sizeof page) == (ssize_t)sizeof page);
    char *map = mmap(0, 32768, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    CHECK(map != MAP_FAILED && map[0] == 'a' && !memcmp(map + 16384, "tail!", 5) && map[16389] == 0);
    map[0] = 'z';  // Private: the file keeps its byte.
    CHECK(pread(fd, buffer, 1, 0) == 1 && buffer[0] == 'a');
    CHECK(munmap(map, 32768) == 0);
    map = mmap(0, 16384, PROT_READ, MAP_PRIVATE, fd, 16384);
    CHECK(map != MAP_FAILED && !memcmp(map, "tail!", 5));
    munmap(map, 16384);
    map = mmap(0, 16384, PROT_NONE, MAP_PRIVATE, fd, 0);
    CHECK(map != MAP_FAILED && mprotect(map, 16384, PROT_READ) == 0 && map[100] == 'a');
    munmap(map, 16384);
    map = mmap(0, 16384, PROT_READ, MAP_SHARED, fd, 0);
    CHECK(map != MAP_FAILED && map[1] == 'a');
    CHECK(mprotect(map, 16384, PROT_READ | PROT_WRITE) < 0 && errno == EACCES);
    munmap(map, 16384);
    CHECK(mmap(0, 16384, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0) == MAP_FAILED && errno == ENODEV);
    CHECK(mmap(0, 16384, PROT_READ, MAP_PRIVATE, fd, 100) == MAP_FAILED && errno == EINVAL);
    close(fd);
    fd = open("/mapped", O_WRONLY);
    CHECK(mmap(0, 16384, PROT_READ, MAP_PRIVATE, fd, 0) == MAP_FAILED && errno == EACCES);
    close(fd);
    fd = open("/", O_RDONLY | O_DIRECTORY);
    CHECK(mmap(0, 16384, PROT_READ, MAP_PRIVATE, fd, 0) == MAP_FAILED && errno == ENODEV);
    close(fd);
    CHECK(mmap(0, 16384, PROT_READ, MAP_PRIVATE, 99, 0) == MAP_FAILED && errno == EBADF);
    CHECK(unlink("/mapped") == 0);

    // A pipe within the process.
    int ends[2];
    CHECK(pipe(ends) == 0);
    CHECK(write(ends[1], "ping", 4) == 4);
    CHECK(read(ends[0], buffer, 4) == 4 && !memcmp(buffer, "ping", 4));
    close(ends[0]);
    close(ends[1]);

    // Standard input comes from the runner's.
    ssize_t n = read(0, buffer, sizeof buffer - 1);
    CHECK(n >= 0);
    buffer[n > 0 ? n : 0] = 0;
    printf("stdin: %s", buffer);

    printf(failures ? "file checks failed\n" : "file checks passed\n");
    return failures ? 1 : 0;
}
