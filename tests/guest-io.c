#define _GNU_SOURCE
#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <string.h>
#include <errno.h>
#include <stdlib.h>
#include <sys/uio.h>
#include <sys/mman.h>
#include <sys/file.h>
#include <sys/xattr.h>
#include <poll.h>
#include <time.h>
#define check(x) do { if (!(x)) { fprintf(stderr, "line %d: ", __LINE__); perror(#x); exit(1); } } while (0)
static unsigned char data[262161], copy[sizeof data];
static void exercise(const char *root) {
    char path[128], dest[128];
    snprintf(path,sizeof path,"%s/sub/file",root);
    snprintf(dest,sizeof dest,"%s/sub",root);
    check(!mkdir(dest,0755));
    int f = open(path,O_CREAT|O_EXCL|O_RDWR,0644);
    check(f>=0);
    check(write(f,data,sizeof data)==sizeof data);
    int g = dup(f);
    check(g>=0 && lseek(g,0,SEEK_SET)==0);
    check(read(f,copy,sizeof copy)==sizeof copy && !memcmp(data,copy,sizeof copy));
    check(pwrite(g,"hello",5,16383)==5);
    check(lseek(f,0,SEEK_CUR)==sizeof data);
    check(pread(f,copy,5,16383)==5 && !memcmp(copy,"hello",5));
    struct stat st;
    check(!fstat(g,&st) && st.st_size==sizeof data);
    check(!ftruncate(f,6));
    check(lseek(f,0,SEEK_SET)==0);
    pid_t child = fork();
    check(child>=0);
    if (!child) _exit(read(g,copy,2)==2 && copy[1]==data[1]?0:1);
    int status;
    check(waitpid(child,&status,0)==child && status==0);
    check(lseek(g,0,SEEK_CUR)==2);
    snprintf(dest,sizeof dest,"%s/persist",root);
    check(!rename(path,dest));
    check(!fsync(g) && !close(g) && !close(f));
    f=open(dest,O_RDONLY);
    check(f>=0 && read(f,copy,10)==6 && !memcmp(data,copy,6));
    check(!close(f));
}
// Guest and proxy descriptors share one table owned by the guest VFS.
static void mixed(void) {
    int a = open("/ram/m", O_CREAT|O_RDWR, 0600);
    int h = open("/proc/self/stat", O_RDONLY);
    int b = open("/", O_RDONLY|O_DIRECTORY);
    check(a>=0 && h==a+1 && b==h+1);
    check(open("/proc/self/missing", O_RDONLY)==-1 && errno==ENOENT);
    check(open("/missing", O_RDONLY)==-1 && errno==ENOENT);
    int c = open("/ram/m", O_RDONLY);
    check(c==b+1);
    check(!close(h));
    int d = open("/ram/m", O_RDONLY);
    check(d==h && !close(d) && !close(c));
    int p[2];
    check(!pipe(p) && p[0]==h && p[1]==c);
    check(write(p[1], "pipe", 4)==4 && dup2(p[0], a)==a);
    check(read(a, copy, 4)==4 && !memcmp(copy, "pipe", 4));
    check(dup2(b, p[0])==p[0] && !close(p[1]) && !close(p[0]) && !close(a) && !close(b));
    check(open("/ram/m", O_RDONLY)==a && !close(a) && !unlink("/ram/m"));
}
// The working directory, directory descriptors, `..` and symlinks, inside
// guest mounts and across into host mounts.
static void paths(void) {
    char buf[256];
    struct stat st;
    check(!chdir("/data") && getcwd(buf, sizeof buf) && !strcmp(buf, "/data"));
    int f = open("f", O_CREAT|O_RDWR, 0644);
    check(f>=0 && write(f, "relative", 8)==8);
    check(!mkdir("d", 0755) && !stat("/data/../data/./f", &st) && st.st_size==8);
    int dir = open("d", O_RDONLY|O_DIRECTORY);
    check(dir>=0);
    int g = openat(dir, "../f", O_RDONLY);
    check(g>=0 && read(g, buf, 8)==8 && !memcmp(buf, "relative", 8) && !close(g));
    check(!fstatat(dir, "..", &st, 0) && S_ISDIR(st.st_mode));
    check(!symlink("f", "link") && !symlink("/ram", "ram") && !symlink("../../t", "d/host"));
    check(readlink("link", buf, sizeof buf)==1 && buf[0]=='f');
    check(!lstat("link", &st) && S_ISLNK(st.st_mode) && !stat("link", &st) && st.st_size==8);
    check(!stat("ram/", &st) && S_ISDIR(st.st_mode));
    check(!stat("d/host/guest-io", &st) && S_ISREG(st.st_mode));
    check(!stat("../t/guest-io", &st) && !access("../t/guest-io", X_OK));
    check(access("f", X_OK)==-1 && errno==EACCES);
    check(getxattr("f", "user.x", buf, sizeof buf)==-1 && errno==EOPNOTSUPP);
    struct timespec times[2] = {{1000000000, 5}, {1200000000, 7}};
    check(!utimensat(AT_FDCWD, "f", times, 0) && !stat("f", &st));
    check(st.st_atim.tv_sec==1000000000 && st.st_mtim.tv_sec==1200000000 && st.st_mtim.tv_nsec==7);
    struct statx sx;
    check(!statx(dir, "../f", 0, STATX_BASIC_STATS, &sx) && sx.stx_size==8 && S_ISREG(sx.stx_mode));
    check(!fchdir(dir) && getcwd(buf, sizeof buf) && !strcmp(buf, "/data/d"));
    check(!chdir("../..") && getcwd(buf, sizeof buf) && !strcmp(buf, "/"));
    g = open("data/f", O_RDONLY);
    check(g>=0 && !close(g));
    int root = open("/", O_RDONLY|O_DIRECTORY);
    check(root>=0 && (g = openat(root, "data/d/../f", O_RDONLY))>=0 && !close(g));
    check(!fstatat(root, "data", &st, 0) && S_ISDIR(st.st_mode));
    check(!chdir("/t") && (g = open("../data/f", O_RDONLY))>=0 && !close(g));
    check(!chdir("/"));
    check(!rename("/data/f", "/data/d/moved") && !unlinkat(dir, "moved", 0));
    check(rename("/data/link", "/ram/link")==-1 && errno==EXDEV);
    check(!close(root) && !close(dir) && !close(f));
}

// Shared mappings see writes through descriptors and the other way round,
// across fork and after the mapping goes. Private mappings are copies.
static void maps(void) {
    int f = open("/data/map", O_CREAT|O_RDWR|O_TRUNC, 0644);
    check(f>=0 && !ftruncate(f, 3*16384));
    char *m = mmap(NULL, 3*16384, PROT_READ|PROT_WRITE, MAP_SHARED, f, 0);
    check(m!=MAP_FAILED);
    memcpy(m+16380, "straddle", 8);
    check(pread(f, copy, 8, 16380)==8 && !memcmp(copy, "straddle", 8));
    check(pwrite(f, "written", 7, 40000)==7 && !memcmp(m+40000, "written", 7));
    char *p = mmap(NULL, 16384, PROT_READ|PROT_WRITE, MAP_PRIVATE, f, 32768);
    check(p!=MAP_FAILED && !memcmp(p+40000-32768, "written", 7));
    p[0] = 'X';
    check(m[32768]!='X');
    pid_t child = fork();
    check(child>=0);
    if (!child) { memcpy(m+100, "child", 5); _exit(0); }
    int status;
    check(waitpid(child, &status, 0)==child && status==0);
    check(pread(f, copy, 5, 100)==5 && !memcmp(copy, "child", 5));
    check(!ftruncate(f, 16390) && m[16389]==0 && m[16380]=='s');
    memcpy(m+8, "synced", 6);
    check(!msync(m, 16384, MS_SYNC));
    memcpy(m+20, "last", 4);
    check(!munmap(p, 16384) && !munmap(m, 3*16384) && !close(f));
    f = open("/data/map", O_RDONLY);
    check(f>=0 && pread(f, copy, 24, 0)==24 && !memcmp(copy+8, "synced", 6) && !memcmp(copy+20, "last", 4));
    check(mmap(NULL, 16384, PROT_READ|PROT_WRITE, MAP_SHARED, f, 0)==MAP_FAILED && errno==EACCES);
    check(!close(f));
    int t = open("/ram/map", O_CREAT|O_RDWR, 0644);
    check(t>=0 && write(t, "tmpfs", 5)==5);
    char *r = mmap(NULL, 16384, PROT_READ, MAP_SHARED, t, 0);
    check(r!=MAP_FAILED && !memcmp(r, "tmpfs", 5) && pwrite(t, "T", 1, 0)==1 && r[0]=='T');
    check(!munmap(r, 16384) && !close(t));
}

// Programs run from guest mounts, by absolute and relative path.
static void execs(void) {
    int from = open("/t/guest-io", O_RDONLY), to = open("/data/exe", O_CREAT|O_WRONLY|O_TRUNC, 0755);
    check(from>=0 && to>=0);
    ssize_t n;
    while ((n = read(from, copy, sizeof copy)) > 0) check(write(to, copy, n)==n);
    check(!close(from) && !close(to));
    for (int i = 0; i < 2; i++) {
        pid_t child = fork();
        check(child>=0);
        if (!child) {
            if (i) { check(!chdir("/data")); execl("./exe", "exe", "child", (char *)0); }
            else execl("/data/exe", "exe", "child", (char *)0);
            _exit(99);
        }
        int status;
        check(waitpid(child, &status, 0)==child && WIFEXITED(status) && WEXITSTATUS(status)==42);
    }
}

// Record locks, OFD locks and flock on guest files.
static void locks(void) {
    int f = open("/data/lock", O_CREAT|O_RDWR, 0644), g = open("/data/lock", O_RDWR);
    check(f>=0 && g>=0);
    struct flock l = {.l_type=F_WRLCK, .l_whence=SEEK_SET, .l_start=0, .l_len=10};
    check(!fcntl(f, F_SETLK, &l));
    int gate[2];
    check(!pipe(gate));
    pid_t child = fork();
    check(child>=0);
    if (!child) {
        struct flock m = {.l_type=F_WRLCK, .l_whence=SEEK_SET, .l_start=5, .l_len=1};
        if (fcntl(g, F_SETLK, &m)!=-1 || errno!=EAGAIN) _exit(1);
        struct flock q = m;
        if (fcntl(g, F_GETLK, &q) || q.l_type!=F_WRLCK || q.l_pid!=getppid()) _exit(2);
        check(write(gate[1], "w", 1)==1);
        if (fcntl(g, F_SETLKW, &m)) _exit(3);
        _exit(0);
    }
    char byte;
    check(read(gate[0], &byte, 1)==1);
    struct timespec pause = {0, 50000000};
    nanosleep(&pause, NULL);
    check(!close(g));  // Closing any descriptor of the file drops the process's locks.
    int status;
    check(waitpid(child, &status, 0)==child && WIFEXITED(status) && WEXITSTATUS(status)==0);
    int a = open("/data/lock", O_RDONLY), b = open("/data/lock", O_RDONLY);
    check(!flock(a, LOCK_EX|LOCK_NB) && flock(b, LOCK_SH|LOCK_NB)==-1 && errno==EWOULDBLOCK);
    check(!close(a) && !flock(b, LOCK_SH|LOCK_NB) && !close(b) && !close(f));
}

// Poll and select on guest files, alone and with a pipe; stdout redirected
// to a guest file and back.
static void events(void) {
    int f = open("/ram/poll", O_CREAT|O_RDWR, 0644), p[2];
    check(f>=0 && !pipe(p));
    struct pollfd one[1] = {{f, POLLIN|POLLOUT, 0}};
    check(poll(one, 1, -1)==1 && one[0].revents==(POLLIN|POLLOUT));
    struct pollfd two[2] = {{p[0], POLLIN, 0}, {f, POLLIN, 0}};
    check(poll(two, 2, -1)==1 && two[0].revents==0 && two[1].revents==POLLIN);
    fd_set reads;
    FD_ZERO(&reads); FD_SET(f, &reads); FD_SET(p[0], &reads);
    struct timeval none = {0, 0};
    check(select(p[0] > f ? p[0]+1 : f+1, &reads, NULL, NULL, &none)==1 && FD_ISSET(f, &reads) && !FD_ISSET(p[0], &reads));
    int saved = dup(1);
    check(saved>=0 && dup2(f, 1)==1);
    check(write(1, "redirected", 10)==10);
    check(dup2(saved, 1)==1 && !close(saved));
    check(pread(f, copy, 10, 0)==10 && !memcmp(copy, "redirected", 10));
    check(!close(f) && !close(p[0]) && !close(p[1]));
}

int main(int argc, char **argv) {
    for (size_t i=0;i<sizeof data;i++) data[i]=(i%251)+1;
    const char *mode = argc > 1 ? argv[1] : "io";
    if (!strcmp(mode, "child")) return 42;
    if (!strcmp(mode, "mixed")) {
        mixed();
        puts("mixed descriptors passed");
        return 0;
    }
    if (!strcmp(mode, "more")) {
        paths(); puts("paths passed");
        maps(); puts("mappings passed");
        execs(); puts("exec passed");
        locks(); puts("locks passed");
        events(); puts("poll and redirection passed");
        return 0;
    }
    exercise("/ram");
    exercise("/data");
    puts("guest io passed");
}
