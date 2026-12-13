#define _GNU_SOURCE
#include <fcntl.h>
#include <dirent.h>
#include <unistd.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/vfs.h>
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
#include <sched.h>
#include <sys/mount.h>
#include <sys/inotify.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <pthread.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/sysmacros.h>
#include <sys/un.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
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
// /proc/<pid>/fd links to guest descriptors, as runc's securejoin reads
// and reopens them.
// runc's pattern: a thread unshares CLONE_FS and joins a container's mount
// namespace. Only that thread moves; the rest of the process stays put.
static int container_ns;
static void *join_container(void *unused) {
    (void)unused;
    check(!unshare(CLONE_FS) && !setns(container_ns,CLONE_NEWNS));
    check(!access("/inner",F_OK) && access("/data/outer",F_OK)<0);
    return 0;
}

static void thread_fs(void) {
    check(!mkdir("/data/tr",0755) && !mkdir("/data/tr/old",0755));
    check(!close(open("/data/tr/inner",O_CREAT|O_WRONLY,0644)) && !close(open("/data/outer",O_CREAT|O_WRONLY,0644)));
    int ready[2];
    check(!pipe(ready));
    pid_t child=fork();
    if (!child) {
        if (unshare(CLONE_NEWNS) || mount("/data/tr","/data/tr","",MS_BIND,0) || chdir("/data/tr")
            || syscall(SYS_pivot_root,".","old") || umount2("/old",MNT_DETACH)) _exit(1);
        write(ready[1],"x",1);
        pause();
        _exit(0);
    }
    char byte, path[64];
    check(read(ready[0],&byte,1)==1);
    snprintf(path,sizeof path,"/proc/%d/ns/mnt",child);
    container_ns=open(path,O_RDONLY);
    pthread_t thread;
    check(container_ns>=0 && !pthread_create(&thread,0,join_container,0) && !pthread_join(thread,0));
    check(!access("/data/outer",F_OK) && !unlink("/data/outer") && !close(container_ns));
    check(!kill(child,SIGKILL) && waitpid(child,0,0)==child);
    check(!unlink("/data/tr/inner") && !rmdir("/data/tr/old") && !rmdir("/data/tr"));
}

// runc installs seccomp after opening its exec FIFO. The name can no
// longer be resolved once the container has switched roots.
static void filtered_io(void) {
    check(!mkfifo("/data/exec.fifo",0600));
    int held=open("/data/exec.fifo",O_PATH);
    char link[40];
    snprintf(link,sizeof link,"/proc/self/fd/%d",held);
    check(held>=0 && !rename("/data/exec.fifo","/data/moved"));
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,0),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_unlinkat,1,0),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_sched_yield,0,1),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EACCES),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
    };
    struct sock_fprog prog={sizeof filter/sizeof filter[0],filter};
    check(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
    check(!prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&prog,0,0));
    int reader=open(link,O_RDONLY|O_NONBLOCK);
    check(reader>=0);
    check(syscall(SYS_sched_yield)==-1 && errno==EACCES);
    check(unlinkat(AT_FDCWD,"/data/moved",0)==-1 && errno==EACCES);
    int writer=open("/data/moved",O_WRONLY|O_NONBLOCK);
    char byte;
    check(writer>=0 && write(writer,"x",1)==1 && read(reader,&byte,1)==1 && byte=='x');
    check(!close(reader) && !close(writer) && !close(held));
    int fd=open("/ram/filtered",O_CREAT|O_RDWR,0600);
    check(fd>=0 && write(fd,"y",1)==1);
    pid_t pid=fork();
    check(pid>=0);
    if (!pid) {
        check(unlinkat(AT_FDCWD,"/ram/filtered",0)==-1 && errno==EACCES);
        check(pread(fd,&byte,1,0)==1 && byte=='y');
        _exit(0);
    }
    int status;
    check(waitpid(pid,&status,0)==pid && status==0 && !close(fd));
}

// Sockets, FIFOs and devices on a guest volume: the VFS owns the names, and
// the service carries the data or fakes the device.
static void guest_nodes(void) {
    struct sockaddr_un at={.sun_family=AF_UNIX}, moved={.sun_family=AF_UNIX};
    strcpy(at.sun_path,"/data/sock"); strcpy(moved.sun_path,"/data/moved");
    int listener=socket(AF_UNIX,SOCK_STREAM,0), again=socket(AF_UNIX,SOCK_STREAM,0);
    int client=socket(AF_UNIX,SOCK_STREAM,0);
    struct stat st;
    check(!bind(listener,(void*)&at,sizeof at) && !listen(listener,1));
    check(!stat("/data/sock",&st) && S_ISSOCK(st.st_mode));
    check(bind(again,(void*)&at,sizeof at) && errno==EADDRINUSE);
    check(open("/data/sock",O_RDONLY)<0 && errno==ENXIO);
    check(!rename("/data/sock","/data/moved") && !connect(client,(void*)&moved,sizeof moved));
    check(!unlink("/data/moved") && !close(listener) && !close(again) && !close(client));

    check(!mkfifo("/data/fifo",0600) && !stat("/data/fifo",&st) && S_ISFIFO(st.st_mode));
    check(open("/data/fifo",O_WRONLY|O_NONBLOCK)<0 && errno==ENXIO);
    int reader=open("/data/fifo",O_RDONLY|O_NONBLOCK), writer=open("/data/fifo",O_WRONLY);
    char buf[8]={0};
    check(reader>=0 && writer>=0 && write(writer,"pipe",4)==4 && read(reader,buf,8)==4 && !memcmp(buf,"pipe",4));
    check(!close(writer) && !close(reader));
    // /proc/self/fd/N leads to the FIFO itself once its name moved, as
    // runc reopens its exec FIFO after pivot_root.
    int held=open("/data/fifo",O_PATH|O_CLOEXEC);
    char link[32];
    snprintf(link,sizeof link,"/proc/self/fd/%d",held);
    check(held>=0 && !rename("/data/fifo","/data/fifo2"));
    reader=open(link,O_RDONLY|O_NONBLOCK);
    check(reader>=0 && !close(reader) && !close(held) && !unlink("/data/fifo2"));

    check(!mknod("/data/zero",S_IFCHR|0666,makedev(1,5)) && !stat("/data/zero",&st));
    check(S_ISCHR(st.st_mode) && st.st_rdev==makedev(1,5) && st.st_size==0);
    int zero=open("/data/zero",O_RDWR);
    memset(buf,1,8);
    check(zero>=0 && read(zero,buf,8)==8 && !buf[0] && !buf[7] && !close(zero));
    int full=open("/dev/full",O_WRONLY);
    check(full>=0 && write(full,"x",1)<0 && errno==ENOSPC && !close(full));
    check(!mknod("/data/disk",S_IFCHR|0600,makedev(8,0)) && open("/data/disk",O_RDONLY)<0 && errno==ENXIO);
    check(!unlink("/data/zero") && !unlink("/data/disk"));
}

// cgroup control files take no space: many cgroups all read their defaults.
static void cgroups(void) {
    char path[64], buf[8];
    check(!mkdir("/data/cg",0755) && !mount("cgroup2","/data/cg","cgroup2",0,0));
    for (int i=0;i<64;i++) {
        snprintf(path,sizeof path,"/data/cg/c%d",i);
        check(!mkdir(path,0755));
        snprintf(path,sizeof path,"/data/cg/c%d/pids.max",i);
        int f=open(path,O_RDONLY);
        check(f>=0 && read(f,buf,8)==4 && !memcmp(buf,"max\n",4) && !close(f));
    }
    for (int i=0;i<64;i++) { snprintf(path,sizeof path,"/data/cg/c%d",i); check(!rmdir(path)); }
    check(!umount("/data/cg") && !rmdir("/data/cg"));
}

static void proc_fds(void) {
    int dir=open("/data",O_PATH|O_DIRECTORY), file=open("/ram/fdlink",O_RDWR|O_CREAT|O_TRUNC,0644);
    int proc=open("/proc",O_PATH|O_DIRECTORY);
    check(dir>=0 && file>=0 && proc>=0 && write(file,"link",4)==4);
    char link[64], target[64];
    snprintf(link,sizeof link,"/proc/self/fd/%d",dir);
    ssize_t n=readlink(link,target,sizeof target);
    check(n==5 && !memcmp(target,"/data",5));
    snprintf(link,sizeof link,"thread-self/fd/%d",file);
    n=readlinkat(proc,link,target,sizeof target);
    check(n==11 && !memcmp(target,"/ram/fdlink",11));
    // A handle on the link itself, read with an empty path.
    int handle=openat(proc,link,O_PATH|O_NOFOLLOW);
    check(handle>=0 && readlinkat(handle,"",target,sizeof target)==11 && !memcmp(target,"/ram/fdlink",11));
    check(!close(handle) && !symlink("fdlink","/ram/fdsym"));
    handle=open("/ram/fdsym",O_PATH|O_NOFOLLOW);
    check(handle>=0 && readlinkat(handle,"",target,sizeof target)==6 && !close(handle) && !unlink("/ram/fdsym"));
    check(readlinkat(dir,"",target,sizeof target)<0 && errno==ENOENT);
    struct stat st;
    check(!fstat(dir,&st) && S_ISDIR(st.st_mode));
    snprintf(link,sizeof link,"/proc/self/fd/%d",file);
    int again=open(link,O_RDONLY);
    check(again>=0 && read(again,target,4)==4 && !memcmp(target,"link",4) && !close(again));
    snprintf(link,sizeof link,"/proc/%d/fd/%d",getpid(),dir);
    again=open(link,O_RDONLY|O_DIRECTORY);
    check(again>=0 && !close(again));
    DIR *list=opendir("/proc/self/fd");
    char name[16];
    snprintf(name,sizeof name,"%d",file);
    int seen=0;
    for (struct dirent *e; list && (e=readdir(list));) seen|=!strcmp(e->d_name,name);
    check(seen && !closedir(list));
    check(!close(dir) && !close(file) && !close(proc) && !unlink("/ram/fdlink"));
    // procfs mounted inside a guest mount, as in a container's rootfs.
    check(!mkdir("/data/pm",0755) && !mount("proc","/data/pm","proc",0,NULL));
    check(!lstat("/data//pm",&st) && S_ISDIR(st.st_mode));
    check(!lstat("/data/pm/self",&st) && S_ISLNK(st.st_mode));
    check(!umount("/data/pm"));
    // A mount onto a descriptor's magic link, as runc mounts /dev.
    int pm=open("/data/pm",O_PATH|O_CLOEXEC);
    snprintf(link,sizeof link,"/proc/thread-self/fd/%d",pm);
    check(pm>=0 && !mount("tmpfs",link,"tmpfs",0,"mode=755,size=64k"));
    check(!mkdir("/data/pm/x",0755) && !lstat("/data/pm/x",&st) && !umount("/data/pm"));
    check(lstat("/data/pm/x",&st)<0 && !close(pm) && !rmdir("/data/pm"));
}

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
    // etcd's bbolt maps 10 GiB of a small database and reads what pwrite
    // appends through the mapping.
    f = open("/data/bolt", O_CREAT|O_RDWR|O_TRUNC, 0644);
    check(f>=0 && pwrite(f, "meta", 4, 0)==4);
    size_t big = 10ul<<30;
    char *b = mmap(NULL, big, PROT_READ, MAP_SHARED|MAP_POPULATE, f, 0);
    check(b!=MAP_FAILED && !memcmp(b, "meta", 4));
    check(!ftruncate(f, 1<<20) && pwrite(f, "grown", 5, 5*16384+10)==5 && !memcmp(b+5*16384+10, "grown", 5));
    check(!munmap(b, big) && !close(f));
}

static void copy_file(const char *source, const char *dest) {
    int from = open(source, O_RDONLY), to = open(dest, O_CREAT|O_WRONLY|O_TRUNC, 0755);
    check(from>=0 && to>=0);
    ssize_t n;
    while ((n = read(from, copy, sizeof copy)) > 0) check(write(to, copy, n)==n);
    check(!close(from) && !close(to));
}

// Programs run from guest mounts, by absolute and relative path.
extern char **environ;

static void execs(void) {
    copy_file("/t/guest-io", "/data/exe");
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
    // A script whose interpreter is on the guest mount too gets the
    // interpreter's arguments, its own path and the caller's arguments.
    int f = open("/data/run.sh", O_CREAT|O_WRONLY|O_TRUNC, 0755);
    check(f>=0 && dprintf(f, "#!/data/exe script\n")>0 && !close(f));
    pid_t child = fork();
    check(child>=0);
    if (!child) { execl("/data/run.sh", "run.sh", "x", (char *)0); _exit(99); }
    int status;
    check(waitpid(child, &status, 0)==child && WIFEXITED(status) && WEXITSTATUS(status)==43);
    // Through a symlink the script is named as the caller wrote it, which
    // iptables-wrapper re-execs as "$0".
    check(!symlink("run.sh", "/data/via.sh"));
    child = fork();
    check(child>=0);
    if (!child) { execl("/data/via.sh", "via.sh", "x", (char *)0); _exit(99); }
    check(waitpid(child, &status, 0)==child && WIFEXITED(status) && WEXITSTATUS(status)==44);
    check(!unlink("/data/via.sh") && !unlink("/data/run.sh"));
    // fexecve of an O_PATH descriptor whose file is gone from its path, as
    // runc runs its bind-mounted copy of itself.
    copy_file("/t/guest-io", "/data/gone");
    int exe = open("/data/gone", O_PATH|O_CLOEXEC);
    check(exe>=0 && !unlink("/data/gone"));
    child = fork();
    check(child>=0);
    if (!child) {
        char *args[] = {"gone", "exe", 0};
        syscall(SYS_execveat, exe, "", args, environ, AT_EMPTY_PATH);
        _exit(99);
    }
    check(waitpid(child, &status, 0)==child && WIFEXITED(status) && WEXITSTATUS(status)==42 && !close(exe));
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

static int in_child(void (*body)(void)) {
    pid_t child = fork();
    check(child>=0);
    if (!child) { body(); _exit(0); }
    int status;
    check(waitpid(child, &status, 0)==child);
    return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
}

static void private_mounts(void) {
    struct stat st;
    check(!unshare(CLONE_NEWNS));
    check(!mount("none", "/data/linked", "tmpfs", 0, NULL));
    check(access("/data/linked/file", F_OK)==-1 && errno==ENOENT);
    int f = open("/data/linked/tmp", O_CREAT|O_WRONLY, 0644);
    check(f>=0 && !close(f));
    check(!stat("/t/todata/tmp", &st));  // A host link into the mount on the guest mount.
}

static void chrooted(void) {
    char buf[256];
    struct stat st;
    check(!chroot("/data/root") && !chdir("/"));
    check(getcwd(buf, sizeof buf) && !strcmp(buf, "/"));
    check(!stat("/../../exe", &st) && S_ISREG(st.st_mode));
    check(stat("/linked", &st)==-1 && errno==ENOENT);
    check(!mkdir("/inside", 0755) && !chdir("inside") && getcwd(buf, sizeof buf) && !strcmp(buf, "/inside"));
    execl("/exe", "exe", "child", (char *)0);
    _exit(99);
}

static void pivoted(void) {
    char buf[256];
    check(!unshare(CLONE_NEWNS));
    check(!mount("/data/nr", "/data/nr", NULL, MS_BIND, NULL));
    check(!chdir("/data/nr") && !syscall(SYS_pivot_root, ".", "old") && !chdir("/"));
    check(!access("/marker", F_OK) && !access("/old/t/guest-io", X_OK) && !access("/old/data/linked/file", F_OK));
    check(getcwd(buf, sizeof buf) && !strcmp(buf, "/"));
    check(!mount("proc", "/proc", "proc", 0, NULL) && !access("/proc/self/stat", R_OK));
    check(!umount2("/old", MNT_DETACH));
    check(access("/old/t", F_OK)==-1 && errno==ENOENT && !access("/marker", F_OK));
    check(!access("/proc/self/stat", R_OK));
}

// Guest mounts in the namespace's one mount table: reached through host
// links, bound and bound over, unmounted, hidden in a private namespace,
// a chroot and a pivot_root target.
static void namespaces(void) {
    char buf[256];
    struct stat st;
    check(!mkdir("/data/linked", 0755) && !mkdir("/data/linked/made", 0755));
    int f = open("/data/linked/file", O_CREAT|O_RDWR, 0644);
    check(f>=0 && write(f, "via", 3)==3 && !close(f));
    f = open("/t/todata/file", O_RDONLY);
    check(f>=0 && read(f, buf, 3)==3 && !memcmp(buf, "via", 3) && !close(f));
    check(!stat("/t/todata/../linked/file", &st) && st.st_size==3);
    check(!mkdir("/t/todata/more", 0755) && !stat("/data/linked/more", &st) && S_ISDIR(st.st_mode));
    check(!chdir("/t/todata") && getcwd(buf, sizeof buf) && !strcmp(buf, "/data/linked"));
    check(!stat("file", &st) && !chdir("/"));
    puts("host links passed");

    check(!mount("/data/linked", "/t/mnt", NULL, MS_BIND, NULL));
    check(!stat("/t/mnt/file", &st) && st.st_size==3);
    f = open("/t/mnt/new", O_CREAT|O_WRONLY, 0644);
    check(f>=0 && !close(f) && !access("/data/linked/new", F_OK));
    check(!mkdir("/ram/b", 0755) && !mount("/data/linked", "/ram/b", NULL, MS_BIND|MS_RDONLY, NULL));
    check(open("/ram/b/x", O_CREAT|O_WRONLY, 0644)==-1 && errno==EROFS);
    check(!mount(NULL, "/ram/b", NULL, MS_REMOUNT|MS_BIND, NULL));
    f = open("/ram/b/x", O_CREAT|O_WRONLY, 0644);
    check(f>=0 && !close(f));
    check(!mkdir("/data/hostview", 0755) && !mount("/t", "/data/hostview", NULL, MS_BIND|MS_REC, NULL));
    check(!access("/data/hostview/guest-io", X_OK) && !stat("/data/hostview/mnt/file", &st));
    FILE *mounts = fopen("/proc/self/mounts", "r");
    check(mounts != NULL);
    int seen = 0;
    while (fgets(buf, sizeof buf, mounts)) seen |= (strstr(buf, " /data ") ? 1 : 0) | (strstr(buf, " /data/hostview ") ? 2 : 0);
    check(!fclose(mounts) && seen==3);
    check(umount("/t")==-1 && errno==EBUSY);
    check(umount("/data/hostview")==-1 && errno==EBUSY && !umount2("/data/hostview", MNT_DETACH) && access("/data/hostview/guest-io", F_OK)==-1);
    check(!umount("/t/mnt") && stat("/t/mnt/file", &st)==-1 && errno==ENOENT);
    check(!umount("/ram/b") && umount("/ram/b")==-1 && errno==EINVAL);
    puts("bind mounts passed");

    check(in_child(private_mounts)==0);
    check(!access("/data/linked/file", F_OK) && access("/data/linked/tmp", F_OK)==-1);
    puts("private namespace passed");

    check(!mkdir("/data/root", 0755));
    copy_file("/t/guest-io", "/data/root/exe");
    check(in_child(chrooted)==42 && !access("/data/root/inside", F_OK));
    puts("chroot passed");

    check(!mkdir("/data/nr", 0755) && !mkdir("/data/nr/old", 0755) && !mkdir("/data/nr/proc", 0755));
    f = open("/data/nr/marker", O_CREAT|O_WRONLY, 0644);
    check(f>=0 && !close(f));
    check(in_child(pivoted)==0 && !access("/t/guest-io", X_OK) && !access("/data/nr/marker", F_OK));
    puts("pivot_root passed");
}

static char notes[4096];
static int event_at, event_end;

// The next event, which must have this mask and name.
static void expect(int fd, uint32_t mask, const char *name) {
    if (event_at == event_end) {
        event_end = read(fd, notes, sizeof notes);
        if (event_end <= 0) printf("no event for %x %s: %d errno %d\n", mask, name ? name : "", event_end, errno);
        check(event_end > 0);
        event_at = 0;
    }
    struct inotify_event *e = (struct inotify_event *)(notes + event_at);
    event_at += sizeof *e + e->len;
    if (e->mask != mask || (name ? !e->len || strcmp(e->name, name) : e->len != 0))
        printf("event %x %s, expected %x %s\n", e->mask, e->len ? e->name : "", mask, name ? name : "");
    check(e->mask == mask && (name ? e->len && !strcmp(e->name, name) : e->len == 0));
}

static uint32_t last_cookie(void) {
    struct inotify_event *e = (struct inotify_event *)notes;
    int at = 0;
    for (;;) {
        int next = at + (int)sizeof *e + (int)((struct inotify_event *)(notes + at))->len;
        if (next >= event_at) return ((struct inotify_event *)(notes + at))->cookie;
        at = next;
    }
}

static void make_later(const char *path) {
    if (fork() == 0) {
        usleep(50000);
        int f = open(path, O_CREAT|O_WRONLY, 0644);
        _exit(f < 0);
    }
}

static void reap(void) {
    int status;
    check(wait(&status) > 0 && WIFEXITED(status) && !WEXITSTATUS(status));
}

// inotify instances live in the guest VFS: guest files raise events there,
// host paths through Python. Reads wait in the VFS; poll and epoll in Python.
static void notify(void) {
    check(!mkdir("/data/w", 0755));
    int in = inotify_init1(IN_NONBLOCK);
    check(in >= 0);
    int wd = inotify_add_watch(in, "/data/w", IN_ALL_EVENTS);
    check(wd > 0 && inotify_add_watch(in, "/data/w", IN_ALL_EVENTS) == wd);
    char byte;
    check(read(in, &byte, 1) == -1 && errno == EAGAIN);
    int f = open("/data/w/a", O_CREAT|O_WRONLY, 0644);
    check(f >= 0 && write(f, "x", 1) == 1 && !close(f));
    int queued = 0;
    check(!ioctl(in, FIONREAD, &queued) && queued > 0);
    expect(in, IN_CREATE, "a"); expect(in, IN_OPEN, "a"); expect(in, IN_MODIFY, "a"); expect(in, IN_CLOSE_WRITE, "a");
    check(!rename("/data/w/a", "/data/w/b"));
    expect(in, IN_MOVED_FROM, "a");
    uint32_t cookie = last_cookie();
    expect(in, IN_MOVED_TO, "b");
    check(cookie && last_cookie() == cookie);
    check(!mkdir("/data/w/d", 0755));
    expect(in, IN_CREATE|IN_ISDIR, "d");
    int fw = inotify_add_watch(in, "/data/w/b", IN_MODIFY|IN_DELETE_SELF|IN_ATTRIB);
    check(fw > 0 && fw != wd);
    f = open("/data/w/b", O_WRONLY|O_APPEND);
    check(f >= 0 && write(f, "y", 1) == 1);
    expect(in, IN_OPEN, "b");
    expect(in, IN_MODIFY, NULL);  // The file's own watch, then its directory's.
    expect(in, IN_MODIFY, "b");
    check(!unlink("/data/w/b"));
    expect(in, IN_ATTRIB, NULL);  // Still open, so not yet gone.
    expect(in, IN_DELETE, "b");
    check(!close(f));
    expect(in, IN_CLOSE_WRITE, "b");  // The file's watch has no IN_CLOSE_WRITE.
    expect(in, IN_DELETE_SELF, NULL);
    expect(in, IN_IGNORED, NULL);
    check(!inotify_rm_watch(in, wd));
    expect(in, IN_IGNORED, NULL);
    check(inotify_rm_watch(in, wd) == -1 && errno == EINVAL);
    puts("guest events passed");

    int blocking = inotify_init1(0);
    check(blocking >= 0 && inotify_add_watch(blocking, "/data/w", IN_CREATE) > 0);
    make_later("/data/w/later");
    event_at = event_end = 0;
    expect(blocking, IN_CREATE, "later");
    reap();
    struct pollfd fds[2] = {{.fd = blocking, .events = POLLIN}};
    check(poll(fds, 1, 0) == 0);
    int pipe_fds[2];
    check(!pipe(pipe_fds));
    fds[1] = (struct pollfd){.fd = pipe_fds[0], .events = POLLIN};
    make_later("/data/w/polled");
    check(poll(fds, 2, 5000) == 1 && fds[0].revents == POLLIN && !fds[1].revents);
    reap();
    event_at = event_end = 0;
    expect(blocking, IN_CREATE, "polled");
    int ep = epoll_create1(0);
    struct epoll_event ev = {.events = EPOLLIN, .data.u32 = 7};
    check(ep >= 0 && !epoll_ctl(ep, EPOLL_CTL_ADD, blocking, &ev));
    check(epoll_wait(ep, &ev, 1, 0) == 0);
    make_later("/data/w/epolled");
    check(epoll_wait(ep, &ev, 1, 5000) == 1 && ev.data.u32 == 7 && ev.events == EPOLLIN);
    reap();
    event_at = event_end = 0;
    expect(blocking, IN_CREATE, "epolled");
    puts("waiting for events passed");

    event_at = event_end = 0;
    int hw = inotify_add_watch(in, "/hw", IN_CREATE|IN_DELETE);
    check(hw > 0);
    f = open("/hw/x", O_CREAT|O_WRONLY, 0644);
    check(f >= 0 && !close(f) && !unlink("/hw/x"));
    expect(in, IN_CREATE, "x");
    expect(in, IN_DELETE, "x");
    check(!inotify_rm_watch(in, hw));
    expect(in, IN_IGNORED, NULL);
    check(!close(in) && !close(blocking) && !close(ep));
    puts("host events passed");
}

static void runtime_tmpfs(void) {
    struct stat a, b;
    struct statfs info;
    check(!mkdir("/ram/a", 0755) && !mkdir("/ram/b", 0755));
    check(!mount("none", "/ram/a", "tmpfs", 0, "size=16K,mode=0700"));
    check(!mount("none", "/ram/b", "tmpfs", 0, "size=32K"));
    check(!stat("/ram/a", &a) && !stat("/ram/b", &b));
    check(a.st_dev != b.st_dev && (a.st_mode & 0777)==0700);
    int f = open("/ram/a/file", O_CREAT|O_RDWR, 0600);
    int g = open("/ram/b/file", O_CREAT|O_RDWR, 0600);
    check(f>=0 && g>=0 && write(f,"a",1)==1 && write(g,"b",1)==1);
    check(pwrite(f,"z",1,16384)==-1 && errno==ENOSPC);
    check(!fstatfs(g,&info) && info.f_blocks==2 && info.f_bfree==1);
    check(pread(g,copy,1,0)==1 && copy[0]=='b');
    check(!mkdir("/ram/bind",0755));
    check(!mount("/ram/a","/ram/bind",NULL,MS_BIND,NULL));
    check(!mount(NULL,"/ram/bind",NULL,MS_BIND|MS_REMOUNT|MS_RDONLY,NULL));
    check(open("/ram/bind/file",O_WRONLY)<0 && errno==EROFS);
    check(!umount2("/ram/a",MNT_DETACH));
    check(!mount("none","/ram/a","tmpfs",0,NULL));
    check(access("/ram/a/file",F_OK)<0 && errno==ENOENT);
    check(pread(f,copy,1,0)==1 && copy[0]=='a');
    check(!close(f) && !close(g));
    check(!stat("/ram/bind/file",&b) && b.st_dev==a.st_dev);
    check(!umount("/ram/bind"));
    check(!umount("/ram/a") && !umount("/ram/b"));
    // kubelet sizes projected volumes past the pool, as 8 GiB.
    check(!mount("tmpfs","/ram/a","tmpfs",0,"size=8589934592"));
    check(!umount("/ram/a"));
    check(!mount("tmpfs","/ram/a","tmpfs",0,"size=64G,mode=0755"));
    check(!umount("/ram/a"));
    puts("runtime tmpfs passed");
}

static void mixed_overlay(void) {
    check(!mkdir("/ram/u",0755) && !mkdir("/ram/w",0755) && !mkdir("/ram/m",0755));
    check(!mount("overlay","/ram/m","overlay",0,"lowerdir=/t/base,upperdir=/ram/u,workdir=/ram/w"));
    int d=open("/ram/m",O_RDONLY|O_DIRECTORY);
    check(d>=0 && syscall(SYS_getdents64,d,copy,sizeof copy)>0 && !close(d));
    int f=open("/ram/m/a",O_RDONLY);
    check(f>=0 && read(f,copy,3)==3 && !memcmp(copy,"abc",3) && !close(f));
    f=open("/ram/m/a",O_RDWR);
    check(f>=0 && pwrite(f,"Z",1,1)==1 && !close(f));
    f=open("/ram/u/a",O_RDONLY);
    check(f>=0 && read(f,copy,3)==3 && !memcmp(copy,"aZc",3) && !close(f));
    check(!unlink("/ram/m/a") && access("/ram/m/a",F_OK)<0 && errno==ENOENT);
    f=open("/ram/m/large",O_RDWR);
    check(f>=0 && read(f,copy,sizeof copy)==sizeof copy && !memcmp(copy,data,sizeof data));
    check(!close(f) && !umount("/ram/m"));
    check(!mount("none","/ram/u","tmpfs",0,"size=16K"));
    check(!mkdir("/ram/u/top",0700) && !mkdir("/ram/u/work",0700));
    check(!mount("overlay","/ram/m","overlay",0,"lowerdir=/t/base,upperdir=/ram/u/top,workdir=/ram/u/work"));
    check(open("/ram/m/large",O_RDWR)<0 && errno==ENOSPC);
    check(access("/ram/u/top/large",F_OK)<0 && errno==ENOENT);
    f=open("/ram/m/large",O_RDONLY);
    check(f>=0 && read(f,copy,3)==3 && !memcmp(copy,data,3) && !close(f));
    check(!umount("/ram/m") && !umount("/ram/u"));
    check(!mkdir("/hw/view",0755));
    check(!mount("overlay","/hw/view","overlay",0,"lowerdir=/t/base"));
    check(open("/hw/view/a",O_WRONLY)<0 && errno==EROFS);
    check(!umount("/hw/view") && !rmdir("/hw/view"));
    check(!mkdir("/hw/upper",0700) && !mkdir("/hw/work",0700));
    check(!mkdir("/ram/base",0755));
    f=open("/ram/base/local",O_CREAT|O_RDWR,0644);
    check(f>=0 && write(f,data,sizeof data)==sizeof data && !close(f));
    check(!mount("overlay","/ram/m","overlay",0,"lowerdir=/ram/base,upperdir=/hw/upper,workdir=/hw/work"));
    f=open("/ram/m/local",O_RDWR);
    check(f>=0 && pwrite(f,"U",1,0)==1 && !close(f));
    f=open("/hw/upper/local",O_RDONLY);
    check(f>=0 && read(f,copy,sizeof copy)==sizeof copy && copy[0]=='U');
    check(!memcmp(copy+1,data+1,sizeof data-1) && !close(f));
    check(!unlink("/ram/m/local") && access("/ram/m/local",F_OK)<0 && errno==ENOENT);
    check(!access("/ram/base/local",F_OK) && !umount("/ram/m"));
    puts("mixed overlay passed");
}

static void host_io(void) {
    check(!mkdir("/hw/files",0755));
    int f=open("/hw/files/test",O_RDWR|O_CREAT,0644);
    check(f>=0 && write(f,"abc",3)==3);
    check(pread(f,copy,3,0)==3 && !memcmp(copy,"abc",3));
    check(!close(f));
    struct stat st;
    check(!stat("/hw/files/test",&st) && st.st_size==3);
    check(!rename("/hw/files/test","/hw/files/renamed"));
    check(!unlink("/hw/files/renamed") && !rmdir("/hw/files"));
    puts("host backend passed");
}

static void startup_overlay(void) {
    check(!access("/deep/bottom",F_OK) && !access("/deep/top",F_OK));
    check(access("/t/hidden",F_OK)<0 && errno==ENOENT);
    check(access("/t/opaque/child",F_OK)<0 && errno==ENOENT);
    check(!access("/t/bypass/lower",F_OK));
    check(access("/t/bypass/upper",F_OK)<0 && errno==ENOENT);
    check(!mkfifo("/t/pipe",0600));
    int pipefd=open("/t/pipe",O_PATH);
    struct stat by_name, by_fd;
    check(pipefd>=0 && !stat("/t/pipe",&by_name) && !fstat(pipefd,&by_fd));
    check(by_name.st_ino==by_fd.st_ino && by_name.st_dev==by_fd.st_dev);
    check(!close(pipefd) && !unlink("/t/pipe"));
    check(!rename("/t/base","/t/moved"));
    check(access("/t/base",F_OK)<0 && errno==ENOENT);
    check(!link("/t/moved","/t/link") && !unlink("/t/moved"));
    check(!mkdir("/ram/view",0755) && !mkdir("/ram/u",0755) && !mkdir("/ram/w",0755));
    check(!mount("overlay","/ram/view","overlay",0,"lowerdir=/t,upperdir=/ram/u,workdir=/ram/w"));
    check(access("/ram/view/base",F_OK)<0 && errno==ENOENT);
    int f=open("/ram/view/link",O_RDWR);
    check(f>=0 && read(f,copy,3)==3 && !memcmp(copy,"old",3));
    check(pwrite(f,"new",3,0)==3 && !close(f));
    check(!umount("/ram/view"));
    puts("startup overlays passed");
}

// A single page of mount options can describe a thousand distinct layers.
static void deep_overlay(void) {
    char opts[16384]="lowerdir=";
    size_t used=strlen(opts);
    check(!mkdir("/ram/m",0755) && !mkdir("/ram/u",0755) && !mkdir("/ram/w",0755));
    for (int i=0; i<1000; i++) {
        char dir[32], name[48];
        snprintf(dir,sizeof dir,"/ram/d%d",i);
        check(!mkdir(dir,0755));
        used+=snprintf(opts+used,sizeof opts-used,"%s%s",i?":":"",dir);
        if (i%100==0 || i==999) {
            snprintf(name,sizeof name,"%s/file%d",dir,i);
            int f=open(name,O_CREAT|O_WRONLY,0644);
            check(f>=0 && write(f,"x",1)==1 && !close(f));
        }
    }
    strcat(opts,",upperdir=/ram/u,workdir=/ram/w");
    check(!mount("overlay","/ram/m","overlay",0,opts));
    int f=open("/ram/m/file999",O_RDWR);
    check(f>=0 && write(f,"y",1)==1 && !close(f));
    f=open("/ram/d999/file999",O_RDONLY);
    check(f>=0 && read(f,copy,1)==1 && copy[0]=='x' && !close(f));
    check(!unlink("/ram/m/file500"));
    check(!mkdir("/ram/n",0755));
    check(!mount("overlay","/ram/n","overlay",MS_RDONLY,"lowerdir=/ram/m"));
    check(!umount("/ram/m"));
    check(access("/ram/n/file500",F_OK)<0 && errno==ENOENT);
    f=open("/ram/n/file999",O_RDONLY);
    check(f>=0 && read(f,copy,1)==1 && copy[0]=='y' && !close(f));
    int d=open("/ram/n",O_RDONLY|O_DIRECTORY);
    check(d>=0 && !umount2("/ram/n",MNT_DETACH));
    int count=0, size;
    _Alignas(struct dirent) char buf[512];
    while ((size=syscall(SYS_getdents64,d,buf,sizeof buf))>0) {
        for (int p=0; p<size;) {
            struct dirent *e=(struct dirent *)(buf+p);
            count+=!strncmp(e->d_name,"file",4);
            p+=e->d_reclen;
        }
    }
    check(!size && count==10 && !close(d));
    puts("deep overlay passed");
}

static void overlay(void) {
    check(!mkdir("/data/lower",0755) && !mkdir("/ram/upper",0755));
    check(!mkdir("/ram/work",0755) && !mkdir("/ram/view",0755));
    int f=open("/data/lower/foo",O_CREAT|O_RDWR,0644);
    check(f>=0 && write(f,data,sizeof data)==sizeof data);
    const char *opts="lowerdir=/data/lower,upperdir=/ram/upper,workdir=/ram/work";
    check(!mount("overlay","/ram/view","overlay",0,opts));
    int g=open("/ram/view/foo",O_RDWR);
    check(g>=0 && pwrite(g,"X",1,0)==1 && !close(g));
    g=open("/ram/upper/foo",O_RDONLY);
    check(g>=0 && read(g,copy,sizeof copy)==sizeof data && copy[0]=='X');
    check(!memcmp(copy+1,data+1,sizeof data-1) && !close(g));
    check(pread(f,copy,1,0)==1 && copy[0]==data[0] && !close(f));
    check(!mkdir("/data/lower/bar",0755));
    int d=open("/ram/view",O_RDONLY|O_DIRECTORY);
    check(d>=0);
    int foo=0, bar=0, size;
    _Alignas(struct dirent) char buf[512];
    while ((size=syscall(SYS_getdents64,d,buf,sizeof buf))>0) {
        for (int p=0; p<size;) {
            struct dirent *e=(struct dirent *)(buf+p);
            foo+=!strcmp(e->d_name,"foo");
            bar+=!strcmp(e->d_name,"bar");
            p+=e->d_reclen;
        }
    }
    check(size==0 && foo==1 && bar==1 && !close(d));
    check(!unlink("/ram/view/foo") && !umount("/ram/view"));
    check(!mount("overlay","/ram/view","overlay",0,opts));
    check(access("/ram/view/foo",F_OK)<0 && errno==ENOENT);
    check(!access("/data/lower/foo",F_OK) && !umount("/ram/view"));
    // Reverse the backends. The overlay and its bind keep a detached
    // lower alive until both are gone.
    check(!mkdir("/ram/low",0755) && !mount("none","/ram/low","tmpfs",0,NULL));
    check(!mkdir("/data/upper",0755) && !mkdir("/data/work",0755));
    f=open("/ram/low/x",O_CREAT|O_RDWR,0644);
    check(f>=0 && write(f,"abc",3)==3 && !close(f));
    opts="lowerdir=/ram/low,upperdir=/data/upper,workdir=/data/work";
    check(!mount("overlay","/ram/view","overlay",0,opts));
    check(!mkdir("/ram/bind",0755) && !mount("/ram/view","/ram/bind",NULL,MS_BIND,NULL));
    check(!umount2("/ram/low",MNT_DETACH) && !umount("/ram/view"));
    f=open("/ram/bind/x",O_RDWR);
    check(f>=0 && pwrite(f,"Z",1,1)==1 && !close(f));
    f=open("/data/upper/x",O_RDONLY);
    check(f>=0 && read(f,copy,3)==3 && !memcmp(copy,"aZc",3) && !close(f));
    check(!umount("/ram/bind"));
    // A read-only view of many layers, as containerd mounts image
    // snapshots. The topmost layer wins.
    char layers[512]="lowerdir=";
    for (int i=0; i<12; i++) {
        char dir[32], name[48];
        snprintf(dir,sizeof dir,"/data/layer%d",i);
        snprintf(name,sizeof name,"%s/f%d",dir,i);
        check(!mkdir(dir,0755));
        f=open(name,O_CREAT|O_WRONLY,0644);
        check(f>=0 && !close(f));
        snprintf(name,sizeof name,"%s/top",dir);
        f=open(name,O_CREAT|O_WRONLY,0644);
        check(f>=0 && write(f,&"abcdefghijkl"[i],1)==1 && !close(f));
        snprintf(layers+strlen(layers),sizeof layers-strlen(layers),"%s%s",i?":":"",dir);
    }
    check(!mount("overlay","/ram/view","overlay",MS_RDONLY,layers));
    check(!access("/ram/view/f0",F_OK) && !access("/ram/view/f11",F_OK));
    f=open("/ram/view/top",O_RDONLY);
    check(f>=0 && read(f,copy,2)==1 && copy[0]=='a' && !close(f));
    check(!umount("/ram/view"));
    puts("guest overlay passed");
}

// Writeback. Ends with the VM gone, as after a power cut, so only what
// fsync, fdatasync, O_DSYNC, sync and the periodic commit made durable is
// left for recovered().
static void put(const char *path, int flags, char fill, size_t n, int (*sync)(int)) {
    int f=open(path,O_WRONLY|O_CREAT|O_TRUNC|flags,0644);
    memset(copy,fill,n);
    check(f>=0 && write(f,copy,n)==(ssize_t)n);
    if (sync) check(!sync(f));
    check(!close(f));
}
static void same(const char *path, char fill, size_t n) {
    int f=open(path,O_RDONLY);
    struct stat st;
    check(f>=0 && !fstat(f,&st) && st.st_size==(off_t)n && read(f,data,n)==(ssize_t)n && !close(f));
    for (size_t i=0;i<n;i++) check(data[i]==(unsigned char)fill);
}
static void crash(void) {
    check(!mkdir("/data/c",0755));
    put("/data/c/fsync",0,'f',20000,fsync);
    put("/data/c/fdatasync",0,'d',20000,fdatasync);
    put("/data/c/dsync",O_DSYNC,'s',20000,NULL);
    put("/data/c/old",0,'A',40000,NULL);
    sync();
    put("/data/c/timed",0,'t',100,NULL);
    struct timespec wait={6,0};
    check(!nanosleep(&wait,NULL));
    struct stat st;
    check(!stat("/data",&st));  // The VFS commits between requests.
    // The new file must not take the old one's pages before the unlink
    // is durable: after the crash the old file is back intact.
    check(!unlink("/data/c/old"));
    put("/data/c/new",0,'B',40000,NULL);
    put("/data/c/lost",0,'l',100,NULL);
    puts("crash prepared");
    // PID 1 ignores SIGKILL, but a fault ends it.
    *(volatile int *)8 = 0;
}
static void recovered(void) {
    same("/data/c/fsync",'f',20000);
    same("/data/c/fdatasync",'d',20000);
    same("/data/c/dsync",'s',20000);
    same("/data/c/timed",'t',100);
    // The unlink and the files after it were in the transaction the kill lost.
    same("/data/c/old",'A',40000);
    check(access("/data/c/new",F_OK)<0 && errno==ENOENT);
    check(access("/data/c/lost",F_OK)<0 && errno==ENOENT);
    puts("crash recovery passed");
}

int main(int argc, char **argv) {
    for (size_t i=0;i<sizeof data;i++) data[i]=(i%251)+1;
    const char *mode = argc > 1 ? argv[1] : "io";
    if (!strcmp(mode, "child")) return 42;
    // Run from a file whose name is gone: /proc/self/exe still opens it.
    if (!strcmp(mode, "exe")) { int f = open("/proc/self/exe", O_RDONLY); return f >= 0 ? 42 : 1; }
    if (!strcmp(mode, "script"))
        return argc==4 && !strcmp(argv[0], "/data/exe") && !strcmp(argv[3], "x") ? 43 + !strcmp(argv[2], "/data/via.sh") : 1;
    if (!strcmp(mode, "crash")) { setvbuf(stdout, NULL, _IONBF, 0); crash(); return 1; }
    if (!strcmp(mode, "recovered")) { recovered(); return 0; }
    if (!strcmp(mode,"startup")) { startup_overlay(); return 0; }
    if (!strcmp(mode,"deep")) { deep_overlay(); return 0; }
    if (!strcmp(mode,"layers")) { mixed_overlay(); return 0; }
    if (!strcmp(mode,"host")) { host_io(); return 0; }
    if (!strcmp(mode,"overlay")) { overlay(); return 0; }
    if (!strcmp(mode, "runtime")) { runtime_tmpfs(); return 0; }
    if (!strcmp(mode, "mixed")) {
        mixed();
        puts("mixed descriptors passed");
        return 0;
    }
    if (!strcmp(mode, "notify")) {
        setvbuf(stdout, NULL, _IONBF, 0);
        notify();
        return 0;
    }
    if (!strcmp(mode, "namespaces")) {
        setvbuf(stdout, NULL, _IONBF, 0);
        namespaces();
        return 0;
    }
    if (!strcmp(mode, "filtered")) {
        filtered_io();
        puts("filtered guest io passed");
        return 0;
    }
    if (!strcmp(mode, "more")) {
        paths(); puts("paths passed");
        proc_fds(); puts("proc fd links passed");
        guest_nodes(); puts("guest sockets, fifos and devices passed");
        cgroups(); puts("cgroups passed");
        thread_fs(); puts("thread mount namespaces passed");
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
