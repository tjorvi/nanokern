#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr,"line %d: %s (errno=%d)\n",__LINE__,#x,errno); _exit(2); } } while (0)
static struct sockaddr_in addr;
static void offline(void) {
    CHECK(socket(AF_INET,SOCK_STREAM,0)==-1 && errno==EAFNOSUPPORT);
    CHECK(socket(AF_INET6,SOCK_DGRAM,0)==-1 && errno==EAFNOSUPPORT);
    CHECK(syscall(3900,0L)==-1 && errno==ENOSYS);
    int pair[2];
    CHECK(!socketpair(AF_UNIX,SOCK_STREAM,0,pair));
    close(pair[0]);close(pair[1]);
}
static int listener(void) {
    int l=socket(AF_INET,SOCK_STREAM,0);
    CHECK(l>=0);
    CHECK(!bind(l,(void*)&addr,sizeof addr));
    CHECK(!listen(l,4));
    return l;
}
static void transfer(int fd,int listener_fd) {
    char c='r', buf[CMSG_SPACE(sizeof(int))]={0};
    struct iovec io={&c,1};
    struct msghdr h={.msg_iov=&io,.msg_iovlen=1,.msg_control=buf,.msg_controllen=sizeof(buf)};
    if(listener_fd>=0){
        struct cmsghdr *msg=CMSG_FIRSTHDR(&h);
        msg->cmsg_level=SOL_SOCKET;
        msg->cmsg_type=SCM_RIGHTS;
        msg->cmsg_len=CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(msg),&listener_fd,sizeof(int));
        CHECK(sendmsg(fd,&h,0)==1);
    }else{
        CHECK(recvmsg(fd,&h,0)==1 && c=='r');
        CHECK((h.msg_flags & MSG_CTRUNC) && !CMSG_FIRSTHDR(&h));
    }
}
static void join(int pid) {
    int st;
    CHECK(waitpid(pid,&st,0)==pid && st==0);
}
static int launch(const char *mode) {
    int pid=fork(); CHECK(pid>=0);
    if(!pid) {
        offline();
        execl("/bin/withnetwork","withnetwork","/bin/scope",mode,NULL);
        CHECK(0);
    }
    return pid;
}
int main(int argc,char **argv) {
    char c;
    CHECK(argc==2);
    addr.sin_family=AF_INET;
    addr.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    addr.sin_port=htons(27483);
    if(!strcmp(argv[1],"off")) {
        offline();
        CHECK(syscall(3901)==-1 && errno==EAFNOSUPPORT);
        puts("internet absent, guest opt-in denied, Unix sockets available");
    } else if(!strcmp(argv[1],"tree")) {
        int l=listener();
        int pid=fork();CHECK(pid>=0);
        if(!pid){
            execl("/bin/scope","scope","client",NULL);
            CHECK(0);
        }
        int s=accept(l,NULL,NULL);CHECK(s>=0);
        CHECK(read(s,&c,1)==1 && c=='x');
        join(pid);
        CHECK(syscall(3900,0L)>=2);
        transfer(80,l);
        CHECK(read(80,&c,1)==1 && c=='q');
        close(l);
    } else if(!strcmp(argv[1],"client")) {
        int s=socket(AF_INET,SOCK_STREAM,0); CHECK(s>=0);
        CHECK(!connect(s,(void*)&addr,sizeof addr));
        CHECK(write(s,"x",1)==1);
        close(s);
    } else if(!strcmp(argv[1],"second")) {
        // The first tree is still listening on the same port.
        close(listener());
    } else {
        offline();
        int pair[2];CHECK(!socketpair(AF_UNIX,SOCK_STREAM,0,pair));
        CHECK(dup2(pair[1],80)==80);close(pair[1]);
        int pid=launch("tree");
        close(80);
        transfer(pair[0],-1);
        offline();
        join(launch("second"));
        CHECK(write(pair[0],"q",1)==1);
        join(pid);
        offline();
        puts("subtree fork+exec, parent and sibling isolation, independent loopback and exit passed");
    }
    return 0;
}
