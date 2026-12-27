#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include "../../src/nanokern/guest/services.h"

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
static unsigned long image(void) {
    unsigned long id;
    memcpy(&id,"smoltcp",sizeof id);
    return id;
}
static void denied(void) {
    const struct nano_selector mask={0};
    CHECK(nano_install_indexed(0,image(),SYS_socket,1UL<<AF_INET,&mask)==-EPERM);
    CHECK(nano_install_indexed(0,0,SYS_socket,1UL<<AF_INET,&mask)==-EINVAL);
    CHECK(syscall(3902,0L,0L,0L,0L,0L,1UL<<AF_INET)==-1 && errno==ENOSYS);
    CHECK(syscall(3901)==-1);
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
        denied();
        puts("internet absent, guest opt-in denied, Unix sockets available");
    } else if(!strcmp(argv[1],"tree")) {
        denied();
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
        transfer(80,l);
        CHECK(read(80,&c,1)==1 && c=='q');
        CHECK(syscall(3900,0L)==2);
        close(l);
    } else if(!strcmp(argv[1],"client")) {
        denied();
        int s=socket(AF_INET,SOCK_STREAM,0); CHECK(s>=0);
        CHECK(!connect(s,(void*)&addr,sizeof addr));
        CHECK(write(s,"x",1)==1);
        close(s);
    } else if(!strcmp(argv[1],"narrow")){
        denied();
        CHECK(socket(AF_INET6,SOCK_DGRAM,0)==-1 && errno==EAFNOSUPPORT);
        int fd=socket(AF_INET,SOCK_DGRAM,0);
        CHECK(fd>=0);
        CHECK(sendto(fd,"a",1,0,(void*)&addr,sizeof(addr))==1);
        CHECK(syscall(3900,0L)==0 && syscall(3900,1L)==1);
        puts("IPv4-only and VFS-only selectors passed");
    } else if(!strcmp(argv[1],"second")) {
        // The first tree is still listening on the same port.
        CHECK(syscall(3900,0L)==0);
        int l=listener();
        transfer(81,-1); // A's listener must not alias B's first descriptor.
        int s=socket(AF_INET,SOCK_STREAM,0); CHECK(s>=0);
        CHECK(!connect(s,(void*)&addr,sizeof addr));
        int a=accept(l,NULL,NULL); CHECK(a>=0);
        CHECK(write(s,"b",1)==1 && read(a,&c,1)==1 && c=='b');
        CHECK(syscall(3900,0L)==2);
        CHECK(write(82,"b",1)==1);
        CHECK(read(82,&c,1)==1 && c=='p');
        // Leave two rights queued across worker exit and mailbox reuse.
        transfer(82,l);
        transfer(82,l);
        close(s);close(a);close(l);
    } else if(!strcmp(argv[1],"stale")) {
        CHECK(syscall(3900,0L)==0);
        transfer(83,-1);
        int l=listener();
        transfer(83,-1);
        close(l);
    } else if(!strcmp(argv[1],"parallel")) {
        int l=listener();
        CHECK(write(84,"r",1)==1);
        CHECK(read(84,&c,1)==1 && c=='x');
        close(l);
    } else if(!strcmp(argv[1],"recycle")) {
        CHECK(syscall(3900,0L)==0);
        close(listener());
    } else {
        offline();
        const struct nano_selector bad={.calls={1}};
        CHECK(nano_install_indexed(0,image(),SYS_socket,1UL<<AF_INET,&bad)==-EINVAL);
        int pair[2];CHECK(!socketpair(AF_UNIX,SOCK_STREAM,0,pair));
        CHECK(dup2(pair[1],80)==80);close(pair[1]);
        int pid=launch("tree");
        close(80);
        transfer(pair[0],-1);
        offline();
        CHECK(dup2(pair[0],81)==81);
        int ctl[2];CHECK(!socketpair(AF_UNIX,SOCK_STREAM,0,ctl));
        CHECK(dup2(ctl[1],82)==82);
        int second=launch("second");
        CHECK(read(ctl[0],&c,1)==1 && c=='b');
        // Keep all of these listeners live before releasing any.
        int peers[12], children[12];
        for(int i=0;i<12;i++){
            int p[2]; CHECK(!socketpair(AF_UNIX,SOCK_STREAM,0,p));
            peers[i]=p[0];
            CHECK(dup2(p[1],84)==84);close(p[1]);
            children[i]=launch("parallel");close(84);
            CHECK(read(peers[i],&c,1)==1 && c=='r');
        }
        for(int i=0;i<12;i++){
            CHECK(write(peers[i],"x",1)==1);
            join(children[i]);close(peers[i]);
        }
        CHECK(write(ctl[0],"p",1)==1);
        join(second);
        CHECK(dup2(ctl[0],83)==83);
        join(launch("stale"));
        for(int i=0;i<4;i++) join(launch("recycle"));
        CHECK(write(pair[0],"q",1)==1);
        join(pid);
        offline();
        puts("subtree fork+exec, 14 concurrent TCP workers, rights isolation, dynamic allocation and reuse passed");
    }
    return 0;
}
