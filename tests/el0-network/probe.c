#define _GNU_SOURCE
#include <stdio.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <sys/wait.h>
#include <sys/syscall.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <stdatomic.h>
#include <signal.h>
#include <sys/time.h>
#include <time.h>
#define CHECK(x) do {if(!(x)){printf("failed %d %s errno %d\n",__LINE__,#x,errno);_exit(2);}}while(0)
#include <poll.h>
#include <sys/uio.h>
static int sendfd(int *pair,int fd) {
    char c='!', buf[CMSG_SPACE(sizeof(int))]={0};
    struct iovec io={&c,1};
    struct msghdr h={.msg_iov=&io,.msg_iovlen=1,.msg_control=buf,.msg_controllen=sizeof(buf)};
    struct cmsghdr *msg=CMSG_FIRSTHDR(&h);
    msg->cmsg_level=SOL_SOCKET;msg->cmsg_type=SCM_RIGHTS;msg->cmsg_len=CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(msg),&fd,sizeof(fd)); CHECK(sendmsg(pair[0],&h,0)==1);
    memset(buf,0,sizeof(buf)); CHECK(recvmsg(pair[1],&h,0)==1);
    CHECK(CMSG_FIRSTHDR(&h)!=NULL);memcpy(&fd,CMSG_DATA(CMSG_FIRSTHDR(&h)),sizeof(fd));
    return fd;
}
static volatile sig_atomic_t caught;
static void record(int sig) { caught = sig; }
static void interruption(int reader, int writer, int restart) {
    struct sigaction sa = {.sa_handler=record, .sa_flags=restart ? SA_RESTART : 0};
    sigemptyset(&sa.sa_mask);
    CHECK(!sigaction(SIGUSR1, &sa, NULL));
    caught = 0;
    pid_t parent = getpid();
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        usleep(15000);
        CHECK(!kill(parent, SIGUSR1));
        usleep(15000);
        CHECK(write(writer, "s", 1) == 1);
        _exit(0);
    }
    char b;
    if (!restart) CHECK(read(reader, &b, 1) == -1 && errno == EINTR);
    CHECK(read(reader, &b, 1) == 1 && b == 's' && caught == SIGUSR1);
    int status;
    CHECK(waitpid(pid, &status, 0) == pid && !status);
}
static int unixpair[2],peer;
static void *writer(void *p){usleep(10000);CHECK(write(peer,"z",1)==1);return NULL;}
static long ns(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec*1000000000L+t.tv_nsec;}
static void bench(const char *name,int a,int b,int sr){
    char out[64]={0},in[64];
    long t=0;
    for(int j=-1000;j<10000;j++){
        if(!j)t=ns();
        memcpy(out,&j,sizeof(j));
        if(sr){
         CHECK(send(a,out,64,0)==64 && recv(b,in,64,0)==64);
         CHECK(send(b,in,64,0)==64 && recv(a,in,64,0)==64);
        }else{
        CHECK(write(a,out,sizeof(out))==64 && read(b,in,sizeof(in))==64);
        CHECK(write(b,in,sizeof(in))==64 && read(a,in,sizeof(in))==64);
        }CHECK(!memcmp(out,in,64));
    }
    printf("%s %ld\n",name,(ns()-t)/10000);
}
int main(int argc,char **argv){
    setbuf(stdout,NULL);
    if(argc>1 && !strcmp(argv[1],"exec")){
     char b;
     CHECK(write(80,"",0)==-1 && errno==EBADF);
     CHECK(write(78,"x",1)==1 && read(79,&b,1)==1 && b=='x');
     CHECK(dup2(78,80)==80 && write(80,"y",1)==1 && read(79,&b,1)==1 && b=='y');
     puts("exec CLOEXEC reuse passed");return 0;
    }
    // Ancestors stay live, occupying earlier VFS rows during the timed section.
    int depth=argc>3 && !strcmp(argv[1],"bench") ? atoi(argv[3]) : 0;
    while(depth-->0){
        int child=fork();CHECK(child>=0);
        if(child!=0){
            int st;
            CHECK(waitpid(child,&st,0)==child);
            _exit(WIFEXITED(st) ? WEXITSTATUS(st) : 3);
        }
        CHECK(fcntl(1,F_GETFD)>=0);
    }
    CHECK(!socketpair(AF_UNIX,SOCK_STREAM,0,unixpair));
    int l=socket(AF_INET,SOCK_STREAM,0), c=socket(AF_INET,SOCK_STREAM,0);
    CHECK(l>=0 && c>=0);
    struct sockaddr_in addr={.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK),.sin_port=htons(20808)};
    CHECK(!bind(l,(void*)&addr,sizeof(addr)) && !listen(l,4));
    CHECK(!connect(c,(void*)&addr,sizeof(addr)));
    int s=accept(l,NULL,NULL);CHECK(s>=0);
    if(argc>1 && !strcmp(argv[1],"bench")){
        if (argc > 4 && !strcmp(argv[4], "observed")) {
            struct pollfd p = {.fd=s, .events=POLLIN};
            CHECK(poll(&p, 1, 0) == 0);
        }
        bench("unix",unixpair[0],unixpair[1],0);
        bench("tcp",c,s,0);bench("send",c,s,1);
        static unsigned char data[32768],dst[32768];
        for(int i=0;i<32768;i++)data[i]=i;
        long t=ns();
        for(int j=0;j<4096;j++){
         memcpy(data,&j,4); CHECK(write(c,data,sizeof data)==sizeof data);
         size_t off=0;while(off<sizeof dst){int n=read(s,dst+off,sizeof dst-off);CHECK(n>0);off+=n;}
         CHECK(!memcmp(data,dst,sizeof dst));
        }
        printf("bulk %ld\n",128000000000L/(ns()-t));
        long direct=syscall(3900,0L),slow=syscall(3900,1L),opens=syscall(3900,2L);
        printf("counts %ld %ld %ld\n",direct,slow,opens);
        if(argc>2) CHECK(direct>=96192 && slow==0 && opens==3);
        return 0;
    }
    if(argc>1 && !strcmp(argv[1],"inherit")){
        CHECK(dup2(c,78)==78 && dup2(s,79)==79 && dup3(s,80,O_CLOEXEC)==80);
    execl("/bin/probe","extra","exec",NULL);
    CHECK(0);
}
    puts("connected");
    char buf[64];
    int x=dup(c);CHECK(x>=0);close(c);
    CHECK(write(x,"ok",2)==2 && read(s,buf,2)==2 && !memcmp(buf,"ok",2));
    CHECK(dup2(unixpair[0],c)==c); CHECK(write(c,"u",1)==1 && read(unixpair[1],buf,1)==1 && buf[0]=='u');
    CHECK(fcntl(s,F_SETFL,O_NONBLOCK)==0); CHECK(read(s,buf,1)==-1 && errno==EAGAIN);
    CHECK(fcntl(s,F_SETFL,0)==0);
    struct pollfd fd={s,POLLIN};CHECK(poll(&fd,1,0)==0);
    CHECK(send(x,"b",1,0)==1);CHECK(poll(&fd,1,0)==1 && (fd.revents&POLLIN));CHECK(recv(s,buf,1,0)==1 && buf[0]=='b');
    puts("dup reuse flags poll passed");
    int y=sendfd(unixpair,x);CHECK(write(y,"k",1)==1 && read(s,buf,1)==1 && buf[0]=='k');close(y);
    struct iovec io[2]={{"ab",2},{"cd",2}};CHECK(writev(x,io,2)==4);io[0].iov_base=buf;io[1].iov_base=buf+2;CHECK(readv(s,io,2)==4 && !memcmp(buf,"abcd",4));
    puts("rights vector passed");
    int pid=fork();CHECK(pid>=0);if(!pid){CHECK(write(x,"c",1)==1);_exit(0);}
    int st;CHECK(waitpid(pid,&st,0)==pid && st==0);CHECK(read(s,buf,1)==1 && buf[0]=='c');puts("fork passed");
    pthread_t th;peer=x;CHECK(!pthread_create(&th,NULL,writer,NULL));CHECK(read(s,buf,1)==1 && buf[0]=='z');CHECK(!pthread_join(th,NULL));puts("blocking passed");
    // A previous poll with no timeout sampled the state. Blocking
    // poll must still subscribe, wake and rearm on each iteration.
    for (int i=0; i<2; ++i) {
        CHECK(!pthread_create(&th, NULL, writer, NULL));
        CHECK(poll(&fd, 1, 1000) == 1 && fd.revents & POLLIN);
        CHECK(read(s, buf, 1) == 1 && buf[0] == 'z');
        CHECK(!pthread_join(th, NULL));
    }
    interruption(s, x, 0);
    interruption(s, x, 1);
    struct timeval tv = {.tv_usec=10000};
    CHECK(!setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv));
    CHECK(read(s, buf, 1) == -1 && errno == EAGAIN);
    CHECK(!shutdown(x,SHUT_WR));CHECK(read(s,buf,1)==0);
    struct sigaction sa = {.sa_handler=record};
    sigemptyset(&sa.sa_mask);
    CHECK(!sigaction(SIGPIPE, &sa, NULL));
    caught = 0;
    CHECK(send(x, "x", 1, MSG_NOSIGNAL) == -1 && errno == EPIPE && !caught);
    CHECK(write(x, "x", 1) == -1 && errno == EPIPE && caught == SIGPIPE);
    puts("EINTR, SA_RESTART, timeout and SIGPIPE passed");
    close(x);close(s);close(l);
    int a=socket(AF_INET,SOCK_DGRAM,0),b=socket(AF_INET,SOCK_DGRAM,0);
    CHECK(!bind(a,(void*)&addr,sizeof addr));CHECK(sendto(b,"d",1,0,(void*)&addr,sizeof addr)==1);
    CHECK(recv(a,buf,1,0)==1 && buf[0]=='d');puts("shutdown UDP passed");
    for(int i=0;i<2048;i++){int h=socket(AF_INET,SOCK_STREAM,0);CHECK(h>=0);CHECK(!close(h));}
    puts("churn passed");return 0;
}
