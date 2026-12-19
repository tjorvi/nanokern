// One outstanding save. Reader replies only after verifying the whole payload.
// Run both peers in the same directory. Polling results are a separate control.
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#ifdef __APPLE__
#include <sys/event.h>
#else
#include <sys/inotify.h>
#include <sys/epoll.h>
#endif

#define CHECK(x) do { if (!(x)) {perror(#x); exit(2);} } while(0)
static uint64_t now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC,&t);
    return (uint64_t)t.tv_sec*1000000+t.tv_nsec/1000;
}
static void put(const char *name, int i) {
    unsigned data[256];
    for (int j=0;j<256;j++) data[j]=i+j;
    int fd=open(name,O_CREAT|O_WRONLY,0644);
    CHECK(fd>=0);
    CHECK(write(fd,data,sizeof data)==sizeof data);
    CHECK(close(fd)==0);
}
static int got(const char *name, int i) {
    unsigned data[256];
    int fd=open(name,O_RDONLY);
    if(fd<0)return 0;
    ssize_t n=read(fd,data,sizeof data);
    close(fd);
    if(n!=sizeof data)return 0;
    for (int j=0;j<256;j++)if(data[j]!=(unsigned)(i+j))return 0;
    return 1;
}

int main(int argc,char **argv){
    if(argc!=6)return 2;
    CHECK(chdir(argv[1])==0);
    int writer=!strcmp(argv[2],"send"), replace=!strcmp(argv[3],"rename");
    int polling=!strcmp(argv[4],"poll"), count=atoi(argv[5]);
    if(writer){
        uint64_t until=now()+15000000;
        while(!got("ready",1)){
            CHECK(now()<until);
            usleep(5000);
        }
        for(int i=1;i<=count;i++){
            usleep(2000);
            uint64_t t=now();
            put(replace?"next":"doc",i);
            if(replace)CHECK(rename("next","doc")==0);
            uint64_t saved=now();
            while(!got("ack",i)){
                // A host NFS save can itself exceed two seconds. Preserve
                // that time in the sample and give the reply its own deadline.
                if(now()-saved>1500000){
                    fprintf(stderr,"timeout on save %d\n",i);
                    return 3;
                }
                usleep(50);
            }
            printf("%d %llu %llu\n",i,(unsigned long long)(saved-t),(unsigned long long)(now()-t));
            fflush(stdout);
        }
        return 0;
    }
    put("doc",0);
    put("ack",0);
#ifdef __APPLE__
    int q=kqueue();
    struct kevent e;
    int fd=open(replace?".":"doc",O_EVTONLY);
    EV_SET(&e,fd,EVFILT_VNODE,EV_ADD|EV_CLEAR,NOTE_WRITE,0,NULL);
    CHECK(kevent(q,&e,1,NULL,0,NULL)==0);
#else
    int fd=-1,q=-1;
    struct epoll_event ev={.events=EPOLLIN};
    if(!polling){
        fd=inotify_init1(IN_NONBLOCK);
        CHECK(inotify_add_watch(fd,".",IN_MODIFY|IN_MOVED_TO)>=0);
        q=epoll_create1(0);
        CHECK(epoll_ctl(q,EPOLL_CTL_ADD,fd,&ev)==0);
    }
#endif
    put("ready",1);
    for(int i=1;i<=count;i++){
        uint64_t until=now()+15000000;
        for(;;){
            if(now()>until)return 4;
            if(polling)usleep(1000);
            else {
#ifdef __APPLE__
                struct timespec ts={2,0};
                if(kevent(q,NULL,0,&e,1,&ts)!=1)return 5;
#else
                int ready=epoll_wait(q,&ev,1,2000);
                if(!ready && now()<until)continue;
                if(ready!=1){
                    fprintf(stderr,"reader stalled at %d, expected payload visible=%d\n",i,got("doc",i));
                    return 5;
                }
                char buf[8192] __attribute__((aligned(8)));
                int match=0;
                ssize_t bytes=read(fd,buf,sizeof buf);
                CHECK(bytes>0);
                for(int k=0;k<bytes;){
                    struct inotify_event *event=(void*)(buf+k);
                    if(event->mask&IN_Q_OVERFLOW)return 6;
                    if(event->len&&!strcmp(event->name,"doc"))match=1;
                    k+=sizeof(*event)+event->len;
                }
                if(!match)continue;
#endif
            }
            if(got("doc",i))break;
            if(!polling)fprintf(stderr,"event before expected payload %d\n",i);
        }
        put("ack",i);
    }
    return 0;
}
