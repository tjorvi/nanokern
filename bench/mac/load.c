// Same workload and checks on Darwin and AArch64 Linux. Sizes are fixture
// parameters, not kernel limits. Keep setup and stdout outside timed regions.
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%d: %s (errno=%d)\n", __LINE__, #x, errno); exit(2); } } while (0)
enum { WIDTH=1536, HEIGHT=1024, ITER=600, CHUNK=128*1024, FILES=8,
       PER_FILE=512, SAVES=4096, PACKETS=2048, PINGS=10000, MSG=64 };
static uint8_t payload[CHUNK], copy[CHUNK];
static uint64_t samples[PINGS];
static uint64_t now(void) {
    struct timespec t;
    CHECK(clock_gettime(CLOCK_MONOTONIC, &t)==0);
    return (uint64_t)t.tv_sec*1000000000+t.tv_nsec;
}
static int compare(const void *a, const void *b) {
    uint64_t x=*(const uint64_t*)a, y=*(const uint64_t*)b;
    return (x>y)-(x<y);
}
static void report(const char *name, uint64_t ns, int n) {
    printf("{\"test\":\"%s\",\"ms\":%.6f", name, ns/1e6);
    if (n) {
        qsort(samples,n,sizeof(*samples),compare);
        uint64_t tail=0;
        for(int i=n-n/100;i<n;i++)tail+=samples[i];
        printf(",\"max_us\":%.3f,\"slowest_pct_ms\":%.6f",samples[n-1]/1e3,tail/1e6);
        printf(",\"p50_us\":%.3f,\"p95_us\":%.3f,\"p99_us\":%.3f",
               samples[n/2-1]/1e3,samples[n*95/100-1]/1e3,samples[n*99/100-1]/1e3);
    }
    puts("}");
    fflush(stdout);
}

struct stripe { int start, step; uint64_t sum; };
static void *render(void *arg) {
    struct stripe *s=arg;
    uint64_t sum=0;
    for(int j=s->start;j<HEIGHT;j+=s->step){
        double b=j*(2.0/HEIGHT)-1.0;
        for(int i=0;i<WIDTH;i++){
            double a=i*(3.0/WIDTH)-2.0,x=0,y=0;
            int k=0;
            while(k<ITER && x*x+y*y<=4){
                double xx=x*x-y*y+a;
                y=2*x*y+b;
                x=xx;
                k++;
            }
            sum+=(uint64_t)k*(j*WIDTH+i+1);
        }
    }
    s->sum=sum;
    return NULL;
}
static void cpu(int n) {
    CHECK(n==1||n==4);
    pthread_t threads[4];
    struct stripe stripes[4];
    uint64_t sum=0,t=now();
    for(int i=0;i<n;i++){
        stripes[i]=(struct stripe){i,n,0};
        CHECK(!pthread_create(&threads[i],NULL,render,&stripes[i]));
    }
    for(int i=0;i<n;i++){
        CHECK(!pthread_join(threads[i],NULL));
        sum+=stripes[i].sum;
    }
    uint64_t elapsed=now()-t;
    printf("{\"test\":\"cpu\",\"ms\":%.6f,\"sum\":%llu}\n",elapsed/1e6,(unsigned long long)sum);
    fflush(stdout);
}

static void disk(void) {
    char file[64];
    uint64_t start=now();
    for(int i=0;i<FILES;i++){
        snprintf(file,sizeof file,"bulk-%d",i);
        int fd=open(file,O_CREAT|O_EXCL|O_WRONLY,0600);
        CHECK(fd>=0);
        for(int j=0;j<PER_FILE;j++){
            uint32_t id=i*PER_FILE+j;
            memcpy(payload,&id,sizeof id);
            CHECK(write(fd,payload,CHUNK)==CHUNK);
        }
        CHECK(close(fd)==0);
    }
    report("write",now()-start,0);
    start=now();
    for(int i=0;i<FILES;i++){
        snprintf(file,sizeof file,"bulk-%d",i);
        int fd=open(file,O_RDONLY);
        CHECK(fd>=0);
        for(int j=0;j<PER_FILE;j++){
            uint32_t id=i*PER_FILE+j;
            memcpy(payload,&id,sizeof id);
            CHECK(read(fd,copy,CHUNK)==CHUNK);
            CHECK(!memcmp(payload,copy,CHUNK));
        }
        CHECK(close(fd)==0);
    }
    report("read",now()-start,0);
    for(int i=0;i<FILES;i++){
        snprintf(file,sizeof file,"bulk-%d",i);
        CHECK(!unlink(file));
    }
}
// Retain the entire tree between phases. Neither timer includes deletion.
static void split(void) {
    char src[64],dst[64];
    for(int i=0;i<64;i++){
        snprintf(src,sizeof src,"d%d",i);
        CHECK(!mkdir(src,0700));
    }
    for(int phase=0;phase<2;phase++){
        uint64_t start=now();
        for(int i=0;i<SAVES;i++){
            snprintf(src,sizeof src,"d%d/%d.tmp",i%64,i);
            snprintf(dst,sizeof dst,"d%d/%d.txt",i%64,i);
            memcpy(payload,&i,sizeof i);
            uint64_t t=now();
            if(!phase){
                int fd=open(src,O_CREAT|O_EXCL|O_WRONLY,0600);
                CHECK(fd>=0 && write(fd,payload,512)==512 && !close(fd));
                CHECK(!rename(src,dst));
            }else{
                struct stat st;
                CHECK(!stat(dst,&st)&&st.st_size==512);
                int fd=open(dst,O_RDONLY);
                CHECK(fd>=0 && read(fd,copy,512)==512 && !close(fd));
                CHECK(!memcmp(payload,copy,512));
            }
            samples[i]=now()-t;
        }
        report(phase?"small_read":"small_write",now()-start,SAVES);
    }
    for(int i=0;i<SAVES;i++){
        snprintf(dst,sizeof dst,"d%d/%d.txt",i%64,i);
        CHECK(!unlink(dst));
    }
}
static void small(void) {
    char src[64],dst[64];
    for(int i=0;i<64;i++){
        snprintf(src,sizeof src,"d%d",i);
        CHECK(!mkdir(src,0700));
    }
    uint64_t start=now();
    for(int i=0;i<SAVES;i++){
        snprintf(src,sizeof src,"d%d/%d.tmp",i%64,i);
        snprintf(dst,sizeof dst,"d%d/%d.txt",i%64,i);
        memcpy(payload,&i,sizeof i);
        uint64_t t=now();
        int fd=open(src,O_CREAT|O_EXCL|O_WRONLY,0600);
        CHECK(fd>=0 && write(fd,payload,512)==512 && !close(fd));
        CHECK(!rename(src,dst));
        struct stat st;
        CHECK(!stat(dst,&st)&&st.st_size==512);
        fd=open(dst,O_RDONLY);
        CHECK(fd>=0 && read(fd,copy,512)==512 && !close(fd));
        CHECK(!memcmp(payload,copy,512));
        CHECK(!unlink(dst));
        samples[i]=now()-t;
    }
    report("small",now()-start,SAVES);
}
static void transfer(int fd,uint8_t *data,size_t len,int send) {
    while(len){
        ssize_t n=send?write(fd,data,len):read(fd,data,len);
        if(n<0 && errno==EINTR)continue;
        CHECK(n>0);
        data+=n;
        len-=n;
    }
}
static void no_delay(int fd) {
    int on=1;
    CHECK(!setsockopt(fd,IPPROTO_TCP,TCP_NODELAY,&on,sizeof on));
}
static void *server(void *ptr) {
    int fd=accept(*(int*)ptr,NULL,NULL);
    CHECK(fd>=0);
    no_delay(fd);
    for(int i=0;i<PACKETS;i++){
        transfer(fd,copy,CHUNK,0);
        CHECK(!memcmp(copy,payload,CHUNK));
    }
    transfer(fd,copy,1,1);
    for(int i=0;i<PINGS+100;i++){
        transfer(fd,copy,MSG,0);
        transfer(fd,copy,MSG,1);
    }
    CHECK(!close(fd));
    return NULL;
}
static void tcp(void) {
    int listener=socket(AF_INET,SOCK_STREAM,0);
    struct sockaddr_in addr={.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    socklen_t len=sizeof addr;
    CHECK(!bind(listener,(struct sockaddr*)&addr,len));
    CHECK(!listen(listener,1));
    CHECK(!getsockname(listener,(struct sockaddr*)&addr,&len));
    pthread_t worker;
    CHECK(!pthread_create(&worker,NULL,server,&listener));
    int fd=socket(AF_INET,SOCK_STREAM,0);
    CHECK(!connect(fd,(struct sockaddr*)&addr,len));
    no_delay(fd);
    uint8_t msg[MSG]={0},reply[MSG];
    uint64_t start=now();
    for(int i=0;i<PACKETS;i++)transfer(fd,payload,CHUNK,1);
    transfer(fd,reply,1,0);
    CHECK(reply[0]==payload[0]);
    report("stream",now()-start,0);
    for(int i=-100;i<PINGS;i++){
        if(!i)start=now();
        memcpy(msg,&i,sizeof i);
        uint64_t t=now();
        transfer(fd,msg,MSG,1);
        transfer(fd,reply,MSG,0);
        CHECK(!memcmp(msg,reply,MSG));
        if(i>=0)samples[i]=now()-t;
    }
    report("ping",now()-start,PINGS);
    CHECK(!pthread_join(worker,NULL));
    CHECK(!close(fd) && !close(listener));
}
int main(int argc,char **argv) {
    CHECK(argc==3);
    uint32_t x=123;
    for(int i=0;i<CHUNK;i++){x=x*1664525u+1013904223u;payload[i]=x>>24;}
    if(!strcmp(argv[1],"split")){
        CHECK(!chdir(argv[2]));
        split();
        return 0;
    }
    cpu(atoi(argv[1]));
    if(strcmp(argv[2],"-")){
        CHECK(!chdir(argv[2]));
        disk();
        small();
    }
    tcp();
}
