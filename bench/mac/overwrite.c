// The same two populated ranges on Darwin and Linux. The sparse half gets
// one 4 KiB overwrite per 64 KiB. The dense half gets 128 KiB writes.
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

enum { HALF=64*1024*1024, CHUNK=128*1024, STEP=64*1024, PATCH=4096 };
static unsigned char pattern[3][CHUNK], buf[CHUNK], expected[CHUNK];
#define CHECK(x) do { if (!(x)) { perror(#x); exit(2); } } while (0)

static uint64_t now(void) {
    struct timespec t;
    CHECK(!clock_gettime(CLOCK_MONOTONIC, &t));
    return (uint64_t)t.tv_sec*1000000000+t.tv_nsec;
}

static void verify(int fd, int pass) {
    for(int off=0; off<2*HALF; off+=CHUNK) {
        memcpy(expected, pattern[off<HALF ? 0 : pass], CHUNK);
        if(off<HALF && pass)
            for(int j=0;j<CHUNK;j+=STEP) memcpy(expected+j,pattern[pass],PATCH);
        CHECK(pread(fd,buf,CHUNK,off)==CHUNK);
        if(memcmp(expected,buf,CHUNK)) {
            fprintf(stderr,"pass %d mismatch at chunk %d\n",pass,off/CHUNK);
            exit(3);
        }
    }
}

int main(int argc,char **argv) {
    CHECK(argc==3);
    uint32_t x=173;
    for(int i=0;i<3;i++) for(int j=0;j<CHUNK;j++) {
        x=x*1664525u+1013904223u;
        pattern[i][j]=x>>24;
    }
    int pass=atoi(argv[2]);
    CHECK(pass>=-1 && pass<=2);
    int fd=open(argv[1],pass<0 ? O_RDONLY : pass ? O_RDWR : O_CREAT|O_EXCL|O_WRONLY,0600);
    CHECK(fd>=0);
    if(!pass) {
        for(int off=0;off<2*HALF;off+=CHUNK) CHECK(pwrite(fd,pattern[0],CHUNK,off)==CHUNK);
    } else if(pass<0) {
        verify(fd,0);
    } else {
        verify(fd,pass-1);
        uint64_t start=now();
        for(int off=0;off<HALF;off+=STEP) CHECK(pwrite(fd,pattern[pass],PATCH,off)==PATCH);
        uint64_t mid=now();
        for(int off=HALF;off<2*HALF;off+=CHUNK) CHECK(pwrite(fd,pattern[pass],CHUNK,off)==CHUNK);
        uint64_t end=now();
        verify(fd,pass);
        printf("{\"sparse_ms\":%.6f,\"dense_ms\":%.6f}\n",(mid-start)/1e6,(end-mid)/1e6);
    }
    CHECK(!close(fd));
}
