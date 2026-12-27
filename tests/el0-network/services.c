#define _GNU_SOURCE
#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include "../../src/nanokern/guest/services.h"
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"service line %d: %s errno=%d\n",__LINE__,#x,errno); _exit(2); } } while(0)
enum { CUSTOM=3800, BYPASS=3801 };
static void join(int child) {
    int status;
    CHECK(waitpid(child,&status,0)==child && WIFEXITED(status) && WEXITSTATUS(status)==0);
}
static struct nano_request take(void) {
    struct nano_request r;
    long status;
    do status=nano_receive(&r,0); while(status==-EINTR);
    CHECK(status==0 && r.token>0);
    return r;
}
static void chain(int depth) {
    long handle=nano_listen();
    CHECK(handle>0 && nano_listen()==handle);
    struct nano_request r;
    CHECK(nano_receive(&r,1)==-EAGAIN);
    CHECK(nano_install(handle+1,CUSTOM)==-EINVAL);
    CHECK(nano_install(handle,CUSTOM)==0);
    CHECK(nano_install(handle,SYS_getppid)==0);
    int child=fork();
    CHECK(child>=0);
    if(!child){
        if(depth>1) {chain(depth-1); _exit(0);}
        execl("/bin/services","services","client",NULL);
        CHECK(0);
    }
    r=take();
    CHECK(r.number==CUSTOM);
    for(int i=0;i<6;i++) CHECK(r.args[i]==(unsigned long)i+11);
    CHECK(nano_reply(r.token+1,0)==-EINVAL);
    if(depth==5) CHECK(nano_reply(r.token,777)==0);
    else CHECK(nano_next(r.token)==0);
    CHECK(nano_reply(r.token,0)==-EINVAL);
    r=take();
    CHECK(r.number==SYS_getppid);
    CHECK(nano_next(r.token)==0);
    join(child);
}
int main(int argc,char **argv) {
    if(argc>1 && !strcmp(argv[1],"mixed")){
        long h=nano_listen();
        CHECK(h>0 && nano_install(h,SYS_socket)==0);
        int child=fork(); CHECK(child>=0);
        if(!child) {
            int fd=socket(AF_INET,SOCK_STREAM,0); CHECK(fd>=0);
            close(fd);
            CHECK(socket(AF_INET,SOCK_STREAM,0)==-1 && errno==EACCES);
            _exit(0);
        }
        struct nano_request r=take();
        CHECK(r.number==SYS_socket && r.args[0]==AF_INET);
        CHECK(nano_next(r.token)==0);
        r=take();
        CHECK(r.number==SYS_socket && nano_reply(r.token,-EACCES)==0);
        join(child);
        puts("ordinary hook before smoltcp, forward and short circuit passed");
        return 0;
    }
    if(argc>1) {
        CHECK(syscall(CUSTOM,11L,12L,13L,14L,15L,16L)==777);
        CHECK(syscall(SYS_getppid)>0);
        CHECK(syscall(BYPASS)==-1 && errno==ENOSYS);
        return 0;
    }
    chain(5);
    CHECK(syscall(CUSTOM)==-1 && errno==ENOSYS);
    // A child may also install the inherited service on its own branch.
    long h=nano_listen();
    int pid=fork(); CHECK(pid>=0);
    if(!pid){
        CHECK(nano_install(h,BYPASS)==0);
        CHECK(syscall(BYPASS)==123);
        _exit(0);
    }
    struct nano_request r=take();
    CHECK(r.number==BYPASS && nano_reply(r.token,123)==0);
    join(pid);
    // Dropping the serving image while a call is delivered must wake
    // the child even when it still has the endpoint in its own pipeline.
    int done[2];CHECK(pipe(done)==0);
    pid=fork();CHECK(pid>=0);
    if(!pid){
        close(done[0]);
        long service=nano_listen();
        CHECK(service>0 && nano_install(service,BYPASS)==0);
        int client=fork(); CHECK(client>=0);
        if(!client){
            CHECK(syscall(BYPASS)==-1 && errno==EPIPE);
            CHECK(syscall(BYPASS)==-1 && errno==ENOSYS);
            CHECK(write(done[1],"x",1)==1);
            _exit(0);
        }
        CHECK(take().number==BYPASS);
        _exit(0);
    }
    close(done[1]);join(pid);
    char ok;CHECK(read(done[0],&ok,1)==1 && ok=='x');
    close(done[0]);
    // Force multiple slabs and release them on process exit.
    for(int i=0;i<300;i++) CHECK(nano_install(h,CUSTOM)==0);
    puts("guest services: five handlers, fork/exec, arguments, reply, next, fallthrough, token reuse and server death passed");
    return 0;
}
