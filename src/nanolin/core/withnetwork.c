// Construct the direct routes in the guest. No endpoint ID is accepted.
// An ordinary exec of this binary carries no authority on its own.
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(int argc,char **argv) {
    unsigned long domains=(1UL<<AF_INET)|(1UL<<AF_INET6);
    unsigned long calls[4]={0};
    const unsigned int direct[]={
        SYS_read,SYS_readv,SYS_recvfrom,SYS_recvmsg,
        SYS_write,SYS_writev,SYS_sendto,SYS_sendmsg,
        SYS_listen,SYS_accept,SYS_connect,SYS_getsockname,SYS_getpeername,
        SYS_setsockopt,SYS_getsockopt,SYS_shutdown,SYS_accept4
    };
    int via_vfs=0, i=1;
    for(;i<argc;i++){
        if(!strcmp(argv[i],"--via-vfs"))via_vfs=1;
        else if(!strcmp(argv[i],"--ipv4-only"))domains=1UL<<AF_INET;
        else break;
    }
    if(i>=argc){
        fputs("usage: withnetwork [--ipv4-only] [--via-vfs] PROGRAM [ARG ...]\n",stderr);
        return 2;
    }
    if(!via_vfs){
        for(unsigned int k=0;k<sizeof(direct)/sizeof(*direct);k++)
            calls[direct[k]/64]|=1UL<<(direct[k]%64);
    }
    if(syscall(3902,0L,calls[0],calls[1],calls[2],calls[3],domains)<0){
        perror("withnetwork");
        return 1;
    }
    execvp(argv[i],argv+i);
    perror(argv[i]);
    return 127;
}
