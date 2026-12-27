#pragma once
// AArch64 Linux guest ABI. Returns raw negative errors. Only the receive
// operation writes registers beyond x0. It never copies guest buffers.
#include <stdint.h>
#include <unistd.h>
#include <sys/syscall.h>

struct nano_request {
    long token, number, tid, group;
    unsigned long args[6];
};

static inline long nano_control(long op, long a, long b) {
    register long x0 asm("x0") = a, x1 asm("x1") = b, x8 asm("x8") = op;
    asm volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x8) : "memory","cc");
    return x0;
}
static inline long nano_listen(void) { return nano_control(3903,0,0); }
static inline long nano_install(long service,long number) { return nano_control(3904,service,number); }
static inline long nano_reply(long token,long result) { return nano_control(3906,token,result); }
static inline long nano_next(long token) { return nano_control(3907,token,0); }

static inline long nano_receive(struct nano_request *r, int nonblocking) {
    register long a asm("x0")=nonblocking, b asm("x1"), c asm("x2"), d asm("x3");
    register unsigned long e asm("x4"), f asm("x5"), g asm("x6"), h asm("x7");
    register unsigned long i asm("x8")=3905, j asm("x9");
    asm volatile("svc #0" : "+r"(a),"=r"(b),"=r"(c),"=r"(d),"=r"(e),
                 "=r"(f),"=r"(g),"=r"(h),"+r"(i),"=r"(j) :: "memory","cc");
    if(a<0) return a;
    *r=(struct nano_request){a,b,c,d,{e,f,g,h,i,j}};
    return 0;
}
