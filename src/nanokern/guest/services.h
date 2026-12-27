#pragma once
// AArch64 Linux guest ABI. Returns raw negative errors. Only the receive
// and reply/receive operations write registers beyond x0. Buffers are checked by
// the Linux personality and require a ticket delivered to this thread.
#include <stdint.h>
#include <unistd.h>
#include <sys/syscall.h>

// With token zero the number is 0 (recheck tickets), 1 (notice) or
// 2 (notices lost). A wake keeps its ticket, key, tag and arguments.
// Event 1 is a timer and event 2 is a supervisor check.
struct nano_request {
    long token, number, tid, group;
    unsigned long args[6];
    unsigned long key, tag, event;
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

static inline long nano_buffer(long op, long ticket, unsigned long where,
                               const void *data, unsigned long size, long option) {
    register long x0 asm("x0")=ticket, x1 asm("x1")=where, x2 asm("x2")=(long)data;
    register long x3 asm("x3")=size, x4 asm("x4")=option, x8 asm("x8")=op;
    asm volatile("svc #0" : "+r"(x0) : "r"(x1),"r"(x2),"r"(x3),"r"(x4),"r"(x8) : "memory","cc");
    return x0;
}
// A successful return consumes the token, even when the caller receives
// EFAULT. A rejected shape leaves it live for a corrected reply or next.
static inline long nano_reply_bytes(long token, const void *data, unsigned long len) {
    return nano_buffer(3908, token, 0, data, len, 0);
}
// Copy the pathname through its NUL. Return the byte count or a raw error.
static inline long nano_path(long token, char *data, unsigned long capacity) {
    return nano_buffer(3909, token, 0, data, capacity, 1);
}
// An address must be within the original request's declared input/output.
static inline long nano_read(long token, unsigned long address, void *data, unsigned long len) {
    return nano_buffer(3909, token, address, data, len, 0);
}
static inline long nano_write(long token, unsigned long address, const void *data, unsigned long len) {
    return nano_buffer(3910, token, address, data, len, 0);
}
// Answer openat with a snapshot. VFS owns the description, offset and fd.
// An optional inode is only for stat consistency. It never identifies an fd.
static inline long nano_reply_snapshot(long token, unsigned long inode, const void *data,
                                       unsigned long len, int directory) {
    return nano_buffer(3911, token, inode, data, len, directory);
}
static inline long nano_reply_file(long token, const void *data, unsigned long len) {
    return nano_reply_snapshot(token, 0, data, len, 0);
}
static inline long nano_reply_directory(long token) {
    return nano_reply_snapshot(token, 0, 0, 0, 1);
}
// An indexed provider can be a listener inherited from a parent, or a
// fresh catalog image identified by its eight-byte name. Never both.
// Open matches a bit in "values" selected by argument zero. The mask
// selects operations on handles published by this provider.
struct nano_selector { unsigned long calls[4]; };
static inline long nano_install_indexed(long listener, unsigned long image, long open,
                                        unsigned long values, const struct nano_selector *mask) {
    return nano_buffer(3912, listener, image, mask, open, values);
}
static inline long nano_reply_fd(long ticket, unsigned long key, unsigned long flags, unsigned long ready) {
    return nano_buffer(3913, ticket, key, 0, flags, ready);
}
static inline long nano_ready(unsigned long key, unsigned long bits) { return nano_control(3914, key, bits); }
// A personality-defined report on a delivered ticket. Unsupported kinds
// or providers fail. The caller identity comes from the ticket.
static inline long nano_report(long ticket, long kind, unsigned long key, const void *data, unsigned long len) {
    return nano_buffer(3920, ticket, kind, (const void *)key, (unsigned long)data, len);
}
// A blocking observer sends a notice with args [0,2]. Keep the atomic
// words live. Send nano_ready(0,0) after that notice and on changes until
// it returns zero. A new subscription will send another notice.
static inline long nano_export(const unsigned long *words, unsigned long count) {
    return nano_control(3918,(long)words,count);
}
static inline long nano_reply_fd_at(long ticket, unsigned long key, unsigned long flags, unsigned long index) {
    return nano_buffer(3913,ticket,key,(const void *)(index+1),flags,0);
}
// Absolute virtual counter tick deadline. ~0UL requests checks only.
static inline long nano_arm(long ticket, unsigned long deadline) { return nano_control(3915, ticket, deadline); }
// Ask the supervisor to apply the caller's signal and restart rules.
static inline long nano_interrupt(long ticket, long error) { return nano_control(3917, ticket, error); }
static inline long nano_live(long ticket) { return nano_control(3916, ticket, 0); }

static inline long nano_exchange(struct nano_request *r, long op, long token, long value) {
    register long a asm("x0")=token, b asm("x1")=value, c asm("x2"), d asm("x3");
    register unsigned long e asm("x4"), f asm("x5"), g asm("x6"), h asm("x7");
    register unsigned long i asm("x8")=op, j asm("x9");
    register unsigned long key asm("x10"), tag asm("x11"), event asm("x12");
    asm volatile("svc #0" : "+r"(a),"+r"(b),"=r"(c),"=r"(d),"=r"(e),
                 "=r"(f),"=r"(g),"=r"(h),"+r"(i),"=r"(j),"=r"(key),"=r"(tag),"=r"(event) :: "memory","cc");
    if(a<0) return a;
    *r=(struct nano_request){a,b,c,d,{e,f,g,h,i,j},key,tag,event};
    return 0;
}
static inline long nano_receive(struct nano_request *r, int nonblocking) {
    return nano_exchange(r, 3905, nonblocking, 0);
}
static inline long nano_reply_receive(struct nano_request *r, long token, long value) {
    return nano_exchange(r, 3919, token, value);
}
