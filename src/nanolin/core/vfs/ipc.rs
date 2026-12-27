// Local IPC without the host service. One object, the channel, carries
// bytes between descriptions: a ring of bytes, or of messages with a small
// head, with counts of the descriptions that read from it and write to it.
// A pipe is one channel (O_DIRECT pipes keep messages), and a connected pair
// of Unix sockets (unix.rs) two channels crossed over. Readiness comes from
// the same counts, so poll, select and epoll see every kind alike, and
// blocked calls of all kinds wait in one list: after any call that changes a
// channel or an interest list, each waiting call is tried again and answered
// once it can finish.
//
// With the service, Python keeps its own pipes and sockets and none of this
// runs. The log and pseudoterminals (kmsg.rs, pty.rs), internet sockets
// (inet.rs) and eventfds are kinds of description here too, for the same
// waits. A named pipe is a channel that remembers its inode.

use super::*;
use core::sync::atomic::{fence, AtomicU32, AtomicUsize, Ordering, Ordering::{Relaxed, Release, SeqCst}};
use crate::handoff::{INTERRUPTED, READY};
use crate::abi::events::TIMER;

use crate::limits::ipc::{MASKED_POLL_NS,BUFFERS_PER_CALL as IOVS, CHANNELS, CHANNEL_MEMORY, EPOLLS, EPOLL_DEPTH as NESTED, EPOLL_INTERESTS as INTERESTS, WAITING_CALLS as PENDING};
pub(super) use crate::limits::ipc::CHANNEL_BYTES as CAPACITY;
// The channels' bytes take the last 8 MiB of the grant, after the cache. A
// channel holds parts of it only where it has bytes, so idle ones are free.
pub(super) const BUFFERS: usize = 0x1f80_0000;
const PART: usize = 16384;
const PARTS: usize = CAPACITY/PART;
const POOL: usize = CHANNEL_MEMORY/PART;
// A message's head: its length and its sender's name's, then the name.
const HEAD: usize = 8;
// A call that cannot finish yet.
pub(super) const BLOCK: i64 = i64::MIN;
// Job control has a say in a call on a terminal.
pub(super) const BACKGROUND_IO: i64 = i64::MIN+1;
// The dispatcher's rules decide about a connection or datagram first.
#[cfg(feature = "internet")]
pub(super) const ASK: i64 = i64::MIN+2;
// A signalfd read that the supervisor answers by dequeuing pending signals.
const SIGNAL_READ: i64 = i64::MIN+3;

// A description's ino: the kind, then the channel it reads from and the
// one it writes to, each plus one, or its epoll instance, pty or socket; and
// whether it was opened as /dev/tty, or is an eventfd that counts down.
const PIPE: i64 = 1;
pub(super) const SOCKET: i64 = 2; // unix.rs: which socket
const EPOLL: i64 = 3;
pub(super) const KMSG: i64 = 4;
pub(super) const PTM: i64 = 5;
pub(super) const PTS: i64 = 6;
pub(super) const INET: i64 = 7; // inet.rs: which socket
const EVENT: i64 = 8; // Its count is the description's cursor, its generation the parent
pub(super) const NETLINK: i64 = 11; // networks.rs: the channel of its answers
const SIGNAL_FD: i64 = 12; // Its mask is cursor, its group is parent
pub(super) const SERVICE: i64 = 14; // Opaque device owned by a guest listener
const PID_FD: i64 = 13; // Its target group ID is cursor
pub(super) const TIMER_FD: i64 = 9; // timer.rs: which timer
pub(super) const PROGRAM: i64 = 10; // timer.rs
pub(super) const ALIAS: i64 = 1 << 42;
const SEMAPHORE: i64 = 1 << 43;

pub(super) const ATOMIC: usize = 4096; // PIPE_BUF
const O_NONBLOCK: usize = 0o4000;
const O_CLOEXEC: usize = 0o2000000;
const O_DIRECT: usize = 0o40000;
const ESPIPE: i64 = -29;
const ENODEV: i64 = -19;
const EPIPE: i64 = -32;
const EINVAL: i64 = -22;
const ENOSPC: i64 = -28;
const ENOTSOCK: i64 = -88;
const EMSGSIZE: i64 = -90;

pub(super) const IN: u32 = 0x1;
pub(super) const OUT: u32 = 0x4;
pub(super) const ERR: u32 = 0x8;
pub(super) const HUP: u32 = 0x10;
const NVAL: u32 = 0x20;
pub(super) const RDNORM: u32 = 0x40;
pub(super) const WRNORM: u32 = 0x100;
const RDHUP: u32 = 0x2000;
const ELOOP: i64 = -40;
const EPOLLET: u32 = 1 << 31;
const EPOLLONESHOT: u32 = 1 << 30;

#[derive(Clone,Copy)]
pub(super) struct Channel {
    pub used:bool, pub message:bool, pub readers:u16, pub writers:u16,
    pub ends:u8,        // Sockets that name it, also ones that shut their end down
    start:u32, pub len:u32, pub generation:u32,
    pub taken:u64,      // Bytes read since it was made
    pub notes:u16,      // What unix.rs keeps beside the bytes
    mode:u16, uid:u32, gid:u32, // A pipe's, which fstat shows
    node:Option<(Backend,i64)>, // The inode of a named pipe, which has them instead
    hup:bool,           // Whether a writer was there to hang up
    parts:[u16;PARTS],  // Which part of the pool holds each quarter of the ring, plus one
}

#[derive(Clone,Copy)]
struct Interest { fd:u32, file:u16, events:u32, data:u64, seen:u32, off:bool }

#[derive(Clone,Copy)]
pub(super) struct Epoll { used:bool, n:usize, list:[Interest;INTERESTS] }

// A call the VFS may have to try again. The deadline is in counter ticks:
// zero to answer at once, usize::MAX for none. `done` bytes of a terminal
// write went out before it had to wait.
#[derive(Clone,Copy)]
pub(super) struct Call { pub token:Token, pub t:usize, pub tid:usize, pub number:usize, pub args:[usize;6], pub deadline:usize, pub wake:usize, pub done:usize }

pub(super) struct State {
    pub channels:[Channel;CHANNELS],
    free:[u16;POOL],
    nfree:usize,
    touched:usize,            // Parts of the pool ever used
    epolls:[Epoll;EPOLLS],
    pending:[Call;PENDING],
    npending:usize,
    pub changed:bool,
    input:[u8;4096],
    input_at:usize,
    input_end:usize,
    input_ready:bool,
    hangup:bool,
    foreground:usize,
    tostop:bool,
    pub timers:[timer::Timer;timer::TIMERS],
    pub log:kmsg::Log,
    pub ptys:[pty::Pty;pty::PTYS],
    pub progress:usize,       // Of the terminal write being tried
    pub posted:bool,          // This call sent a signal
    pub passes:[usize;16],    // Threads the supervisor let past job control
    signal_gen:u32,           // Bumped when the supervisor posts a signal
}

impl State {
    fn spare(&self)->usize { self.nfree+POOL-self.touched }

    // How many more bytes channel c can take now.
    pub(super) fn room(&self,c:usize)->usize {
        let ch=&self.channels[c];
        let most=CAPACITY-ch.len as usize;
        let (mut n,mut spare)=(0,self.spare());
        while n<most {
            let pos=((ch.start+ch.len) as usize+n)%CAPACITY;
            if ch.parts[pos/PART]==0 {
                if spare==0 { break }
                spare-=1;
            }
            n+=PART-pos%PART;
        }
        n.min(most)
    }

    // Finds memory for n bytes that room said would fit.
    fn back(&mut self,c:usize,n:usize) {
        let mut at=(self.channels[c].start+self.channels[c].len) as usize;
        let end=at+n;
        while at<end {
            let part=&mut self.channels[c].parts[at%CAPACITY/PART];
            if *part==0 {
                *part=if self.nfree>0 { self.nfree-=1; self.free[self.nfree] } else { self.touched+=1; self.touched as u16 };
            }
            at=(at/PART+1)*PART;
        }
    }

    // Gives up the parts with none of channel c's bytes.
    fn trim(&mut self,c:usize) {
        let ch=&mut self.channels[c];
        if ch.len==0 { ch.start=0; }
        let (mut at,end)=(ch.start as usize,(ch.start+ch.len) as usize);
        let mut held=[false;PARTS];
        while at<end { held[at%CAPACITY/PART]=true; at=(at/PART+1)*PART; }
        let dry=self.spare()==0;
        // Last to first, so that the next channel gets them in order.
        for k in (0..PARTS).rev() {
            let part=&mut self.channels[c].parts[k];
            if held[k] || *part==0 { continue }
            self.free[self.nfree]=core::mem::take(part);
            self.nfree+=1;
        }
        // Writers everywhere may have been waiting for memory.
        if dry && self.spare()>0 {
            for ch in &mut self.channels { ch.generation=ch.generation.wrapping_add(1); }
        }
    }

    // The bytes at a position of channel c's ring, as far as its parts lie
    // next to each other.
    fn ring(&self,c:usize,pos:usize)->&'static mut [u8] {
        let pos=pos%CAPACITY;
        let parts=&self.channels[c].parts;
        let mut k=pos/PART;
        let part=parts[k] as usize-1;
        while k+1<PARTS && parts[k+1]==parts[k]+1 { k+=1; }
        area(GRANT+BUFFERS+part*PART+pos%PART,(k+1)*PART-pos)
    }

    fn ring_put(&self,c:usize,pos:usize,bytes:&[u8]) {
        let mut done=0;
        while done<bytes.len() {
            let ring=self.ring(c,pos+done);
            let n=ring.len().min(bytes.len()-done);
            ring[..n].copy_from_slice(&bytes[done..done+n]);
            done+=n;
        }
    }

    fn ring_get(&self,c:usize,pos:usize,out:&mut [u8]) {
        let mut done=0;
        while done<out.len() {
            let ring=self.ring(c,pos+done);
            let n=ring.len().min(out.len()-done);
            out[done..done+n].copy_from_slice(&ring[..n]);
            done+=n;
        }
    }

    // The first message's length and its sender's name's.
    fn head(&self,c:usize)->(usize,usize) {
        let mut raw=[0u8;HEAD];
        self.ring_get(c,self.channels[c].start as usize,&mut raw);
        let get=|at:usize|u32::from_le_bytes(raw[at..at+4].try_into().unwrap()) as usize;
        (get(0),get(4))
    }

    // Who sent the first message: the length of the name.
    pub(super) fn sender(&self,c:usize,out:&mut [u8])->usize {
        let n=self.head(c).1;
        self.ring_get(c,self.channels[c].start as usize+HEAD,&mut out[..n]);
        n
    }

    // What FIONREAD reports.
    pub(super) fn queued(&self,c:usize)->u32 {
        let ch=&self.channels[c];
        if ch.message && ch.len>0 { self.head(c).0 as u32 } else { ch.len }
    }

    // Queues a [16-byte peer IP][payload] packet in channel c (used by ICMP sockets).
    pub(super) fn push_packet(&mut self,c:usize,from:&[u8;16],data:&[u8])->bool {
        let need=20+data.len();
        if self.room(c)<need { return false }
        self.back(c,need);
        let pos=(self.channels[c].start+self.channels[c].len) as usize;
        self.ring_put(c,pos,&(data.len() as u32).to_le_bytes());
        self.ring_put(c,pos+4,from);
        self.ring_put(c,pos+20,data);
        self.channels[c].len+=need as u32;
        self.channels[c].generation=self.channels[c].generation.wrapping_add(1);
        self.changed=true;
        true
    }

    pub(super) fn pop_packet(&mut self,c:usize,out:&mut [u8],peek:bool)->Option<([u8;16],usize)> {
        if self.channels[c].len<20 { return None }
        let pos=self.channels[c].start as usize;
        let mut head=[0u8;20];
        self.ring_get(c,pos,&mut head);
        let len=u32::from_le_bytes(head[0..4].try_into().unwrap()) as usize;
        let from:[u8;16]=head[4..20].try_into().unwrap();
        let n=len.min(out.len());
        self.ring_get(c,pos+20,&mut out[..n]);
        if !peek {
            let take=(20+len) as u32;
            self.channels[c].start=(self.channels[c].start+take)%CAPACITY as u32;
            self.channels[c].len-=take;
            self.trim(c);
            self.channels[c].generation=self.channels[c].generation.wrapping_add(1);
        }
        Some((from,len))
    }

    pub(super) fn free_channel(&mut self,c:usize) {
        self.channels[c].len=0;
        self.trim(c);
        self.channels[c].used=false;
    }

    // Copies n bytes between the pieces, from `skip` bytes into them, and
    // channel c's ring.
    fn transfer(&self,token:Token,c:usize,iovs:&Iovs,skip:usize,pos:usize,n:usize,to_user:bool)->Result<(),i64> {
        iovs.walk(skip,n,|address,k,len|{
            let mut done=0;
            while done<len {
                let ring=self.ring(c,pos+k+done);
                let n=ring.len().min(len-done);
                if !if to_user { token.write(address+done,&ring[..n]) } else { token.read(address+done,&mut ring[..n]) } { return false }
                done+=n;
            }
            true
        }).map(|_|())
    }
}

pub(super) fn encode(kind:i64,rx:Option<usize>,tx:Option<usize>)->i64 {
    kind<<32 | rx.map_or(0,|c|c as i64+1) | tx.map_or(0,|c|c as i64+1)<<16
}

pub(super) fn decode(ino:i64)->(i64,Option<usize>,Option<usize>) {
    (ino>>32&0xff,((ino&0xffff) as usize).checked_sub(1),((ino>>16&0xffff) as usize).checked_sub(1))
}

// The inode of a pipe or socket, as fstat, /proc/<pid>/fd and
// /proc/net/unix all give it.
pub(super) fn inode(ino:i64)->u64 {
    let (kind,rx,tx)=decode(ino);
    rx.or(tx).map_or(0,|c|c as u64+1)|(kind as u64)<<32
}

fn pending_signals(group:usize)->u64 {
    if group==0 { return 0 }
    let table=unsafe { core::slice::from_raw_parts((GRANT+crate::handoff::SIGNALS) as *const crate::handoff::SignalMask,crate::handoff::MAX_SIGNALS) };
    for entry in table {
        let g=unsafe { core::ptr::read_volatile(&entry[0]) } as usize;
        if g==group { return unsafe { core::ptr::read_volatile(&entry[1]) } }
    }
    0
}

// The signal mask that a wait for readiness brings for its duration.
fn wait_mask(r:&Request)->Result<Option<u64>,i64> {
    let (address,size)=match r.number {
        22|441=>(r.args[4],r.args[5]),
        73=>(r.args[3],r.args[4]),
        72 if r.args[5]!=0=>{
            let mut raw=[0u8;16];
            if !r.token.read(r.args[5],&mut raw) { return Err(EFAULT) }
            (word(&raw,0) as usize,word(&raw,1) as usize)
        }
        _=>return Ok(None),
    };
    if address==0 { return Ok(None) }
    if size!=8 { return Err(EINVAL) }
    let mut raw=[0u8;8];
    if !r.token.read(address,&mut raw) { return Err(EFAULT) }
    Ok(Some(u64::from_le_bytes(raw)))
}

// Tells the supervisor of the mask, then looks for signals it lets through.
// The supervisor publishes a signal before it looks for masks, so one of the
// two sees the other. A process's signals may be for another thread or
// blocked there, so the supervisor decides.
fn put_mask(r:&Request,mask:u64) {
    // There are as many slots as threads.
    let Some(slot)=crate::handoff::wait_mask(GRANT,r.tid).or_else(||crate::handoff::wait_mask(GRANT,0)) else { return };
    slot[1].store(mask,Relaxed);
    slot[0].store(r.tid as u64,Release);
    fence(SeqCst);
    if pending_signals(r.group)&!mask!=0 { crate::abi::post([0,crate::handoff::NOTE_WAIT_MASK,r.tid,0]); }
}

fn drop_mask(c:&Call) {
    if !matches!(c.number,22|441|72|73) { return }
    if let Some(slot)=crate::handoff::wait_mask(GRANT,c.tid) { slot[0].store(0,Release); }
}

fn pid_alive(group:usize)->bool {
    if group==0 { return false }
    let table=unsafe { core::slice::from_raw_parts((GRANT+crate::handoff::SIGNALS) as *const crate::handoff::SignalMask,crate::handoff::MAX_SIGNALS) };
    for entry in table {
        if unsafe { core::ptr::read_volatile(&entry[0]) } as usize == group { return true }
    }
    false
}

// What /proc/<pid>/fd shows for a pipe, a socket or an epoll instance.
fn label(ino:i64,out:&mut [u8;40])->&[u8] {
    let head:&[u8]=match decode(ino).0 {
        PIPE=>b"pipe:[",
        SOCKET|INET|NETLINK=>b"socket:[",
        SERVICE=>return b"anon_inode:[service]",
        EVENT=>return b"anon_inode:[eventfd]",
        TIMER_FD=>return b"anon_inode:[timerfd]",
        SIGNAL_FD=>return b"anon_inode:[signalfd]",
        PID_FD=>return b"anon_inode:[pidfd]",
        PROGRAM=>return b"anon_inode:bpf-prog",
        _=>return b"anon_inode:[eventpoll]",
    };
    out[..head.len()].copy_from_slice(head);
    let (mut v,mut digits)=(inode(ino),[0u8;20]);
    let mut k=20;
    while v>0 { k-=1; digits[k]=b'0'+(v%10) as u8; v/=10; }
    let n=head.len()+20-k;
    out[head.len()..n].copy_from_slice(&digits[k..]);
    out[n]=b']';
    &out[..n+1]
}

fn hz()->u64 {
    let f:u64;
    unsafe { asm!("mrs {}, cntfrq_el0",out(reg) f,options(nomem,nostack)); }
    f
}

// A relative timeout in nanoseconds as a deadline; negative means none.
pub(super) fn deadline(ns:i128)->usize {
    if ns<0 { return usize::MAX }
    if ns==0 { return 0 }
    let ticks=(ns as u128*hz() as u128).div_ceil(1_000_000_000);
    usize::try_from(ticks).ok().and_then(|t|(counter() as usize).checked_add(t.max(1))).unwrap_or(usize::MAX)
}

fn timespec(token:Token,address:usize)->Result<i128,i64> {
    if address==0 { return Ok(-1) }
    let mut raw=[0u8;16];
    if !token.read(address,&mut raw) { return Err(EFAULT) }
    let (s,n)=(word(&raw,0),word(&raw,1));
    if s<0 || !(0..1_000_000_000).contains(&n) { return Err(EINVAL) }
    Ok(s as i128*1_000_000_000+n as i128)
}

// Up to IOVS (address, length) pieces: a plain buffer, or an iovec array.
pub(super) struct Iovs { list:[(usize,usize);IOVS], n:usize, pub total:usize }

impl Iovs {
    pub(super) fn one(address:usize,len:usize)->Iovs {
        let mut v=Iovs{list:[(0,0);IOVS],n:1,total:len};
        v.list[0]=(address,len);
        v
    }

    // The buffers of a read, write, readv or writev.
    pub(super) fn of(c:&Call)->Result<Iovs,i64> {
        let [_,address,len,..]=c.args;
        if c.number>=65 { Iovs::read(c.token,address,len) } else { Ok(Iovs::one(address,len)) }
    }

    // A message header's buffers, and its seven words.
    pub(super) fn message(token:Token,address:usize)->Result<(Iovs,[u8;56]),i64> {
        let mut h=[0u8;56];
        if !token.read(address,&mut h) { return Err(EFAULT) }
        Ok((Iovs::read(token,word(&h,2) as usize,word(&h,3) as usize)?,h))
    }

    // Copies bytes into the pieces, from `at` bytes into them on.
    pub(super) fn scatter(&self,token:Token,at:usize,bytes:&[u8])->Result<(),i64> {
        self.walk(at,bytes.len(),|address,k,n|token.write(address,&bytes[k..k+n])).map(|_|())
    }

    // Fills `out` from `at` bytes into the pieces on: how much there was.
    pub(super) fn gather(&self,token:Token,at:usize,out:&mut [u8])->Result<usize,i64> {
        self.walk(at,out.len(),|address,k,n|copy(token,address,&mut out[k..k+n],false).is_ok())
    }

    fn walk(&self,mut at:usize,len:usize,mut each:impl FnMut(usize,usize,usize)->bool)->Result<usize,i64> {
        let mut done=0;
        for &(address,size) in &self.list[..self.n] {
            if at>=size { at-=size; continue }
            let n=(size-at).min(len-done);
            if n>0 && !each(address.wrapping_add(at),done,n) { return Err(EFAULT) }
            done+=n;
            at=0;
        }
        Ok(done)
    }

    fn read(token:Token,address:usize,count:usize)->Result<Iovs,i64> {
        if count>1024 { return Err(EINVAL) }
        let mut v=Iovs{list:[(0,0);IOVS],n:count.min(IOVS),total:0};
        let mut raw=[0u8;IOVS*16];
        if v.n>0 && !token.read(address,&mut raw[..v.n*16]) { return Err(EFAULT) }
        for k in 0..v.n {
            let (a,l)=(word(&raw,2*k) as usize,word(&raw,2*k+1) as usize);
            if (l as isize)<0 { return Err(EINVAL) }
            v.list[k]=(a,l);
            v.total=v.total.saturating_add(l);
        }
        Ok(v)
    }
}

// Runner's second window page: rows/columns, available bytes (-1
// for EOF), then up to 4096 bytes. Zero dimensions disable input.
const CONSOLE:usize=0xa000_0000; // runner/FileServer.swift, standalone only
fn available()->&'static AtomicUsize {
    unsafe { &*((CONSOLE+8) as *const AtomicUsize) }
}

pub(super) fn terminal()->usize {
    unsafe { (*(CONSOLE as *const AtomicU32)).load(Ordering::Acquire) as usize }
}

impl Vfs {
    pub(super) fn has_tty(&self,t:usize)->bool {
        terminal()!=0 && self.ipc.foreground>>32==self.tables[t].job>>32
    }

    pub(super) fn background(&self,t:usize,write:bool)->bool {
        let job=self.tables[t].job;
        let fg=self.ipc.foreground;
        fg!=0 && job>>32==fg>>32 && job!=fg && (!write || self.ipc.tostop)
    }

    pub(super) fn console_changed(&mut self) {
        self.ipc.changed=true;
        self.ipc_wake();
    }

    // Only the initial dispatcher can pump the runner mailbox. Hand
    // processed input back in bounded chunks, one canonical line or
    // one raw batch at a time. A zero-length chunk is a single VEOF.
    pub(super) fn console_control(&mut self,r:&Request)->Reply {
        let [op,_,addr,len,..]=r.args;
        if r.group!=self.init_group { return Err(EPERM) }
        if op==0 { return Ok(terminal() as i64) }
        if terminal()==0 { return Err(ENOTTY) }
        match op {
            1=>{
                let n=available().load(Ordering::Acquire);
                if n==usize::MAX { return Ok(4097) }
                if n==0 { return Ok(0) }
                if n>4096 || len<n { return Err(EINVAL) }
                if !r.token.write(addr,area(CONSOLE+16,n)) { return Err(EFAULT) }
                available().store(0,Ordering::Release);
                Ok(n as i64)
            }
            4=>{
                self.ipc.foreground=addr;
                self.ipc.tostop=len!=0;
                self.console_changed();
                Ok(0)
            }
            2|3=>{
                if self.ipc.input_ready { return Err(EAGAIN) }
                if len>4096 { return Err(EINVAL) }
                if len!=0 && !r.token.read(addr,&mut self.ipc.input[..len]) { return Err(EFAULT) }
                self.ipc.input_end=len;
                self.ipc.input_at=0;
                self.ipc.input_ready=true;
                self.ipc.hangup=op==3;
                self.ipc.changed=true;
                self.ipc_wake();
                Ok(0)
            }
            _=>Err(EINVAL),
        }
    }

    fn console_read(&mut self,c:&Call)->Reply {
        let [_,addr,len,..]=c.args;
        if len==0 { return Ok(0) }
        if self.background(c.t,false) { return Err(BACKGROUND_IO) }
        let buffers=if c.number==65 { Iovs::read(c.token,addr,len)? } else { Iovs::one(addr,len) };
        if buffers.total==0 { return Ok(0) }
        if !self.ipc.input_ready { return Err(BLOCK) }
        let start=self.ipc.input_at;
        for &(address,size) in &buffers.list[..buffers.n] {
            let at=self.ipc.input_at;
            let n=size.min(self.ipc.input_end-at);
            if n==0 { continue }
            if !c.token.write(address,&self.ipc.input[at..at+n]) {
                if at==start { return Err(EFAULT) }
                break
            }
            self.ipc.input_at+=n;
            if self.ipc.input_at==self.ipc.input_end { break }
        }
        let n=self.ipc.input_at-start;
        if self.ipc.input_at==self.ipc.input_end { self.ipc.input_ready=self.ipc.hangup; }
        Ok(n as i64)
    }

    pub(super) fn channel(&mut self,message:bool)->Result<usize,i64> {
        let c=self.ipc.channels.iter().position(|ch|!ch.used).ok_or(ENFILE)?;
        let generation=self.ipc.channels[c].generation.wrapping_add(1);
        self.ipc.channels[c]=Channel{used:true,message,readers:0,writers:0,ends:0,start:0,len:0,generation,taken:0,notes:0,mode:0o600,uid:0,gid:0,node:None,hup:true,parts:[0;PARTS]};
        Ok(c)
    }

    pub(super) fn touch(&mut self,c:usize) {
        let ch=&mut self.ipc.channels[c];
        ch.generation=ch.generation.wrapping_add(1);
        self.ipc.changed=true;
        let ch=&self.ipc.channels[c];
        if ch.readers==0 && ch.writers==0 && ch.ends==0 {
            self.discard(c);
            self.ipc.channels[c].used=false;
        }
    }

    // Throws away what channel c holds.
    pub(super) fn discard(&mut self,c:usize) {
        self.ipc.channels[c].len=0;
        self.ipc.trim(c);
        self.drop_notes(c);
    }

    // A new descriptor for an end or an instance; it counts as a reader
    // and writer of its channels from here on.
    pub(super) fn install(&mut self,t:usize,ino:i64,flags:usize,cloexec:bool,name:&[u8])->Reply {
        self.install_routed((0,0),t,ino,flags,cloexec,name)
    }

    pub(super) fn install_routed(&mut self,route:(usize,usize),t:usize,ino:i64,flags:usize,cloexec:bool,name:&[u8])->Reply {
        let fd=self.tables[t].free(0)?;
        let i=self.describe(Description{route,backend:Backend::Ipc,ino,handle:-1,flags,refs:1,..EMPTY})?;
        // VFS inode numbers do not disclose the provider's internal keys.
        let ino=if route.0!=0 {
            let id=encode(decode(ino).0,Some(i),None);
            self.files[i].ino=id;
            id
        } else { ino };
        self.tables[t].slots[fd]=i as u16|if cloexec {CLOEXEC} else {0};
        self.publish_route(t,fd,true);
        let mut own=[0;40];
        store(fd_path(i),if name.is_empty() {label(ino,&mut own)} else {name});
        let (kind,rx,tx)=decode(ino);
        if kind==PIPE {
            if let Some(c)=rx { self.ipc.channels[c].readers+=1; }
            if let Some(c)=tx { self.ipc.channels[c].writers+=1; }
        }
        if let Some(n)=rx.filter(|_|matches!(kind,PTM|PTS)) { self.retain_pty(kind,n); }
        Ok(fd as i64)
    }

    // The last reference to description i went away.
    pub(super) fn ipc_release(&mut self,i:usize) {
        let f=self.files[i];
        let (kind,rx,tx)=decode(f.ino);
        if kind==EPOLL {
            if let Some(e)=rx { self.ipc.epolls[e].used=false; }
        } else if matches!(kind,PTM|PTS) {
            self.release_pty(kind,rx.unwrap());
        } else if kind==TIMER_FD {
            self.ipc.timers[rx.unwrap()]=timer::NO_TIMER;
        } else if matches!(kind,INET|SERVICE) {
            #[cfg(feature = "internet")]
            self.inet_release(rx.unwrap());
            #[cfg(not(feature="internet"))] {
                if kind == INET { self.origins.closed(i); }
                bridge::close(f.route);
            }
        } else if kind==SOCKET {
            self.unix_release(rx.unwrap());
        } else if kind==NETLINK {
            self.netlink_release(rx.unwrap());
        } else if kind==PIPE {
            if let Some(c)=rx { self.ipc.channels[c].readers-=1; self.touch(c); }
            if let Some(c)=tx { self.ipc.channels[c].writers-=1; self.touch(c); }
        }
        self.drop_interests(i);
    }

    // Every epoll instance forgets description i, which is gone.
    pub(super) fn drop_interests(&mut self,i:usize) {
        for e in 0..EPOLLS {
            let ep=&mut self.ipc.epolls[e];
            let mut kept=0;
            for k in 0..ep.n { if ep.list[k].file as usize!=i { ep.list[kept]=ep.list[k]; kept+=1; } }
            ep.n=kept;
        }
        self.ipc.changed=true;
    }

    fn ipc_index(&self,t:usize,fd:usize)->Option<usize> {
        let i=self.tables[t].index(fd).ok()?;
        (self.files[i].backend==Backend::Ipc).then_some(i)
    }

    pub(super) fn may_receive(&self,t:usize,file:usize)->bool {
        let f=&self.files[file];
        // A netlink port belongs to its original dispatcher. Never let
        // another manager give that port's local network ID a new meaning.
        if f.backend==Backend::Ipc && decode(f.ino).0==NETLINK {
            return f.handle==self.tables[t].net.scope() as i64
        }
        let (owner,key)=f.route;
        if key==0 {return true}
        let (active,_,ready)=abi::binding(self.tables[t].group,crate::routes::DESCRIPTORS);
        ready && active==owner
    }

    // Route metadata belongs to the description. Duplicating, passing and
    // closing an fd all publish the same opaque key, regardless of its type.
    pub(super) fn publish_route(&self,t:usize,fd:usize,present:bool) {
        const _: () = assert!(FDS <= crate::limits::native::ROUTE_KEYS);
        if !self.alone {return}
        let Ok(file)=self.tables[t].index(fd) else {return};
        let (_,key)=self.files[file].route;
        if key!=0 {
            crate::abi::set_member(self.tables[t].group,crate::routes::DESCRIPTORS,fd,if present {key}else{0});
        }
    }

    pub(super) fn socket_index(&self,t:usize,fd:usize,family:i64)->Option<usize> {
        let (kind,s,_)=decode(self.files[self.ipc_index(t,fd)?].ino);
        s.filter(|_|kind==family)
    }

    // Calls this module answers when the VFS runs alone; None passes the
    // call on to the usual routes.
    pub(super) fn ipc_route(&mut self,t:usize,r:&Request)->Result<Option<Step>,i64> {
        let [a,b,..]=r.args;
        let n=r.number;
        let on_ipc=self.ipc_index(t,a).is_some();
        let on_inet=self.socket_index(t,a,INET);
        let on_unix=self.socket_index(t,a,SOCKET);
        let fd_call=match n {
            25=>matches!(b,1031|1032),
            7|10|13|16|29|32|44|46|47|50|52|55|61..=70|80|82|83|200..=212|223|242|243|267|269=>true,
            _=>false,
        };
        let timeout=match n {
            72=>timespec(r.token,r.args[4])?,
            73=>timespec(r.token,r.args[2])?,
            22=>{ let ms=r.args[3] as i32 as i128; if ms<0 { -1 } else { ms*1_000_000 } }
            441=>timespec(r.token,r.args[3])?,
            _=>-1,
        };
        let timeout=match (on_inet,self.ipc_index(t,a)) {
            #[cfg(feature = "internet")]
            (Some(s),_) if fd_call=>self.inet_timeout(s,n),
            _ if fd_call && on_unix.is_some()=>self.unix_timeout(on_unix.unwrap(),n),
            (None,Some(i)) if matches!(n,63|65)=>self.pty_timeout(i),
            _=>timeout,
        };
        let mask=wait_mask(r)?;
        let mut call=Call{token:r.token,t,tid:r.tid,number:n,args:r.args,deadline:deadline(timeout),wake:0,done:0};
        self.ipc.progress=0;
        if matches!(n,64|66|206|211) && self.socket_index(t,a,NETLINK).is_some() {
            return self.netlink_send(t,r,self.ipc_index(t,a).unwrap()).map(Some)
        }
        // The VFS description holds the network captured by the socket.
        // An interface operation after setns still refers to that network.
        if n==29 && b==0x5421 && on_inet.is_some() {
            return self.set_nonblock(self.ipc_index(t,a).ok_or(EBADF)?,r.token,r.args[2]).map(|v|Some(Step::Reply(v)))
        }
        if n==29 && b>>8==0x89 && self.tables[t].dispatcher!=0 {
            let net=on_inet.map(|i| self.tables[t].net.with_id(self.files[i].handle as u32))
                .or_else(||on_unix.map(unix::net_at));
            if let Some(net)=net {
                if net.scope()!=self.tables[t].net.scope() { return Err(EPERM) }
                return self.interface_ioctl(r,self.ipc_index(t,a).unwrap(),net.id()).map(Some)
            }
        }
        let mut result=match n {
            63|65 if self.tables[t].index(a)==Ok(1) && terminal()!=0 && self.tables[t].dispatcher!=0=>self.console_read(&call),
            59=>self.pipe(t,r.token,a,b),
            116=>self.syslog(&call),
            198 if a==1=>self.unix_socket(t,r,self.network(t,r.tid)),
            198 if a==16 && self.tables[t].dispatcher!=0=>self.netlink_socket(t,r,self.network(t,r.tid)),
            198=>return if matches!(a,2|10) { Err(-97) } else { Ok(None) }, // EAFNOSUPPORT
            199=>self.socketpair(t,r,self.network(t,r.tid)),
            200 if on_unix.is_some()=>self.unix_bind(t,r,on_unix.unwrap()),
            19=>self.eventfd(t,a,b),
            20=>self.epoll_create(t,a),
            74=>self.signalfd(t,r),
            434=>self.pidfd_open(t,a,b),
            424=>return self.pidfd_send_signal(t,r),
            438=>self.pidfd_getfd(t,a,b,r.args[2]),
            85=>self.timerfd(t,a,b),
            86|87=>{
                let k=self.socket_index(t,a,TIMER_FD).ok_or(if self.tables[t].index(a).is_ok() {EINVAL} else {EBADF})?;
                if n==86 {self.timer_settime(k,r)} else {self.timer_gettime(k,r)}
            }
            280=>self.bpf(t,r),
            21 if on_ipc=>self.epoll_ctl(t,r),
            22|441|72|73=>self.attempt(&call),
            222 if r.args[3]&0x20==0 && self.ipc_index(t,r.args[4]).is_some()=>Err(ENODEV),
            _ if fd_call && on_ipc=>self.attempt(&call),
            _=>return Ok(None),
        };
        // The other calls that wake have progress of their own, and may make
        // room for this one, which is not among the waiting ones yet.
        call.done=self.ipc.progress;
        while self.ipc.changed {
            self.ipc_wake();
            if result==Err(BLOCK) {
                self.ipc.progress=call.done;
                result=self.attempt(&call);
                call.done=self.ipc.progress;
            }
        }
        // A signal that only the call's own mask lets through ends even a
        // call that does not wait: it gets a moment for the supervisor to act.
        if let Some(mask)=mask && result==Ok(0) && call.deadline==0 && pending_signals(r.group)&!mask!=0 {
            call.deadline=deadline(MASKED_POLL_NS);
            result=Err(BLOCK);
        }
        match result {
            Err(BLOCK)=>{
                if self.ipc.npending==PENDING { return Err(ENOMEM) }
                if let Some(mask)=mask { put_mask(r,mask); }
                call.wake=self.wake_at(call.deadline);
                self.ipc.pending[self.ipc.npending]=call;
                self.ipc.npending+=1;
                Ok(Some(Step::Until(call.wake)))
            }
            Err(BACKGROUND_IO)=>Ok(Some(Step::Snapshot(self.background_word(&call)))),
            Err(SIGNAL_READ)=>Ok(Some(Step::Snapshot(self.signalfd_handoff(t,r.tid,self.ipc_index(t,a).ok_or(EBADF)?)?))),
            Ok(v)=>Ok(Some(Step::Reply(v))),
            Err(e)=>Err(e),
        }
    }

    // A waiting call's timer or check. A check means the supervisor has a
    // signal for the thread: the call goes to it as interrupted, and it
    // restarts the call or ends it with -EINTR as the signal's action says.
    // Reads and writes restart under SA_RESTART; waits for readiness never.
    pub(super) fn ipc_event(&mut self,r:&Request)->Option<Message> {
        let k=self.ipc.pending[..self.ipc.npending].iter().position(|w|w.token==r.token)?;
        let w=self.ipc.pending[k];
        self.ipc.pending.copy_within(k+1..self.ipc.npending,k);
        self.ipc.npending-=1;
        if r.event&TIMER==0 {
            // An open gives its end up, and starts over if it restarts.
            if w.number==56 { let _=self.close(w.t,w.args[0]); self.ipc_settle(); }
            // Bytes that went out stay written, so the call ends with them.
            if w.done>0 { return Some(r.token.reply_and_receive(w.done,&[[CHECK_IN,0,0,0]])) }
            let kind=if matches!(w.number,22|441|72|73) {INTERRUPTED_NOHAND} else {INTERRUPTED_SYS};
            return Some(r.token.forward_with(kind))
        }
        self.ipc.progress=w.done;
        drop_mask(&w);
        // It may be a timer that went off and not the call's time that is up.
        let early=w.deadline!=0 && (counter() as usize)<w.deadline;
        let tried=self.attempt(&Call{deadline:if early {w.deadline} else {0},..w});
        if early && tried==Err(BLOCK) {
            let wake=self.wake_at(w.deadline);
            self.ipc.pending[self.ipc.npending]=Call{wake,done:self.ipc.progress,..w};
            self.ipc.npending+=1;
            if let Ok(Some(mask))=wait_mask(r) { put_mask(r,mask); }
            return Some(r.token.wait_and_receive(mask(wake),wake))
        }
        let result=match tried {
            Ok(v)=>v,
            // What a write or MSG_WAITALL managed, or that time ran out.
            #[cfg(feature = "internet")]
            Err(BLOCK) if !matches!(w.number,22|441|72|73) && self.socket_index(w.t,w.args[0],INET).is_some()=>
                if self.ipc.progress>0 { self.ipc.progress as i64 } else { Vfs::inet_timed_out(w.number) },
            Err(BLOCK) if !matches!(w.number,22|441|72|73) && self.socket_index(w.t,w.args[0],SOCKET).is_some()=>
                if self.ipc.progress>0 { self.ipc.progress as i64 } else { EAGAIN },
            Err(BLOCK)=>0,
            Err(e)=>e,
        };
        if self.tables[w.t].dispatcher!=0 && result>=0 {
            return Some(r.token.forward_with(READY | result as usize))
        }
        Some(r.token.reply_and_receive(result as usize,sigpipe(w.number,&w.args,w.tid,result)))
    }

    // Has the supervisor send calls that wait past the next timer back.
    pub(super) fn recheck(&mut self) {
        let next=self.wake_at(usize::MAX);
        for w in &self.ipc.pending[..self.ipc.npending] {
            if w.wake>next { crate::abi::post([0,crate::handoff::NOTE_RETRY,w.tid,0]); }
        }
    }

    pub(super) fn ipc_revoke(&mut self) {
        let mut kept=0;
        for k in 0..self.ipc.npending {
            if self.ipc.pending[k].token.live() { self.ipc.pending[kept]=self.ipc.pending[k]; kept+=1; }
            else { drop_mask(&self.ipc.pending[k]); }
        }
        self.ipc.npending=kept;
    }

    // A conservative subscription covers all pending descriptor waits,
    // including nested epoll. A subsequent change rechecks the list.
    pub(super) fn polling(&self) -> bool {
        self.ipc.pending[..self.ipc.npending].iter()
            .any(|c|matches!(c.number, 22|72|73|441))
    }

    // Something a call may wait for changed outside this module.
    pub(super) fn ipc_touch(&mut self) { self.ipc.changed=true; }

    // Wakes waiting calls that a change outside a call allows to finish.
    pub(super) fn ipc_settle(&mut self) {
        if self.ipc.changed { self.ipc_wake(); }
    }

    // Tries every waiting call again until none can finish.
    fn ipc_wake(&mut self) {
        while self.ipc.changed {
            self.ipc.changed=false;
            let mut k=0;
            while k<self.ipc.npending {
                let w=self.ipc.pending[k];
                self.ipc.progress=w.done;
                match self.attempt(&w) {
                    Err(BLOCK)=>{ self.ipc.pending[k].done=self.ipc.progress; k+=1; }
                    result=>{
                        self.ipc.pending.copy_within(k+1..self.ipc.npending,k);
                        self.ipc.npending-=1;
                        drop_mask(&w);
                        let result=match result { Ok(v)=>v, Err(e)=>e };
                        if result==BACKGROUND_IO {
                            w.token.forward(crate::handoff::SNAPSHOT | self.background_word(&w));
                        } else if result==SIGNAL_READ {
                            let h=self.ipc_index(w.t,w.args[0]).ok_or(EBADF)
                                .and_then(|i|self.signalfd_handoff(w.t,w.tid,i));
                            match h {
                                Ok(v)=>w.token.forward(crate::handoff::SNAPSHOT | v),
                                Err(e)=>{ w.token.reply(e as usize,&[]); }
                            }
                        } else if self.tables[w.t].dispatcher!=0 && result>=0 {
                            // A different request is in progress. Forward
                            // the completed wait without receiving over it.
                            w.token.forward(READY | result as usize);
                        } else {
                            w.token.reply(result as usize,sigpipe(w.number,&w.args,w.tid,result));
                        }
                    }
                }
            }
        }
    }

    // A call that this module's helpers take apart but never wait for. The
    // positional ones have their buffers where the plain ones do.
    pub(super) fn plain_call(&self,t:usize,r:&Request)->Call {
        let number=if matches!(r.number,67|68) {r.number-4} else {r.number};
        Call{token:r.token,t,tid:r.tid,number,args:r.args,deadline:0,wake:0,done:0}
    }

    // The handoff word that asks the supervisor about job control.
    fn background_word(&self,c:&Call)->usize {
        crate::handoff::BACKGROUND | if self.ipc_index(c.t,c.args[0]).is_some() {crate::handoff::PTY} else {0}
    }

    pub(super) fn open_log(&mut self,t:usize,flags:usize)->Reply {
        let fd=self.install(t,encode(KMSG,None,None),flags&!O_CLOEXEC,flags&O_CLOEXEC!=0,b"/dev/kmsg")?;
        let i=self.tables[t].index(fd as usize)?;
        self.files[i].cursor=0;
        Ok(fd)
    }

    fn pipe(&mut self,t:usize,token:Token,address:usize,flags:usize)->Reply {
        if flags&!(O_NONBLOCK|O_CLOEXEC|O_DIRECT)!=0 { return Err(EINVAL) }
        let c=self.channel(flags&O_DIRECT!=0)?;
        let (uid,gid)=self.tables[t].creds.fs;
        let ch=&mut self.ipc.channels[c];
        (ch.uid,ch.gid)=(uid,gid);
        let nonblock=flags&O_NONBLOCK;
        let ends=[(encode(PIPE,Some(c),None),nonblock),(encode(PIPE,None,Some(c)),1|nonblock)];
        let made=self.pair(t,token,address,ends,flags&O_CLOEXEC!=0);
        if made.is_err() { self.ipc.channels[c].used=false; }
        made
    }

    // chmod and chown of a pipe. Nothing keeps those of the other kinds, which
    // take them as Linux's do.
    fn ipc_own(&mut self,t:usize,f:Description,mode:Option<usize>,uid:usize,gid:usize)->Reply {
        let (kind,rx,tx)=decode(f.ino);
        let creds=self.tables[t].creds;
        let (me,group)=creds.fs;
        let (uid,gid)=(uid as u32,gid as u32);
        let Some(c)=rx.or(tx).filter(|_|kind==PIPE) else { return if me==0 {Ok(0)} else {Err(EPERM)} };
        if let Some((fs,ino))=self.ipc.channels[c].node {
            if me!=0 { return Err(EPERM) }
            if let Some(mode)=mode { return self.call(fs,ATTR,ino,0,mode as i64&0o7777,0) }
            return self.call(fs,ATTR,ino,1,uid as i64,gid as i64)
        }
        let ch=&mut self.ipc.channels[c];
        if me!=0 && (me!=ch.uid || uid!=u32::MAX && uid!=me
            || gid!=u32::MAX && gid!=ch.gid && !creds.member(group,gid)) { return Err(EPERM) }
        if let Some(mode)=mode { ch.mode=mode as u16&0o7777; }
        if uid!=u32::MAX { ch.uid=uid; }
        if gid!=u32::MAX { ch.gid=gid; }
        Ok(0)
    }

    // The calls that name a descriptor by path, or with AT_EMPTY_PATH.
    pub(super) fn ipc_own_at(&mut self,t:usize,f:Description,r:&Request)->Reply {
        let [_,_,c,d,..]=r.args;
        if matches!(decode(f.ino).0,PTM|PTS) { return Err(EINVAL) }
        if r.number==54 { self.ipc_own(t,f,None,c,d) } else { self.ipc_own(t,f,Some(c),usize::MAX,usize::MAX) }
    }

    // Opens a named pipe: one channel per inode, as long as any end of it is
    // open. Opening one end waits for the other, unless it may not wait.
    // The descriptor is there from the start, so the other side sees it.
    pub(super) fn open_fifo(&mut self,t:usize,r:&Request,fs:Backend,ino:i64,name:&[u8])->Result<Step,i64> {
        let flags=r.args[2];
        if flags&0o200000!=0 { return Err(ENOTDIR) }
        if flags&0o300==0o300 { return Err(EEXIST) }
        let (read,write)=(flags&3!=1,flags&3!=0);
        let found=self.ipc.channels.iter().position(|c|c.used && c.node==Some((fs,ino)));
        let readers=found.map_or(0,|c|self.ipc.channels[c].readers);
        if write && !read && flags&O_NONBLOCK!=0 && readers==0 { return Err(ENXIO) }
        let c=match found { Some(c)=>c, None=>{
            let c=self.channel(false)?;
            (self.ipc.channels[c].node,self.ipc.channels[c].hup)=(Some((fs,ino)),false);
            c
        }};
        let end=encode(PIPE,Some(c).filter(|_|read),Some(c).filter(|_|write));
        let made=self.install(t,end,flags&(3|O_NONBLOCK),flags&O_CLOEXEC!=0,name);
        self.touch(c); // It goes again if no end could be opened.
        let fd=made?;
        if write { self.ipc.channels[c].hup=true; }
        let mut call=Call{token:r.token,t,tid:r.tid,number:56,args:[fd as usize,0,0,0,0,0],deadline:usize::MAX,wake:0,done:0};
        if flags&O_NONBLOCK!=0 || self.fifo_met(&call).is_ok() { return Ok(Step::Reply(fd)) }
        if self.ipc.npending==PENDING { let _=self.close(t,fd as usize); return Err(ENOMEM) }
        call.wake=self.wake_at(call.deadline);
        self.ipc.pending[self.ipc.npending]=call;
        self.ipc.npending+=1;
        Ok(Step::Until(call.wake))
    }

    // Whether the other end of a named pipe being opened is there too.
    fn fifo_met(&self,c:&Call)->Reply {
        let i=self.ipc_index(c.t,c.args[0]).ok_or(EBADF)?;
        let (_,rx,tx)=decode(self.files[i].ino);
        let met=match (rx,tx) {
            (Some(ch),None)=>self.ipc.channels[ch].writers>0,
            (None,Some(ch))=>self.ipc.channels[ch].readers>0,
            _=>true,
        };
        if met { Ok(c.args[0] as i64) } else { Err(BLOCK) }
    }

    fn eventfd(&mut self,t:usize,count:usize,flags:usize)->Reply {
        if flags&!(1|O_NONBLOCK|O_CLOEXEC)!=0 { return Err(EINVAL) }
        let ino=encode(EVENT,None,None)|if flags&1!=0 {SEMAPHORE} else {0};
        let fd=self.install(t,ino,2|flags&O_NONBLOCK,flags&O_CLOEXEC!=0,b"")?;
        let i=self.tables[t].index(fd as usize)?;
        self.files[i].cursor=count as u32 as usize;
        Ok(fd)
    }

    fn event_fd(&mut self,c:&Call,i:usize)->Reply {
        let f=self.files[i];
        let wait=if f.flags&O_NONBLOCK!=0 {EAGAIN} else {BLOCK};
        let count=match c.number {
            63|65=>{
                let iovs=Iovs::of(c)?;
                if iovs.total<8 { return Err(EINVAL) }
                if f.cursor==0 { return Err(wait) }
                let n=if f.ino&SEMAPHORE!=0 {1} else {f.cursor};
                iovs.scatter(c.token,0,&n.to_le_bytes())?;
                f.cursor-n
            }
            64|66=>{
                let iovs=Iovs::of(c)?;
                if iovs.total<8 { return Err(EINVAL) }
                let mut raw=[0u8;8];
                iovs.gather(c.token,0,&mut raw)?;
                let n=usize::from_le_bytes(raw);
                if n==usize::MAX { return Err(EINVAL) }
                // The count stops one short of the largest word.
                f.cursor.checked_add(n).filter(|&v|v!=usize::MAX).ok_or(wait)?
            }
            62|67..=70|223=>return Err(ESPIPE),
            29 if c.args[1]==0x5421=>return self.set_nonblock(i,c.token,c.args[2]),
            29=>return Err(ENOTTY),
            50|61=>return Err(ENOTDIR),
            _=>return Err(EINVAL),
        };
        self.files[i].cursor=count;
        self.files[i].parent=f.parent.wrapping_add(1);
        self.ipc.changed=true;
        Ok(8)
    }

    fn signalfd(&mut self,t:usize,r:&Request)->Reply {
        let [fd,addr,size,flags,..]=r.args;
        if size!=8 || flags&!(O_NONBLOCK|O_CLOEXEC)!=0 { return Err(EINVAL) }
        let mut raw=[0u8;8];
        copy(r.token,addr,&mut raw,false)?;
        // SIGKILL (9) and SIGSTOP (19) cannot be caught by signalfd.
        let mask=u64::from_le_bytes(raw) & !((1u64<<8)|(1u64<<18));
        if fd as i32 == -1 {
            let new=self.install(t,encode(SIGNAL_FD,None,None),flags&O_NONBLOCK,flags&O_CLOEXEC!=0,b"")?;
            let i=self.tables[t].index(new as usize)?;
            self.files[i].cursor=mask as usize;
            self.files[i].parent=self.tables[t].group as i64;
            return Ok(new)
        }
        let i=self.tables[t].index(fd)?;
        if self.files[i].backend!=Backend::Ipc || decode(self.files[i].ino).0!=SIGNAL_FD { return Err(EINVAL) }
        self.files[i].cursor=mask as usize;
        self.files[i].flags=(self.files[i].flags&!O_NONBLOCK)|(flags&O_NONBLOCK);
        if flags&O_CLOEXEC!=0 { self.tables[t].slots[fd]|=CLOEXEC; }
        else { self.tables[t].slots[fd]&=!CLOEXEC; }
        self.ipc.changed=true;
        Ok(fd as i64)
    }

    fn signalfd_fd(&mut self,c:&Call,i:usize)->Reply {
        let f=self.files[i];
        match c.number {
            63=>{
                if c.args[2]<128 { return Err(EINVAL) }
                if pending_signals(self.tables[c.t].group) & (f.cursor as u64) != 0 { return Err(SIGNAL_READ) }
                Err(if f.flags&O_NONBLOCK!=0 {EAGAIN} else {BLOCK})
            }
            62|67..=70|223=>Err(ESPIPE),
            29 if c.args[1]==0x5421=>self.set_nonblock(i,c.token,c.args[2]),
            29=>Err(ENOTTY),
            50|61=>Err(ENOTDIR),
            _=>Err(EINVAL),
        }
    }

    fn signalfd_handoff(&mut self,t:usize,tid:usize,i:usize)->Result<usize,i64> {
        let s=self.slot(tid,self.tables[t].group).ok_or(EAGAIN)?;
        head(s)[16]=self.files[i].cursor as i64;
        Ok(crate::handoff::SIGNALFD | (s&4095))
    }

    pub(super) fn pidfd_for(&mut self,t:usize,gid:usize)->Reply {
        let fd=self.install(t,encode(PID_FD,None,None),0,true,b"")?;
        let i=self.tables[t].index(fd as usize)?;
        self.files[i].cursor=gid;
        Ok(fd)
    }

    fn pidfd_open(&mut self,t:usize,pid:usize,flags:usize)->Reply {
        if flags&!O_NONBLOCK!=0 || pid==0 || pid>i32::MAX as usize { return Err(EINVAL) }
        let gid=self.pid_from(t,pid as u32) as usize;
        if !pid_alive(gid) { return Err(-3) }
        let fd=self.install(t,encode(PID_FD,None,None),flags&O_NONBLOCK,true,b"")?;
        let i=self.tables[t].index(fd as usize)?;
        self.files[i].cursor=gid;
        Ok(fd)
    }

    fn pidfd_send_signal(&mut self,t:usize,r:&Request)->Result<Option<Step>,i64> {
        let [pidfd,_,_,flags,..]=r.args;
        if flags!=0 { return Err(EINVAL) }
        let i=self.ipc_index(t,pidfd).ok_or(EBADF)?;
        if decode(self.files[i].ino).0!=PID_FD { return Err(EBADF) }
        let gid=self.files[i].cursor;
        if !pid_alive(gid) { return Err(-3) }
        Ok(Some(Step::Snapshot(crate::handoff::PIDFD_SIGNAL | (gid&0xffff_ffff))))
    }

    fn pidfd_getfd(&mut self,t:usize,pidfd:usize,targetfd:usize,flags:usize)->Reply {
        if flags!=0 { return Err(EINVAL) }
        let i=self.ipc_index(t,pidfd).ok_or(EBADF)?;
        if decode(self.files[i].ino).0!=PID_FD { return Err(EBADF) }
        let gid=self.files[i].cursor;
        if !pid_alive(gid) { return Err(-3) }
        let tt=self.tables.iter().position(|tab|tab.group==gid).ok_or(-3)?;
        let me=self.tables[t].creds.fs.0;
        if me!=0 && me!=self.tables[tt].creds.fs.0 { return Err(EPERM) }
        let src_i=self.tables[tt].index(targetfd)?;
        if !self.may_receive(t,src_i) {return Err(EPERM)}
        let fd=self.tables[t].free(0)?;
        if src_i>2 { self.files[src_i].refs+=1; }
        self.tables[t].slots[fd]=src_i as u16|CLOEXEC;
        self.publish_route(t,fd,true);
        Ok(fd as i64)
    }

    fn pidfd_fd(&mut self,c:&Call,i:usize)->Reply {
        match c.number {
            62|67..=70|223=>Err(ESPIPE),
            29 if c.args[1]==0x5421=>self.set_nonblock(i,c.token,c.args[2]),
            29=>Err(ENOTTY),
            50|61=>Err(ENOTDIR),
            _=>Err(EINVAL),
        }
    }

    pub(super) fn signal_wake(&mut self) {
        crate::handoff::flag(GRANT+crate::handoff::SIGNAL_WOKEN,false);
        self.ipc.signal_gen=self.ipc.signal_gen.wrapping_add(1);
        self.ipc.changed=true;
        self.ipc_wake();
    }

    // ioctl FIONBIO on description i.
    pub(super) fn set_nonblock(&mut self,i:usize,token:Token,address:usize)->Reply {
        let mut v=[0u8;4];
        if !token.read(address,&mut v) { return Err(EFAULT) }
        let flags=&mut self.files[i].flags;
        *flags=*flags&!O_NONBLOCK|if u32::from_le_bytes(v)!=0 {O_NONBLOCK} else {0}; self.share_flags(i);
        Ok(0)
    }

    // A path call on a descriptor's /proc/self/fd link. Opening a pipe's
    // gives another end of it, as a shell's <(command) needs.
    pub(super) fn ipc_path(&mut self,t:usize,r:&Request,i:usize)->Result<Step,i64> {
        let f=self.files[i];
        let (kind,rx,tx)=decode(f.ino);
        match r.number {
            56 if kind==PIPE=>{
                let flags=r.args[2];
                if flags&0o200000!=0 { return Err(ENOTDIR) }
                let c=rx.or(tx);
                let (read,write)=(flags&3!=1,flags&3!=0);
                let ino=encode(PIPE,c.filter(|_|read),c.filter(|_|write));
                let fd=self.install(t,ino,flags&(3|O_NONBLOCK),flags&O_CLOEXEC!=0,b"")?;
                self.ipc.changed=true;
                Ok(Step::Reply(fd))
            }
            56=>Err(ENXIO),
            79=>Ok(Step::Reply(self.ipc_stat(f,r.token,r.args[2])?)),
            291=>{ let info=self.ipc_info(f); Ok(Step::Reply(Self::put_statx(&info,r.token,r.args[4])?)) }
            48|439=>Ok(Step::Reply(0)),
            53|54|452=>Ok(Step::Reply(self.ipc_own_at(t,f,r)?)),
            221|281=>Err(EACCES),
            _=>Err(EINVAL),
        }
    }

    pub(super) fn pair(&mut self,t:usize,token:Token,address:usize,ends:[(i64,usize);2],cloexec:bool)->Reply {
        // The caller undoes what stands behind an end that got no descriptor.
        let first=self.install(t,ends[0].0,ends[0].1,cloexec,b"")?;
        let second=self.install(t,ends[1].0,ends[1].1,cloexec,b"").inspect_err(|_|{ let _=self.close(t,first as usize); })?;
        let mut out=[0u8;8];
        out[..4].copy_from_slice(&(first as i32).to_le_bytes());
        out[4..].copy_from_slice(&(second as i32).to_le_bytes());
        if !token.write(address,&out) {
            let _=self.close(t,first as usize);
            let _=self.close(t,second as usize);
            return Err(EFAULT)
        }
        Ok(0)
    }

    fn epoll_create(&mut self,t:usize,flags:usize)->Reply {
        if flags&!O_CLOEXEC!=0 { return Err(EINVAL) }
        let e=self.ipc.epolls.iter().position(|e|!e.used).ok_or(ENFILE)?;
        self.ipc.epolls[e].used=true;
        self.ipc.epolls[e].n=0;
        self.install(t,encode(EPOLL,Some(e),None),2,flags!=0,b"")
    }

    fn epoll_of(&self,t:usize,fd:usize)->Result<usize,i64> {
        let i=self.tables[t].index(fd)?;
        let f=self.files[i];
        match decode(f.ino) { (EPOLL,Some(e),_) if f.backend==Backend::Ipc=>Ok(e), _=>Err(EINVAL) }
    }

    // How many instances deep others hold epoll e (`up`), or it holds them.
    // None past `most`, or where `end` is among them.
    fn epoll_height(&self,e:usize,end:usize,most:usize,up:bool)->Option<usize> {
        let holds=|outer:usize,inner:usize| {
            let ep=&self.ipc.epolls[outer];
            ep.used && ep.list[..ep.n].iter().any(|x|{
                let f=self.files[x.file as usize];
                f.backend==Backend::Ipc && matches!(decode(f.ino),(EPOLL,Some(k),_) if k==inner)
            })
        };
        let mut height=0;
        for other in 0..EPOLLS {
            if !(if up {holds(other,e)} else {holds(e,other)}) { continue }
            if other==end || most==0 { return None }
            height=height.max(1+self.epoll_height(other,end,most-1,up)?);
        }
        Some(height)
    }

    fn epoll_ctl(&mut self,t:usize,r:&Request)->Reply {
        let [epfd,op,fd,event,..]=r.args;
        let e=self.epoll_of(t,epfd)?;
        let i=self.tables[t].index(fd)?;
        if fd==epfd { return Err(EINVAL) }
        let f=self.files[i];
        // Regular files are always ready, so Linux refuses them; procfs/cgroupfs
        // files such as /proc/self/mountinfo and cgroup.events are pollable.
        if i>2 && !matches!(f.backend,Backend::Ipc|Backend::Notify|Backend::Proc) || f.backend==Backend::Ipc && decode(f.ino).0==PROGRAM { return Err(EPERM) }
        if op==1 && f.backend==Backend::Ipc && let (EPOLL,Some(inner),_)=decode(f.ino) {
            if inner==e { return Err(EINVAL) }
            // No loops, and as deep as Linux lets them go.
            let above=self.epoll_height(e,inner,NESTED,true).ok_or(ELOOP)?;
            let below=self.epoll_height(inner,e,NESTED,false).ok_or(ELOOP)?;
            if above+below+1>NESTED { return Err(ELOOP) }
        }
        let mut raw=[0u8;16];
        if op!=2 && !r.token.read(event,&mut raw) { return Err(EFAULT) }
        let events=u32::from_le_bytes(raw[..4].try_into().unwrap());
        let data=word(&raw,1) as u64;
        let seen=!self.generation(i);
        let ep=&mut self.ipc.epolls[e];
        let found=ep.list[..ep.n].iter().position(|x|x.fd==fd as u32 && x.file==i as u16);
        match (op,found) {
            (1,Some(_))=>return Err(EEXIST),
            (1,None)=>{
                if ep.n==INTERESTS { return Err(ENOSPC) }
                ep.list[ep.n]=Interest{fd:fd as u32,file:i as u16,events,data,seen,off:false};
                ep.n+=1;
            }
            (2,Some(k))=>{ ep.list.copy_within(k+1..ep.n,k); ep.n-=1; }
            (3,Some(k))=>ep.list[k]=Interest{fd:fd as u32,file:i as u16,events,data,seen,off:false},
            (2|3,None)=>return Err(ENOENT),
            _=>return Err(EINVAL),
        }
        self.ipc.changed=true;
        Ok(0)
    }

    fn generation(&self,i:usize)->u32 {
        let f=self.files[i];
        if f.backend==Backend::Notify { return self.notifiers[f.ino as usize].generation }
        if f.backend!=Backend::Ipc { return 0 }
        let (kind,rx,tx)=decode(f.ino);
        match kind {
            // It is news for an outer instance when it is for one inside.
            EPOLL=>{
                let ep=&self.ipc.epolls[rx.unwrap()];
                return ep.list[..ep.n].iter().fold(0,|g,x|g.rotate_left(1).wrapping_add(self.generation(x.file as usize)))
            }
            TIMER_FD=>return self.ipc.timers[rx.unwrap()].generation(),
            PROGRAM=>return 0,
            KMSG=>return self.ipc.log.next as u32,
            PTM|PTS=>return self.ipc.ptys[rx.unwrap()].generation,
            #[cfg(feature = "internet")]
            INET=>return self.inet_generation(rx.unwrap()),
            #[cfg(not(feature="internet"))] INET|SERVICE=>return (bridge::ready(f,false)>>32) as u32,
            SOCKET=>return self.unix_generation(rx.unwrap()),
            EVENT=>return f.parent as u32,
            SIGNAL_FD|PID_FD=>return self.ipc.signal_gen,
            _=>(),
        }
        let g=|c:Option<usize>|c.map_or(0,|c|self.ipc.channels[c].generation);
        g(rx).wrapping_add(g(tx).rotate_left(16))
    }

    // What poll would report for descriptor fd, description i.
    fn readiness(&self,fd:usize,i:usize,watch:bool)->u32 {
        let f=self.files[i];
        if i==1 && terminal()!=0 {
            return OUT|WRNORM|if self.ipc.input_ready { IN|RDNORM } else { 0 }
        }
        if i<=2 { return if fd==0 { IN|RDNORM } else { OUT|WRNORM } }
        if f.backend==Backend::Notify { return if self.notifiers[f.ino as usize].len>0 {IN|RDNORM} else {0} }
        if f.backend!=Backend::Ipc { return IN|OUT|RDNORM|WRNORM }
        let (kind,rx,tx)=decode(f.ino);
        if kind==KMSG { return self.kmsg_ready(i) }
        if kind==TIMER_FD { return if self.ipc.timers[rx.unwrap()].due()>0 {IN|RDNORM} else {0} }
        if kind==PROGRAM { return 0 }
        if matches!(kind,PTM|PTS) { return self.pty_ready(kind,rx.unwrap()) }
        #[cfg(feature = "internet")]
        if kind==INET { return self.inet_ready(rx.unwrap()) }
        #[cfg(not(feature="internet"))] if matches!(kind,INET|SERVICE) {return bridge::ready(f,watch) as u32}
        if kind==SOCKET { return self.unix_ready(rx.unwrap()) }
        if kind==NETLINK { return self.netlink_ready(rx.unwrap()) }
        if kind==EVENT {
            return if f.cursor>0 {IN|RDNORM} else {0} | if f.cursor<usize::MAX-1 {OUT|WRNORM} else {0}
        }
        if kind==SIGNAL_FD {
            return if pending_signals(f.parent as usize) & (f.cursor as u64) != 0 {IN|RDNORM} else {0}
        }
        if kind==PID_FD {
            return if !pid_alive(f.cursor) {IN|RDNORM} else {0}
        }
        if kind==EPOLL {
            let Some(e)=rx else { return 0 };
            let ep=&self.ipc.epolls[e];
            let any=ep.list[..ep.n].iter().any(|x|!x.off && self.readiness(x.fd as usize,x.file as usize,watch)&(x.events|ERR|HUP)!=0
                && (x.events&EPOLLET==0 || self.generation(x.file as usize)!=x.seen));
            return if any { IN|RDNORM } else { 0 }
        }
        let mut r=0;
        if let Some(c)=rx {
            let ch=&self.ipc.channels[c];
            let hup=ch.writers==0 && ch.hup;
            if ch.len>0 { r|=IN|RDNORM; }
            if hup { r|=HUP; }
        }
        if let Some(c)=tx {
            if self.ipc.channels[c].readers==0 { r|=ERR; }
            else if self.ipc.room(c)>=ATOMIC { r|=OUT|WRNORM; }
        }
        r
    }

    // Runs a call; Err(BLOCK) means it must wait.
    fn attempt(&mut self,c:&Call)->Reply {
        match c.number {
            56=>self.fifo_met(c),
            63|65 if self.tables[c.t].index(c.args[0])==Ok(1) && terminal()!=0=>self.console_read(c),
            116=>self.syslog(c),
            73=>self.ipc_poll(c),
            72=>self.ipc_select(c),
            22|441=>self.epoll_wait(c),
            _=>{
                let i=self.ipc_index(c.t,c.args[0]).ok_or(EBADF)?;
                self.ipc_fd(c,i)
            }
        }
    }

    fn ipc_fd(&mut self,c:&Call,i:usize)->Reply {
        let [_,b,cc,..]=c.args;
        let f=self.files[i];
        let (kind,rx,tx)=decode(f.ino);
        let token=c.token;
        if c.number==80 { return self.ipc_stat(f,token,b) }
        if matches!(c.number,200..=212|242|243|269) && !matches!(kind,SOCKET|INET|NETLINK) { return Err(ENOTSOCK) }
        if c.number==267 { return Ok(0) }
        if c.number==25 {
            return if kind!=PIPE { Err(EBADF) } else if b==1032 { Ok(CAPACITY as i64) } else { Err(EPERM) }
        }
        if matches!(c.number,243|269) { return self.messages(c,i) }
        if c.number==52 && !matches!(kind,PTM|PTS) { return self.ipc_own(c.t,f,Some(b),usize::MAX,usize::MAX) }
        if c.number==55 && !matches!(kind,PTM|PTS) { return self.ipc_own(c.t,f,None,b,cc) }
        match kind {
            #[cfg(feature = "internet")]
            INET=>return self.inet_fd(c,i,rx.unwrap()),
            SOCKET=>return self.unix_fd(c,i,rx.unwrap()),
            NETLINK=>return self.netlink_fd(c,i,rx.unwrap()),
            KMSG=>return self.kmsg_fd(c,i),
            PTM|PTS=>return self.pty_fd(c,i,kind,rx.unwrap()),
            EVENT=>return self.event_fd(c,i),
            TIMER_FD=>return self.timer_fd(c,i,rx.unwrap()),
            SIGNAL_FD=>return self.signalfd_fd(c,i),
            PID_FD=>return self.pidfd_fd(c,i),
            SERVICE=>return Err(EOPNOTSUPP),
            EPOLL|PROGRAM=>return Err(EINVAL),
            _=>(),
        }
        let wait=f.flags&O_NONBLOCK==0;
        match c.number {
            63|65=>{
                let iovs=Iovs::of(c)?;
                let Some(ch)=rx else { return Err(EBADF) };
                if iovs.total==0 { return Ok(0) }
                if self.ipc.channels[ch].len==0 {
                    return if self.ipc.channels[ch].writers==0 { Ok(0) } else if wait { Err(BLOCK) } else { Err(EAGAIN) }
                }
                self.receive(token,ch,&iovs,0,usize::MAX,false).map(|(n,_)|n as i64)
            }
            64|66=>{
                let iovs=Iovs::of(c)?;
                let Some(ch)=tx else { return Err(EBADF) };
                self.send_all(token,ch,&iovs,wait,&[],&mut unix::Control::none())
            }
            62|67..=70|223=>Err(ESPIPE),
            29=>match b {
                0x541b=>put(token,cc,&rx.map_or(0,|c|self.ipc.queued(c)).to_le_bytes()),
                0x5421=>self.set_nonblock(i,token,cc),
                _=>Err(ENOTTY),
            },
            50|61=>Err(ENOTDIR),
            _=>Err(EINVAL),
        }
    }

    // recvmmsg and sendmmsg. Once there is one message, neither waits for
    // another, which Linux's recvmmsg only does not when asked to.
    fn messages(&mut self,c:&Call,i:usize)->Reply {
        let [fd,list,count,flags,..]=c.args;
        let count=(count as u32 as usize).min(1024);
        for k in 0..count {
            let at=list.checked_add(64*k).ok_or(EFAULT)?;
            let flags=flags&!0x10000|if k>0 {0x40} else {0}; // MSG_WAITFORONE, MSG_DONTWAIT
            if k>0 { self.ipc.progress=0; }
            let one=Call{number:if c.number==269 {211} else {212},args:[fd,at,flags,0,0,0],..*c};
            match self.ipc_fd(&one,i) {
                Ok(n)=>put(c.token,at+56,&(n as u32).to_le_bytes())?,
                Err(_) if k>0=>return Ok(k as i64),
                Err(e)=>return Err(e),
            };
        }
        Ok(count as i64)
    }

    // Takes up to `most` bytes, or one message, from channel c, which has
    // some, into the pieces from `skip` bytes on: how many bytes it copied,
    // and the message's length.
    pub(super) fn receive(&mut self,token:Token,c:usize,iovs:&Iovs,skip:usize,most:usize,peek:bool)->Result<(usize,usize),i64> {
        let ch=self.ipc.channels[c];
        let start=ch.start as usize;
        let room=iovs.total-skip;
        let (n,size,taken)=if ch.message {
            let (size,name)=self.ipc.head(c);
            let n=size.min(room);
            self.ipc.transfer(token,c,iovs,skip,start+HEAD+name,n,true)?;
            (n,size,HEAD+name+size)
        } else {
            let n=(ch.len as usize).min(room).min(most);
            self.ipc.transfer(token,c,iovs,skip,start,n,true)?;
            (n,n,n)
        };
        if !peek && taken>0 {
            let ch=&mut self.ipc.channels[c];
            ch.start=((start+taken)%CAPACITY) as u32;
            ch.len-=taken as u32;
            ch.taken+=taken as u64;
            self.ipc.trim(c);
            self.touch(c);
        }
        Ok((n,size))
    }

    // Puts a message that is here already into channel c, if it fits.
    pub(super) fn push(&mut self,c:usize,bytes:&[u8])->bool {
        let ch=self.ipc.channels[c];
        let end=ch.start as usize+ch.len as usize;
        if self.ipc.room(c)<HEAD+bytes.len() { return false }
        self.ipc.back(c,HEAD+bytes.len());
        self.ipc.ring_put(c,end,&(bytes.len() as u64).to_le_bytes());
        self.ipc.ring_put(c,end+HEAD,bytes);
        self.ipc.channels[c].len+=(HEAD+bytes.len()) as u32;
        self.touch(c);
        true
    }

    // Puts bytes, or one message, into channel c, from `skip` bytes into
    // the pieces on. Up to PIPE_BUF bytes go in whole or wait.
    pub(super) fn send(&mut self,token:Token,c:usize,iovs:&Iovs,skip:usize,name:&[u8])->Result<usize,i64> {
        let ch=self.ipc.channels[c];
        if ch.readers==0 { return Err(EPIPE) }
        let end=ch.start as usize+ch.len as usize;
        let room=self.ipc.room(c);
        let (head,n)=if ch.message {
            let head=HEAD+name.len();
            if iovs.total>CAPACITY-head { return Err(EMSGSIZE) }
            if room<head+iovs.total { return Err(BLOCK) }
            (head,iovs.total)
        } else {
            if iovs.total==skip { return Ok(0) }
            if room==0 || iovs.total<=ATOMIC && room<iovs.total { return Err(BLOCK) }
            (0,(iovs.total-skip).min(room))
        };
        self.ipc.back(c,head+n);
        if let Err(e)=self.ipc.transfer(token,c,iovs,skip,end+head,n,false) {
            self.ipc.trim(c);
            return Err(e)
        }
        if head>0 {
            self.ipc.ring_put(c,end,&(n as u32).to_le_bytes());
            self.ipc.ring_put(c,end+4,&(name.len() as u32).to_le_bytes());
            self.ipc.ring_put(c,end+HEAD,name);
        }
        self.ipc.channels[c].len+=(head+n) as u32;
        self.touch(c);
        Ok(n)
    }

    // A write or send to channel c. One that may wait goes in whole, and
    // counts what went so far in `progress`; one that may not sends what
    // fits. Control data goes with the first bytes.
    pub(super) fn send_all(&mut self,token:Token,c:usize,iovs:&Iovs,wait:bool,name:&[u8],control:&mut unix::Control)->Reply {
        let mut done=self.ipc.progress;
        loop {
            let at=self.ipc.channels[c].taken+self.ipc.channels[c].len as u64;
            match self.send(token,c,iovs,done,name) {
                Ok(n)=>{
                    self.attach(c,at,control);
                    done+=n;
                    if !wait || n==0 || done==iovs.total { return Ok(done as i64) }
                }
                Err(BLOCK) if wait=>{ self.ipc.progress=done; return Err(BLOCK) }
                Err(_) if done>0=>return Ok(done as i64),
                Err(BLOCK)=>return Err(EAGAIN),
                Err(e)=>return Err(e),
            }
        }
    }

    pub(super) fn ipc_stat(&mut self,f:Description,token:Token,address:usize)->Reply {
        let info=self.ipc_info(f);
        Self::put_stat(&info,token,address)
    }

    pub(super) fn ipc_info(&mut self,f:Description)->crate::handoff::Metadata {
        let (kind,rx,tx)=decode(f.ino);
        let named=rx.or(tx).filter(|_|kind==PIPE).and_then(|c|self.ipc.channels[c].node);
        if let Some((fs,ino))=named && let Ok(info)=self.metadata(fs,ino) { return info }
        let pipe=rx.or(tx).filter(|_|kind==PIPE).map(|c|&self.ipc.channels[c]);
        let (uid,gid)=pipe.map_or((0,0),|c|(c.uid as u64,c.gid as u64));
        let mode=match kind {
            PTM|PTS=>return self.pty_info(f.ino),
            KMSG=>{
                let now=self.now() as u64;
                return [0,0x10b,ATOMIC as u64,11,(CHR|0o644) as u64,0,0,1,0,now,now,now,0]
            }
            PIPE=>FIFO|pipe.map_or(0o600,|c|c.mode as i64),
            SOCKET|INET|NETLINK=>SOCK|0o777,
            SERVICE=>CHR|0o600,
            _=>0o600,
        };
        [0,0,ATOMIC as u64,inode(f.ino),mode as u64,uid,gid,1,0,0,0,0,0]
    }

    fn ipc_poll(&mut self,c:&Call)->Reply {
        let [a,b,..]=c.args;
        if b>FDS { return Err(EINVAL) }
        let mut entries=[[0u8;8];FDS];
        let mut ready=0;
        for (k,entry) in entries.iter_mut().take(b).enumerate() {
            if !c.token.read(a+k*8,entry) { return Err(EFAULT) }
            let fd=i32::from_le_bytes(entry[..4].try_into().unwrap());
            let events=u16::from_le_bytes([entry[4],entry[5]]) as u32;
            let revents=if fd<0 { 0 } else {
                match self.tables[c.t].index(fd as usize) {
                    Ok(i)=>self.readiness(fd as usize,i,c.deadline!=0)&(events|ERR|HUP),
                    Err(_)=>NVAL,
                }
            };
            entry[6..8].copy_from_slice(&(revents as u16).to_le_bytes());
            if revents!=0 { ready+=1; }
        }
        if ready==0 && c.deadline!=0 { return Err(BLOCK) }
        for (k,entry) in entries.iter().take(b).enumerate() { put(c.token,a+k*8,entry)?; }
        Ok(ready)
    }

    fn ipc_select(&mut self,c:&Call)->Reply {
        let [n,reads,writes,excepts,..]=c.args;
        let n=(n as u32 as i32).clamp(0,FDS as i32) as usize;
        let size=n.div_ceil(64)*8;
        let mut sets=[[0u8;128];3];
        for (set,&addr) in sets.iter_mut().zip(&[reads,writes,excepts]) {
            if addr!=0 && size>0 { copy(c.token,addr,&mut set[..size],false)?; }
        }
        let mut out=[[0u8;128];3];
        let mut ready=0;
        for fd in 0..n {
            let (byte,bit)=(fd/8,1u8<<(fd%8));
            if !sets.iter().any(|s|s[byte]&bit!=0) { continue }
            let i=self.tables[c.t].index(fd)?;
            let r=self.readiness(fd,i,c.deadline!=0);
            if sets[0][byte]&bit!=0 && r&(IN|HUP|ERR)!=0 { out[0][byte]|=bit; ready+=1; }
            if sets[1][byte]&bit!=0 && r&(OUT|ERR)!=0 { out[1][byte]|=bit; ready+=1; }
        }
        if ready==0 && c.deadline!=0 { return Err(BLOCK) }
        for (set,&addr) in out.iter_mut().zip(&[reads,writes,excepts]) {
            if addr!=0 && size>0 { copy(c.token,addr,&mut set[..size],true)?; }
        }
        Ok(ready)
    }

    fn epoll_wait(&mut self,c:&Call)->Reply {
        let [epfd,events,max,..]=c.args;
        let e=self.epoll_of(c.t,epfd)?;
        let max=max as i32;
        if max<=0 { return Err(EINVAL) }
        let mut count=0usize;
        let n=self.ipc.epolls[e].n;
        for k in 0..n {
            let x=self.ipc.epolls[e].list[k];
            if x.off { continue }
            let r=self.readiness(x.fd as usize,x.file as usize,c.deadline!=0)&(x.events|ERR|HUP);
            if r==0 { continue }
            let generation=self.generation(x.file as usize);
            if x.events&EPOLLET!=0 && generation==x.seen { continue }
            let mut out=[0u8;16];
            out[..4].copy_from_slice(&r.to_le_bytes());
            out[8..].copy_from_slice(&x.data.to_le_bytes());
            put(c.token,events+count*16,&out)?;
            let x=&mut self.ipc.epolls[e].list[k];
            x.seen=generation;
            if x.events&EPOLLONESHOT!=0 { x.off=true; }
            count+=1;
            if count==max as usize { break }
        }
        if count==0 && c.deadline!=0 { return Err(BLOCK) }
        Ok(count as i64)
    }
}

// The handoff words of a call handed to the supervisor because a signal
// ended its wait (linux/supervisor/signal.rs): one restarts under
// SA_RESTART, the other never restarts once a handler runs.
pub(super) const INTERRUPTED_SYS:usize=INTERRUPTED;
pub(super) const INTERRUPTED_NOHAND:usize=INTERRUPTED_SYS|1;

// A write that found no reader raises SIGPIPE for the writing thread,
// unless a send asked for MSG_NOSIGNAL: the reply posts the supervisor a
// notice naming the signal and the thread, and has the thread check in
// with it before it runs again, by when the notice has arrived.
const NOTIFY:usize=11;
pub(super) const CHECK_IN:usize=15;
const SIGPIPE:usize=13;
const MSG_NOSIGNAL:usize=0x4000;
pub(super) fn sigpipe(number:usize,args:&[usize;6],tid:usize,result:i64)->&'static [[usize;4]] {
    static mut OPS:[[usize;4];2]=[[0;4];2];
    let flags=match number { 206=>args[3], 211=>args[2], 64|66=>0, _=>return &[] };
    if result!=EPIPE || flags&MSG_NOSIGNAL!=0 { return &[] }
    unsafe {
        OPS=[[NOTIFY,SIGPIPE,tid,0],[CHECK_IN,0,0,0]];
        &*(&raw const OPS)
    }
}

pub(super) fn mask(deadline:usize)->usize {
    if deadline==usize::MAX { crate::abi::events::CHECK } else { crate::abi::events::CHECK|TIMER }
}
