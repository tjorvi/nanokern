// Local IPC without the host service. One object, the channel, carries
// every kind: a ring of bytes, or of length-prefixed messages, with counts
// of the descriptions that read from it and write to it. A pipe is one
// channel (O_DIRECT pipes keep messages), and a socketpair two channels
// crossed over, keeping messages for SOCK_DGRAM and SOCK_SEQPACKET. Readiness
// comes from the same counts, so poll, select and epoll see every kind
// alike, and blocked calls of all kinds wait in one list: after any call
// that changes a channel or an interest list, each waiting call is tried
// again and answered once it can finish.
//
// With the service, Python keeps its own pipes and sockets and none of this
// runs. The log and pseudoterminals (kmsg.rs, pty.rs) and internet sockets
// (inet.rs) are kinds of description here too, for the same waits. Named
// FIFOs, Unix socket names and eventfd can use the same channels and waits
// later.

use super::*;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use crate::handoff::{INTERRUPTED, READY};
use crate::abi::events::TIMER;

pub(super) const CHANNELS: usize = 128;
pub(super) const CAPACITY: usize = 65536;
// The channels' rings take the last 8 MiB of the grant, after the cache.
pub(super) const BUFFERS: usize = 0x1f80_0000;
const EPOLLS: usize = 32;
const INTERESTS: usize = 256;
const PENDING: usize = 128;
const IOVS: usize = 64;
// A call that cannot finish yet.
pub(super) const BLOCK: i64 = i64::MIN;
// Job control has a say in a call on a terminal.
pub(super) const BACKGROUND_IO: i64 = i64::MIN+1;

// A description's ino: the kind, then the channel it reads from and the
// one it writes to, each plus one, or its epoll instance or pty; its
// shutdowns, or whether it was opened as /dev/tty; and a socket's type.
const PIPE: i64 = 1;
const SOCKET: i64 = 2;
const EPOLL: i64 = 3;
pub(super) const KMSG: i64 = 4;
pub(super) const PTM: i64 = 5;
pub(super) const PTS: i64 = 6;
pub(super) const INET: i64 = 7; // inet.rs: which socket
pub(super) const ALIAS: i64 = 1 << 42;
const SHUT_RD: i64 = 1 << 40;
const SHUT_WR: i64 = 1 << 41;
const TYPE_SHIFT: i64 = 44;

const ATOMIC: usize = 4096; // PIPE_BUF
const O_NONBLOCK: usize = 0o4000;
const O_CLOEXEC: usize = 0o2000000;
const O_DIRECT: usize = 0o40000;
const MSG_PEEK: usize = 2;
const MSG_TRUNC: usize = 0x20;
const MSG_DONTWAIT: usize = 0x40;
const ESPIPE: i64 = -29;
const ENODEV: i64 = -19;
const EPIPE: i64 = -32;
const EINVAL: i64 = -22;
const ENOSPC: i64 = -28;
const ENOTSOCK: i64 = -88;
const EMSGSIZE: i64 = -90;
const ENOPROTOOPT: i64 = -92;
const EPROTONOSUPPORT: i64 = -93;
const ESOCKTNOSUPPORT: i64 = -94;
const EAFNOSUPPORT: i64 = -97;
const EISCONN: i64 = -106;

pub(super) const IN: u32 = 0x1;
pub(super) const OUT: u32 = 0x4;
pub(super) const ERR: u32 = 0x8;
pub(super) const HUP: u32 = 0x10;
const NVAL: u32 = 0x20;
pub(super) const RDNORM: u32 = 0x40;
pub(super) const WRNORM: u32 = 0x100;
const RDHUP: u32 = 0x2000;
const EPOLLET: u32 = 1 << 31;
const EPOLLONESHOT: u32 = 1 << 30;

#[derive(Clone,Copy)]
pub(super) struct Channel { used:bool, message:bool, readers:u16, writers:u16, start:u32, len:u32, generation:u32 }

#[derive(Clone,Copy)]
struct Interest { fd:u32, file:u16, events:u32, data:u64, seen:u32, off:bool }

#[derive(Clone,Copy)]
pub(super) struct Epoll { used:bool, n:usize, list:[Interest;INTERESTS] }

// A call the VFS may have to try again. The deadline is in counter ticks:
// zero to answer at once, usize::MAX for none. `done` bytes of a terminal
// write went out before it had to wait.
#[derive(Clone,Copy)]
pub(super) struct Call { pub token:Token, pub t:usize, pub tid:usize, pub number:usize, pub args:[usize;6], pub deadline:usize, done:usize }

pub(super) struct State {
    channels:[Channel;CHANNELS],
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
    pub log:kmsg::Log,
    pub ptys:[pty::Pty;pty::PTYS],
    pub progress:usize,       // Of the terminal write being tried
    pub posted:bool,          // This call sent a signal
    pub passes:[usize;16],    // Threads the supervisor let past job control
}

fn ring(c:usize)->&'static mut [u8] { area(GRANT+BUFFERS+c*CAPACITY,CAPACITY) }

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

// What /proc/<pid>/fd shows for a pipe, a socket or an epoll instance.
fn label(ino:i64,out:&mut [u8;40])->&[u8] {
    let head:&[u8]=match decode(ino).0 {
        PIPE=>b"pipe:[",
        SOCKET|INET=>b"socket:[",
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
fn deadline(ns:i128)->usize {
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
        self.walk(at,out.len(),|address,k,n|token.read(address,&mut out[k..k+n]))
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

    // Copies `n` bytes between these pieces and channel c's ring, starting
    // `at` bytes into the ring's contents.
    fn transfer(&self,token:Token,c:usize,start:usize,at:usize,n:usize,to_user:bool)->Result<(),i64> {
        let ring=ring(c);
        let mut done=0;
        for &(address,len) in &self.list[..self.n] {
            let mut used=0;
            while used<len && done<n {
                let pos=(start+at+done)%CAPACITY;
                let k=(len-used).min(n-done).min(CAPACITY-pos);
                let ok=if to_user { token.write(address+used,&ring[pos..pos+k]) }
                       else { token.read(address+used,&mut ring[pos..pos+k]) };
                if !ok { return Err(EFAULT) }
                used+=k;
                done+=k;
            }
            if done==n { break }
        }
        Ok(())
    }
}

fn ring_put(c:usize,pos:usize,bytes:&[u8]) {
    let ring=ring(c);
    for (k,&b) in bytes.iter().enumerate() { ring[(pos+k)%CAPACITY]=b; }
}

fn ring_get(c:usize,pos:usize)->u32 {
    let ring=ring(c);
    u32::from_le_bytes(core::array::from_fn(|k|ring[(pos+k)%CAPACITY]))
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

    fn channel(&mut self,message:bool)->Result<usize,i64> {
        let c=self.ipc.channels.iter().position(|ch|!ch.used).ok_or(ENFILE)?;
        let generation=self.ipc.channels[c].generation.wrapping_add(1);
        self.ipc.channels[c]=Channel{used:true,message,readers:0,writers:0,start:0,len:0,generation};
        Ok(c)
    }

    fn touch(&mut self,c:usize) {
        let ch=&mut self.ipc.channels[c];
        ch.generation=ch.generation.wrapping_add(1);
        if ch.readers==0 && ch.writers==0 { ch.used=false; }
        self.ipc.changed=true;
    }

    // A new descriptor for an end or an instance; it counts as a reader
    // and writer of its channels from here on.
    pub(super) fn install(&mut self,t:usize,ino:i64,flags:usize,cloexec:bool,name:&[u8])->Reply {
        let fd=self.tables[t].free(0)?;
        let i=self.describe(Description{backend:Backend::Ipc,ino,handle:-1,flags,refs:1,..EMPTY})?;
        self.tables[t].slots[fd]=i as u16|if cloexec {CLOEXEC} else {0};
        let mut own=[0;40];
        store(fd_path(i),if name.is_empty() {label(ino,&mut own)} else {name});
        let (kind,rx,tx)=decode(ino);
        if matches!(kind,PIPE|SOCKET) {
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
        } else if kind==INET {
            self.inet_release(rx.unwrap());
        } else if kind!=KMSG {
            if let Some(c)=rx { if f.ino&SHUT_RD==0 { self.ipc.channels[c].readers-=1; } self.touch(c); }
            if let Some(c)=tx { if f.ino&SHUT_WR==0 { self.ipc.channels[c].writers-=1; } self.touch(c); }
        }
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

    fn inet_index(&self,t:usize,fd:usize)->Option<usize> {
        let (kind,s,_)=decode(self.files[self.ipc_index(t,fd)?].ino);
        s.filter(|_|kind==INET)
    }

    // Calls this module answers when the VFS runs alone; None passes the
    // call on to the usual routes.
    pub(super) fn ipc_route(&mut self,t:usize,r:&Request)->Result<Option<Step>,i64> {
        let [a,b,..]=r.args;
        let n=r.number;
        let on_ipc=self.ipc_index(t,a).is_some();
        let on_inet=self.inet_index(t,a);
        let fd_call=match n {
            25=>matches!(b,1031|1032),
            7|10|13|16|29|32|44|46|47|50|52|55|61..=70|80|82|83|204..=212|223|267=>true,
            200..=203|242=>on_inet.is_some(),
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
            (Some(s),_) if fd_call=>self.inet_timeout(s,n),
            (None,Some(i)) if matches!(n,63|65)=>self.pty_timeout(i),
            _=>timeout,
        };
        let mut call=Call{token:r.token,t,tid:r.tid,number:n,args:r.args,deadline:deadline(timeout),done:0};
        self.ipc.progress=0;
        // Python packs these from what the descriptor's inode is.
        if n==80 && on_ipc && self.tables[t].dispatcher!=0 {
            let info=self.ipc_info(self.files[self.tables[t].index(a)?]);
            return Ok(Some(self.stage_info(r,&info)?))
        }
        let mut result=match n {
            63|65 if self.tables[t].index(a)==Ok(1) && terminal()!=0 && self.tables[t].dispatcher!=0=>self.console_read(&call),
            59=>self.pipe(t,r.token,a,b),
            116=>self.syslog(&call),
            198=>return self.inet_socket(t,r),
            199=>self.socketpair(t,r),
            20=>self.epoll_create(t,a),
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
        match result {
            Err(BLOCK)=>{
                if self.ipc.npending==PENDING { return Err(ENOMEM) }
                self.ipc.pending[self.ipc.npending]=call;
                self.ipc.npending+=1;
                Ok(Some(Step::Until(call.deadline)))
            }
            Err(BACKGROUND_IO)=>Ok(Some(Step::Snapshot(self.background_word(&call)))),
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
            // Bytes that went out stay written, so the call ends with them.
            if w.done>0 { return Some(r.token.reply_and_receive(w.done,&[[CHECK_IN,0,0,0]])) }
            let kind=if matches!(w.number,22|441|72|73) {INTERRUPTED_NOHAND} else {INTERRUPTED_SYS};
            return Some(r.token.forward_with(kind))
        }
        self.ipc.progress=w.done;
        let result=match self.attempt(&Call{deadline:0,..w}) {
            Ok(v)=>v,
            // What a write or MSG_WAITALL managed, or that time ran out.
            Err(BLOCK) if !matches!(w.number,22|441|72|73) && self.inet_index(w.t,w.args[0]).is_some()=>
                if self.ipc.progress>0 { self.ipc.progress as i64 } else { Vfs::inet_timed_out(w.number) },
            Err(BLOCK)=>0,
            Err(e)=>e,
        };
        if self.tables[w.t].dispatcher!=0 && result>=0 {
            return Some(r.token.forward_with(READY | result as usize))
        }
        Some(r.token.reply_and_receive(result as usize,sigpipe(w.number,&w.args,w.tid,result)))
    }

    pub(super) fn ipc_revoke(&mut self) {
        let mut kept=0;
        for k in 0..self.ipc.npending {
            if self.ipc.pending[k].token.live() { self.ipc.pending[kept]=self.ipc.pending[k]; kept+=1; }
        }
        self.ipc.npending=kept;
    }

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
                        let result=match result { Ok(v)=>v, Err(e)=>e };
                        if result==BACKGROUND_IO {
                            w.token.forward(crate::handoff::SNAPSHOT | self.background_word(&w));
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
        Call{token:r.token,t,tid:r.tid,number,args:r.args,deadline:0,done:0}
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

    // The sockets /proc/net/unix lists, for the dispatcher: inode, type
    // and references as words.
    pub(super) fn list_sockets(&self,token:Token,address:usize,room:usize)->Reply {
        let mut used=0;
        for f in self.files.iter().filter(|f|f.refs>0 && f.backend==Backend::Ipc && decode(f.ino).0==SOCKET) {
            if used+24>room { return Err(ERANGE) }
            let words=[inode(f.ino),(f.ino>>TYPE_SHIFT&0xf) as u64,f.refs as u64];
            put(token,address+used,words.map(u64::to_le_bytes).as_flattened())?;
            used+=24;
        }
        Ok(used as i64)
    }

    fn pipe(&mut self,t:usize,token:Token,address:usize,flags:usize)->Reply {
        if flags&!(O_NONBLOCK|O_CLOEXEC|O_DIRECT)!=0 { return Err(EINVAL) }
        let c=self.channel(flags&O_DIRECT!=0)?;
        let nonblock=flags&O_NONBLOCK;
        let ends=[(encode(PIPE,Some(c),None),nonblock),(encode(PIPE,None,Some(c)),1|nonblock)];
        self.pair(t,token,address,ends,flags&O_CLOEXEC!=0,&[c])
    }

    fn socketpair(&mut self,t:usize,r:&Request)->Reply {
        let [domain,kind,protocol,address,..]=r.args;
        if domain!=1 { return Err(EAFNOSUPPORT) }
        if kind&!(0xf|O_NONBLOCK|O_CLOEXEC)!=0 { return Err(EINVAL) }
        let message=match kind&0xf { 1=>false, 2|5=>true, _=>return Err(ESOCKTNOSUPPORT) };
        if protocol!=0 { return Err(EPROTONOSUPPORT) }
        let a=self.channel(message)?;
        let b=match self.channel(message) { Ok(b)=>b, Err(e)=>{ self.ipc.channels[a].used=false; return Err(e) } };
        let flags=2|kind&O_NONBLOCK;
        let type_=((kind&0xf) as i64)<<TYPE_SHIFT;
        let ends=[(encode(SOCKET,Some(a),Some(b))|type_,flags),(encode(SOCKET,Some(b),Some(a))|type_,flags)];
        self.pair(t,r.token,address,ends,kind&O_CLOEXEC!=0,&[a,b])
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
            79|291 if self.tables[t].dispatcher!=0=>self.stage_info(r,&self.ipc_info(f)),
            79=>Ok(Step::Reply(self.ipc_stat(f,r.token,r.args[2])?)),
            48|439=>Ok(Step::Reply(0)),
            221|281=>Err(EACCES),
            _=>Err(EINVAL),
        }
    }

    fn pair(&mut self,t:usize,token:Token,address:usize,ends:[(i64,usize);2],cloexec:bool,channels:&[usize])->Reply {
        let first=match self.install(t,ends[0].0,ends[0].1,cloexec,b"") {
            Ok(fd)=>fd,
            Err(e)=>{ for &c in channels { self.ipc.channels[c].used=false; } return Err(e) }
        };
        let second=match self.install(t,ends[1].0,ends[1].1,cloexec,b"") {
            Ok(fd)=>fd,
            Err(e)=>{ let _=self.close(t,first as usize); return Err(e) }
        };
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

    fn epoll_ctl(&mut self,t:usize,r:&Request)->Reply {
        let [epfd,op,fd,event,..]=r.args;
        let e=self.epoll_of(t,epfd)?;
        let i=self.tables[t].index(fd)?;
        if fd==epfd { return Err(EINVAL) }
        let f=self.files[i];
        // Regular files are always ready, so Linux refuses them; an epoll
        // inside another one is not supported here.
        if i>2 && f.backend!=Backend::Ipc || decode(f.ino).0==EPOLL && f.backend==Backend::Ipc { return Err(EPERM) }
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
        if f.backend!=Backend::Ipc { return 0 }
        let (kind,rx,tx)=decode(f.ino);
        match kind {
            EPOLL=>return 0,
            KMSG=>return self.ipc.log.next as u32,
            PTM|PTS=>return self.ipc.ptys[rx.unwrap()].generation,
            INET=>return self.inet_generation(rx.unwrap()),
            _=>(),
        }
        let g=|c:Option<usize>|c.map_or(0,|c|self.ipc.channels[c].generation);
        g(rx).wrapping_add(g(tx).rotate_left(16))
    }

    // What poll would report for descriptor fd, description i.
    fn readiness(&self,fd:usize,i:usize)->u32 {
        let f=self.files[i];
        if i==1 && terminal()!=0 {
            return OUT|WRNORM|if self.ipc.input_ready { IN|RDNORM } else { 0 }
        }
        if i<=2 { return if fd==0 { IN|RDNORM } else { OUT|WRNORM } }
        if f.backend!=Backend::Ipc { return IN|OUT|RDNORM|WRNORM }
        let (kind,rx,tx)=decode(f.ino);
        if kind==KMSG { return self.kmsg_ready(i) }
        if matches!(kind,PTM|PTS) { return self.pty_ready(kind,rx.unwrap()) }
        if kind==INET { return self.inet_ready(rx.unwrap()) }
        if kind==EPOLL {
            let Some(e)=rx else { return 0 };
            let ep=&self.ipc.epolls[e];
            let any=ep.list[..ep.n].iter().any(|x|!x.off && self.readiness(x.fd as usize,x.file as usize)&(x.events|ERR|HUP)!=0);
            return if any { IN|RDNORM } else { 0 }
        }
        let mut r=0;
        let mut eof=false;
        if let Some(c)=rx {
            let ch=&self.ipc.channels[c];
            eof=ch.writers==0;
            if ch.len>0 || eof || f.ino&SHUT_RD!=0 { r|=IN|RDNORM; }
            if eof { r|=if kind==PIPE {HUP} else {RDHUP}; }
        }
        if let Some(c)=tx {
            let ch=&self.ipc.channels[c];
            if ch.readers==0 || f.ino&SHUT_WR!=0 { r|=if kind==PIPE {ERR} else {OUT|WRNORM}; }
            else if CAPACITY-ch.len as usize>=ATOMIC { r|=OUT|WRNORM; }
            if kind==SOCKET && eof && (ch.readers==0 || f.ino&SHUT_WR!=0) { r|=HUP; }
        }
        r
    }

    // Runs a call; Err(BLOCK) means it must wait.
    fn attempt(&mut self,c:&Call)->Reply {
        match c.number {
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
        let [_,b,cc,d,e,_]=c.args;
        let f=self.files[i];
        let (kind,rx,tx)=decode(f.ino);
        let token=c.token;
        let socket=kind==SOCKET;
        if c.number==80 { return self.ipc_stat(f,token,b) }
        if matches!(kind,KMSG|PTM|PTS) && matches!(c.number,204..=212) { return Err(ENOTSOCK) }
        if kind==INET && c.number!=25 && c.number!=267 { return self.inet_fd(c,i,rx.unwrap()) }
        if kind==KMSG { return self.kmsg_fd(c,i) }
        if matches!(kind,PTM|PTS) { return self.pty_fd(c,i,kind,rx.unwrap()) }
        if kind==EPOLL { return Err(match c.number { 204..=212=>ENOTSOCK, _=>EINVAL }) }
        let nonblock=f.flags&O_NONBLOCK!=0;
        match c.number {
            63|65|207|212=>{
                let (iovs,flags,msg)=match c.number {
                    63=>(Iovs::one(b,cc),0,0),
                    65=>(Iovs::read(token,b,cc)?,0,0),
                    207=>(Iovs::one(b,cc),d,0),
                    _=>{
                        let mut h=[0u8;56];
                        if !token.read(b,&mut h) { return Err(EFAULT) }
                        (Iovs::read(token,word(&h,2) as usize,word(&h,3) as usize)?,cc,b)
                    }
                };
                if c.number>=207 && !socket { return Err(ENOTSOCK) }
                let Some(ch)=rx else { return Err(EBADF) };
                if f.ino&SHUT_RD!=0 { return Ok(0) }
                let (n,size)=match self.receive(token,ch,&iovs,flags&MSG_PEEK!=0) {
                    Err(BLOCK) if nonblock || flags&MSG_DONTWAIT!=0=>return Err(EAGAIN),
                    other=>other?,
                };
                if c.number==207 && e!=0 {
                    // No peer address: an unnamed socket.
                    if c.args[5]!=0 { put(token,c.args[5],&0u32.to_le_bytes())?; }
                }
                if c.number==212 {
                    put(token,msg+8,&0u32.to_le_bytes())?;  // msg_namelen
                    put(token,msg+40,&0u64.to_le_bytes())?; // msg_controllen
                    let out=if size>n {MSG_TRUNC as u32} else {0};
                    put(token,msg+48,&out.to_le_bytes())?;
                }
                Ok(if flags&MSG_TRUNC!=0 {size} else {n} as i64)
            }
            64|66|206|211=>{
                let (iovs,flags)=match c.number {
                    64=>(Iovs::one(b,cc),0),
                    66=>(Iovs::read(token,b,cc)?,0),
                    206=>{ if c.args[4]!=0 && !self.ipc.channels[rx.unwrap_or(0)].message { return Err(EISCONN) } (Iovs::one(b,cc),d) }
                    _=>{
                        let mut h=[0u8;56];
                        if !token.read(b,&mut h) { return Err(EFAULT) }
                        // Descriptors and credentials do not pass yet.
                        if word(&h,5)!=0 { return Err(EOPNOTSUPP) }
                        (Iovs::read(token,word(&h,2) as usize,word(&h,3) as usize)?,cc)
                    }
                };
                if c.number>=206 && !socket { return Err(ENOTSOCK) }
                let Some(ch)=tx else { return Err(EBADF) };
                if f.ino&SHUT_WR!=0 { return Err(EPIPE) }
                match self.send(token,ch,&iovs) {
                    Err(BLOCK) if nonblock || flags&MSG_DONTWAIT!=0=>Err(EAGAIN),
                    other=>other,
                }
            }
            62|67..=70|223=>Err(ESPIPE),
            29=>match b {
                0x541b=>{
                    let ready=rx.map_or(0,|c|{
                        let ch=&self.ipc.channels[c];
                        if ch.message && ch.len>0 { ring_get(c,ch.start as usize) } else { ch.len }
                    });
                    put(token,cc,&ready.to_le_bytes())
                }
                0x5421=>{
                    let mut v=[0u8;4];
                    if !token.read(cc,&mut v) { return Err(EFAULT) }
                    let on=u32::from_le_bytes(v)!=0;
                    self.files[i].flags=f.flags&!O_NONBLOCK|if on {O_NONBLOCK} else {0};
                    Ok(0)
                }
                _=>Err(ENOTTY),
            },
            25=>if b==1032 { Ok(CAPACITY as i64) } else { Err(EPERM) },
            82|83=>Err(EINVAL),
            267=>Ok(0),
            204|205|208|209|210 if !socket=>Err(ENOTSOCK),
            204|205=>{
                // An unnamed AF_UNIX address: only the family.
                let mut len=[0u8;4];
                if !token.read(cc,&mut len) { return Err(EFAULT) }
                if u32::from_le_bytes(len)>=2 { put(token,b,&1u16.to_le_bytes())?; }
                put(token,cc,&2u32.to_le_bytes())
            }
            208=>Ok(0),
            209=>{
                let [_,level,name,value,size,_]=c.args;
                let v:i32=match (level,name) {
                    (1,3)=>(f.ino>>TYPE_SHIFT&0xf) as i32, // SO_TYPE
                    (1,4)|(1,30)=>0,                  // SO_ERROR, SO_ACCEPTCONN
                    (1,39)=>1,                        // SO_DOMAIN: AF_UNIX
                    (1,7)|(1,8)=>CAPACITY as i32,     // SO_SNDBUF, SO_RCVBUF
                    _=>return Err(ENOPROTOOPT),
                };
                put(token,value,&v.to_le_bytes())?;
                put(token,size,&4u32.to_le_bytes())
            }
            210=>{
                let how=b;
                if how>2 { return Err(EINVAL) }
                if how!=1 && f.ino&SHUT_RD==0 {
                    if let Some(c)=rx { self.ipc.channels[c].readers-=1; self.touch(c); }
                    self.files[i].ino|=SHUT_RD;
                }
                if how!=0 && f.ino&SHUT_WR==0 {
                    if let Some(c)=tx { self.ipc.channels[c].writers-=1; self.touch(c); }
                    self.files[i].ino|=SHUT_WR;
                }
                Ok(0)
            }
            50|61=>Err(ENOTDIR),
            _=>Err(EINVAL),
        }
    }

    // Takes bytes, or one message, from channel c into the pieces:
    // (bytes copied, the message's length).
    fn receive(&mut self,token:Token,c:usize,iovs:&Iovs,peek:bool)->Result<(i64,i64),i64> {
        let ch=self.ipc.channels[c];
        if ch.len==0 {
            return if ch.writers==0 { Ok((0,0)) } else { Err(BLOCK) }
        }
        let start=ch.start as usize;
        let (n,size,taken)=if ch.message {
            let size=ring_get(c,start) as usize;
            let n=size.min(iovs.total);
            iovs.transfer(token,c,start,4,n,true)?;
            (n,size,4+size)
        } else {
            if iovs.total==0 { return Ok((0,0)) }
            let n=(ch.len as usize).min(iovs.total);
            iovs.transfer(token,c,start,0,n,true)?;
            (n,n,n)
        };
        if !peek {
            let ch=&mut self.ipc.channels[c];
            ch.start=((start+taken)%CAPACITY) as u32;
            ch.len-=taken as u32;
            if ch.len==0 { ch.start=0; }
            self.touch(c);
        }
        Ok((n as i64,size as i64))
    }

    // Puts bytes, or one message, into channel c. A blocking pipe write
    // of up to PIPE_BUF bytes goes in whole; a longer one may go in part.
    fn send(&mut self,token:Token,c:usize,iovs:&Iovs)->Reply {
        let ch=self.ipc.channels[c];
        if ch.readers==0 { return Err(EPIPE) }
        let space=CAPACITY-ch.len as usize;
        let end=ch.start as usize+ch.len as usize;
        let n=if ch.message {
            if iovs.total+4>CAPACITY { return Err(EMSGSIZE) }
            if space<iovs.total+4 { return Err(BLOCK) }
            iovs.transfer(token,c,end,4,iovs.total,false)?;
            ring_put(c,end,&(iovs.total as u32).to_le_bytes());
            self.ipc.channels[c].len+=4+iovs.total as u32;
            iovs.total
        } else {
            if iovs.total==0 { return Ok(0) }
            if space==0 || iovs.total<=ATOMIC && space<iovs.total { return Err(BLOCK) }
            let n=iovs.total.min(space);
            iovs.transfer(token,c,end,0,n,false)?;
            self.ipc.channels[c].len+=n as u32;
            n
        };
        self.touch(c);
        Ok(n as i64)
    }

    pub(super) fn ipc_stat(&self,f:Description,token:Token,address:usize)->Reply {
        let mut out=[0u8;128];
        let [dev,rdev,block,ino,mode,uid,gid,links,..]=self.ipc_info(f);
        for (at,v) in [(0,dev),(8,ino),(32,rdev)] { out[at..at+8].copy_from_slice(&v.to_le_bytes()); }
        for (at,v) in [(16,mode),(20,links),(24,uid),(28,gid),(56,block)] { out[at..at+4].copy_from_slice(&(v as u32).to_le_bytes()); }
        put(token,address,&out)
    }

    pub(super) fn ipc_info(&self,f:Description)->crate::handoff::Metadata {
        let mode=match decode(f.ino).0 {
            PTM|PTS=>return self.pty_info(f.ino),
            KMSG=>{
                let now=self.now() as u64;
                return [0,0x10b,ATOMIC as u64,11,(CHR|0o644) as u64,0,0,1,0,now,now,now,0]
            }
            PIPE=>FIFO|0o600,
            SOCKET|INET=>SOCK|0o777,
            _=>0o600,
        };
        [0,0,ATOMIC as u64,inode(f.ino),mode as u64,0,0,1,0,0,0,0,0]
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
                    Ok(i)=>self.readiness(fd as usize,i)&(events|ERR|HUP),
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
            let r=self.readiness(fd,i);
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
            let r=self.readiness(x.fd as usize,x.file as usize)&(x.events|ERR|HUP);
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
