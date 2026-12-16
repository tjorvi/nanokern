// timerfd, and the cgroup device programs of bpf(2).
//
// Nothing runs here between calls, so a timer does not go off by itself:
// each waiting call wakes when the next timer is due, sees what is ready,
// and waits on if that was not for it.

use super::*;
use super::ipc::{self,BLOCK};

pub(super) use crate::limits::files::TIMERS;
const O_NONBLOCK: usize = 0o4000;
const O_CLOEXEC: usize = 0o2000000;
const SECOND: u64 = 1_000_000_000;
const EINVAL: i64 = -22;
// BPF_PROG_LOAD, ATTACH, DETACH and QUERY, and the attach type.
const LOAD: usize = 5;
const ATTACH: usize = 8;
const DETACH: usize = 9;
const QUERY: usize = 16;
const CGROUP_DEVICE: u32 = 6;

// Times are CLOCK_MONOTONIC's nanoseconds. `next` is zero when disarmed.
#[derive(Clone,Copy)]
pub(super) struct Timer { used:bool, wall:bool, next:u64, interval:u64, armed:u32 }
pub(super) const NO_TIMER: Timer = Timer{used:false,wall:false,next:0,interval:0,armed:0};

fn hz()->u64 {
    let f:u64;
    unsafe { asm!("mrs {}, cntfrq_el0",out(reg) f,options(nomem,nostack)); }
    f
}
fn monotonic()->u64 { (counter() as u128*SECOND as u128/hz() as u128) as u64 }

impl Timer {
    // How often it has gone off since it was last read.
    pub(super) fn due(&self)->u64 {
        let now=monotonic();
        if self.next==0 || now<self.next {0} else if self.interval==0 {1} else {1+(now-self.next)/self.interval}
    }

    // Changes whenever it goes off or is set.
    pub(super) fn generation(&self)->u32 { self.armed.wrapping_add(self.due() as u32) }

    // When it goes off next.
    fn following(&self)->Option<u64> {
        let due=self.due();
        if !self.used || self.next==0 || due>0 && self.interval==0 { return None }
        Some(self.next.saturating_add(due.saturating_mul(self.interval)))
    }
}

impl Vfs {
    // When a waiting call has to look again, as a counter value: its own
    // deadline, or before that the next time any timer goes off.
    pub(super) fn wake_at(&self,deadline:usize)->usize {
        let Some(next)=self.ipc.timers.iter().filter_map(Timer::following).min() else { return deadline };
        let ticks=(next as u128*hz() as u128).div_ceil(SECOND as u128);
        deadline.min(usize::try_from(ticks).unwrap_or(usize::MAX))
    }

    pub(super) fn timerfd(&mut self,t:usize,clock:usize,flags:usize)->Reply {
        if !matches!(clock,0|1|7|8|9) || flags&!(O_NONBLOCK|O_CLOEXEC)!=0 { return Err(EINVAL) }
        let k=self.ipc.timers.iter().position(|t|!t.used).ok_or(ENFILE)?;
        let fd=self.install(t,ipc::encode(ipc::TIMER_FD,Some(k),None),2|flags&O_NONBLOCK,flags&O_CLOEXEC!=0,b"")?;
        self.ipc.timers[k]=Timer{used:true,wall:matches!(clock,0|8),..NO_TIMER};
        Ok(fd)
    }

    fn timer_value(&self,k:usize,token:Token,address:usize)->Result<(),i64> {
        let timer=&self.ipc.timers[k];
        // One that repeats is never shown as about to go off this moment.
        let left=timer.following().map_or(0,|next|(next.saturating_sub(monotonic())).max(1));
        let mut out=[0u8;32];
        for (at,v) in [timer.interval/SECOND,timer.interval%SECOND,left/SECOND,left%SECOND].into_iter().enumerate() {
            out[at*8..at*8+8].copy_from_slice(&v.to_le_bytes());
        }
        if token.write(address,&out) {Ok(())} else {Err(EFAULT)}
    }

    pub(super) fn timer_settime(&mut self,k:usize,r:&Request)->Reply {
        let [_,flags,new,old,..]=r.args;
        if flags&!3!=0 { return Err(EINVAL) }
        let mut raw=[0u8;32];
        if !r.token.read(new,&mut raw) { return Err(EFAULT) }
        let time=|i:usize|->Result<u64,i64> {
            let (s,n)=(word(&raw,i),word(&raw,i+1));
            if s<0 || !(0..SECOND as i64).contains(&n) { return Err(EINVAL) }
            Ok((s as u64).saturating_mul(SECOND).saturating_add(n as u64))
        };
        let (interval,value)=(time(0)?,time(2)?);
        if old!=0 { self.timer_value(k,r.token,old)?; }
        let now=monotonic();
        let next=if value==0 {0}
            else if flags&1==0 {now.saturating_add(value)}
            else if self.ipc.timers[k].wall {
                // The wall clock's time as the monotonic one will have it.
                (value as i128-self.now() as i128+now as i128).clamp(1,u64::MAX as i128) as u64
            } else {value};
        let timer=&mut self.ipc.timers[k];
        *timer=Timer{next,interval,armed:timer.generation().wrapping_add(1),..*timer};
        // Calls that wait already do so for what was due before this.
        if timer.next!=0 { self.recheck(); }
        self.ipc.changed=true;
        Ok(0)
    }

    pub(super) fn timer_fd(&mut self,c:&ipc::Call,i:usize,k:usize)->Reply {
        let wait=if self.files[i].flags&O_NONBLOCK!=0 {EAGAIN} else {BLOCK};
        match c.number {
            63|65=>{
                let iovs=ipc::Iovs::of(c)?;
                if iovs.total<8 { return Err(EINVAL) }
                let due=self.ipc.timers[k].due();
                if due==0 { return Err(wait) }
                iovs.scatter(c.token,0,&due.to_le_bytes())?;
                let timer=&mut self.ipc.timers[k];
                timer.armed=timer.armed.wrapping_add(due as u32);
                timer.next=if timer.interval==0 {0} else {timer.next+due*timer.interval};
                Ok(8)
            }
            62|67..=70|223=>Err(-29),
            29 if c.args[1]==0x5421=>self.set_nonblock(i,c.token,c.args[2]),
            29=>Err(ENOTTY),
            50|61=>Err(ENOTDIR),
            _=>Err(EINVAL),
        }
    }

    pub(super) fn timer_gettime(&mut self,k:usize,r:&Request)->Reply {
        self.timer_value(k,r.token,r.args[1]).map(|_|0)
    }

    // EBADF unless the descriptor is of a cgroup's directory.
    fn cgroup_of(&self,t:usize,fd:u32)->Result<(),i64> {
        let f=self.files[self.tables[t].index(fd as usize)?];
        let name=self.opened_name(f).filter(|_|f.dir!=0);
        if name.is_some_and(|n|under(n,b"/cgroup2")) {Ok(())} else {Err(EBADF)}
    }

    // bpf(2), as far as container runtimes need it: they load a program
    // that decides which devices a cgroup may use and attach it. It is
    // accepted and never run; the only devices here are harmless ones.
    pub(super) fn bpf(&mut self,t:usize,r:&Request)->Reply {
        let [command,address,size,..]=r.args;
        if self.tables[t].creds.fs.0!=0 { return Err(EPERM) }
        let need=match command { LOAD=>48, ATTACH|DETACH=>12, QUERY=>28, _=>return Err(EINVAL) };
        if size<need || size>PATH { return Err(EINVAL) }
        let mut raw=[0u8;48];
        if !r.token.read(address,&mut raw[..need]) { return Err(EFAULT) }
        let at=|i:usize|u32::from_le_bytes(raw[4*i..4*i+4].try_into().unwrap());
        match command {
            LOAD=>{
                // BPF_PROG_TYPE_CGROUP_DEVICE, and CGROUP_SKB, which is how
                // runc finds out whether programs attach to cgroups at all.
                if !matches!(at(0),8|15) || at(1)==0 { return Err(EINVAL) }
                self.install(t,ipc::encode(ipc::PROGRAM,None,None),2,true,b"")
            }
            ATTACH|DETACH=>{
                self.cgroup_of(t,at(0))?;
                if command==ATTACH || at(1)!=0 {
                    let f=self.files[self.tables[t].index(at(1) as usize)?];
                    if f.backend!=Backend::Ipc || ipc::decode(f.ino).0!=ipc::PROGRAM { return Err(EINVAL) }
                }
                if at(2)!=CGROUP_DEVICE { return Err(EINVAL) }
                Ok(0)
            }
            _=>{
                self.cgroup_of(t,at(0))?;
                if at(1)!=CGROUP_DEVICE { return Err(EINVAL) }
                put(r.token,address+24,&0u32.to_le_bytes())
            }
        }
    }
}
