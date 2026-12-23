use super::*;

// inotify. An instance is a descriptor whose events queue in the grant.
// Watches on guest mounts name an inode, and the VFS raises their events as
// it changes files. Python keeps watches on host paths and appends their
// events to a ring; a NOTE_EVENTS notice says there is more to read. A
// read waits here; Python's poll and epoll read the queued count from the
// grant and hear about new events by host message.
pub(super) const IN_ACCESS: u32 = 0x1;
pub(super) const IN_MODIFY: u32 = 0x2;
pub(super) const IN_ATTRIB: u32 = 0x4;
pub(super) const IN_CLOSE_WRITE: u32 = 0x8;
pub(super) const IN_CLOSE_NOWRITE: u32 = 0x10;
pub(super) const IN_OPEN: u32 = 0x20;
pub(super) const IN_MOVED_FROM: u32 = 0x40;
pub(super) const IN_MOVED_TO: u32 = 0x80;
pub(super) const IN_CREATE: u32 = 0x100;
pub(super) const IN_DELETE: u32 = 0x200;
pub(super) const IN_DELETE_SELF: u32 = 0x400;
pub(super) const IN_MOVE_SELF: u32 = 0x800;
pub(super) const IN_ALL_EVENTS: u32 = 0xfff;
pub(super) const IN_Q_OVERFLOW: u32 = 0x4000;
pub(super) const IN_IGNORED: u32 = 0x8000;
pub(super) const IN_ONLYDIR: u32 = 0x0100_0000;
pub(super) const IN_MASK_CREATE: u32 = 0x1000_0000;
pub(super) const IN_MASK_ADD: u32 = 0x2000_0000;
pub(super) const IN_ISDIR: u32 = 0x4000_0000;
pub(super) const IN_ONESHOT: u32 = 0x8000_0000;
pub(super) const WAKE: i64 = 0x4e57 << 48;   // Host message: an instance has new events
pub(super) const GONE: i64 = 0x4e43 << 48;   // Host message: an instance closed

pub(super) fn info(k:usize)->&'static mut [u32;4] { unsafe { &mut *((NOTIFY_INFO+64+k*16) as *mut [u32;4]) } }
pub(super) fn ring()->&'static mut [u64;3] { unsafe { &mut *(NOTIFY_INFO as *mut [u64;3]) } }
pub(super) fn queue(k:usize)->&'static mut [u8] { area(NOTIFY_QUEUES+k*QUEUE,QUEUE) }
pub(super) fn name_of(i:usize)->&'static mut [u8] { area(unsafe { PATHS.1 }+i*256,256) }

impl Vfs {
    pub(super) fn inotify_init(&mut self,t:usize,flags:usize)->Result<Step,i64> {
        if flags & !(0o4000|0o2000000)!=0 { return Err(-22) }
        let k=(0..NOTIFIERS).find(|&k| !self.notifiers[k].used).ok_or(-24)?;
        let fd=self.tables[t].free(0)?;
        let i=self.describe(Description{backend:Backend::Notify,ino:k as i64,handle:-1,flags:flags&0o4000,refs:1,..EMPTY})?;
        self.nserial=self.nserial.wrapping_add(1).max(1);
        self.notifiers[k]=Notifier{used:true,serial:self.nserial,..NO_NOTIFIER};
        *info(k)=[self.nserial,0,0,0];
        self.tables[t].slots[fd]=i as u16 | if flags&0o2000000!=0 {CLOEXEC} else {0};
        Ok(Step::Reply(fd as i64))
    }

    pub(super) fn notifier_of(&self,t:usize,fd:usize)->Option<usize> {
        let i=self.tables[t].index(fd).ok()?;
        (self.files[i].backend==Backend::Notify).then_some(self.files[i].ino as usize)
    }

    pub(super) fn instance(&self,t:usize,fd:usize)->Result<usize,i64> {
        self.tables[t].index(fd)?;
        self.notifier_of(t,fd).ok_or(-22)
    }

    // Instances in a poll set or an epoll_ctl, for Python to wait on.
    pub(super) fn list_notifiers(&mut self,s:usize,list:&[(usize,usize)]) {
        head(s)[0]|=STAGE_NOTIFY;
        let at=slot_base(s)+HEAD+128;
        let n=list.len().min(64);
        area(at,4).copy_from_slice(&(n as u32).to_le_bytes());
        for (j,&(fd,k)) in list[..n].iter().enumerate() {
            let e=area(at+8+j*16,16);
            e[..4].copy_from_slice(&(fd as u32).to_le_bytes());
            e[4..8].copy_from_slice(&(k as u32).to_le_bytes());
            e[8..12].copy_from_slice(&self.notifiers[k].serial.to_le_bytes());
        }
    }

    pub(super) fn add_watch(&mut self,t:usize,r:&Request,res:&Resolved,out:&[u8;PATH],arg:usize)->Result<Step,i64> {
        let [a,_,c,..]=r.args;
        let mask=c as u32;
        let k=self.instance(t,a)?;
        if mask&IN_ALL_EVENTS==0 || mask&IN_MASK_ADD!=0 && mask&IN_MASK_CREATE!=0 { return Err(-22) }
        if res.fs.proxy() {
            // Python watches host paths, numbered from the instance's count.
            let s=self.stage(r)?;
            if !res.raw { self.stage_path(s,0,arg,None,&out[..],res); }
            let n=&mut self.notifiers[k];
            n.host=true;
            let h=head(s);
            h[0]|=STAGE_NOTIFY;
            h[23]=n.serial as i64; h[24]=n.wd as i64; h[25]=k as i64;
            n.wd+=1;
            return Ok(Step::Proxy(res.fs,Some(s)))
        }
        let node=res.node.ok_or(ENOENT)?;
        if res.slash && !node.dir() { return Err(ENOTDIR) }
        Ok(Step::Reply(self.watch(k,mask,res.fs,node.ino,node.dir())?))
    }

    pub(super) fn watch(&mut self,k:usize,mask:u32,fs:Backend,ino:i64,dir:bool)->Reply {
        if mask&IN_ALL_EVENTS==0 || mask&IN_MASK_ADD!=0 && mask&IN_MASK_CREATE!=0 { return Err(-22) }
        if mask&IN_ONLYDIR!=0 && !dir { return Err(ENOTDIR) }
        let keep=mask&(IN_ALL_EVENTS|IN_ONESHOT);
        let inst=k as u8+1;
        if let Some(w)=self.watches.iter_mut().find(|w| w.inst==inst && w.fs==fs && w.ino==ino) {
            if mask&IN_MASK_CREATE!=0 { return Err(EEXIST) }
            w.mask=if mask&IN_MASK_ADD!=0 {w.mask|keep} else {keep};
            return Ok(w.wd as i64)
        }
        let free=self.watches.iter().position(|w| w.inst==0).ok_or(-28)?;
        let wd=self.notifiers[k].wd;
        self.notifiers[k].wd+=1;
        self.watches[free]=Watch{inst,wd,mask:keep,fs,ino};
        self.nwatch+=1;
        self.nanofs[0].set_watch_active(true);
        Ok(wd as i64)
    }

    pub(super) fn rm_watch(&mut self,t:usize,r:&Request)->Result<Step,i64> {
        let [a,b,..]=r.args;
        let k=self.instance(t,a)?;
        let inst=k as u8+1;
        if let Some(j)=self.watches.iter().position(|w| w.inst==inst && w.wd==b as i32) {
            self.watches[j].inst=0;
            self.nwatch-=1;
            if self.nwatch==0 { self.nanofs[0].set_watch_active(false); }
            self.enqueue(k,b as i32,IN_IGNORED,0,&[]);
            self.delivered(k);
            return Ok(Step::Reply(0))
        }
        if !self.notifiers[k].host { return Err(-22) }
        let s=self.stage(r)?;
        let h=head(s);
        h[0]|=STAGE_NOTIFY;
        h[23]=self.notifiers[k].serial as i64; h[25]=k as i64;
        Ok(Step::Proxy(Backend::Host,Some(s)))
    }

    pub(super) fn free_notifier(&mut self,k:usize) {
        let inst=k as u8+1;
        for w in self.watches.iter_mut().filter(|w| w.inst==inst) { w.inst=0; self.nwatch-=1; }
        if self.nwatch==0 { self.nanofs[0].set_watch_active(false); }
        let mut kept=0;
        for j in 0..self.nreaders {
            let w=self.readers[j];
            if w.k==k { w.token.reply(EBADF as usize,&[]); } else { self.readers[kept]=w; kept+=1; }
        }
        self.nreaders=kept;
        let serial=self.notifiers[k].serial;
        if info(k)[2]!=0 { try_send_host(GONE|serial as i64); }
        self.notifiers[k]=NO_NOTIFIER;
        *info(k)=[0;4];
    }

    // Calls on an instance's descriptor.
    pub(super) fn notify_fd(&mut self,t:usize,r:&Request,i:usize)->Result<Step,i64> {
        let [_,b,c,..]=r.args;
        let f=self.files[i];
        let k=f.ino as usize;
        let result=match r.number {
            63=>{
                if self.notifiers[k].len>0 { return Ok(Step::Reply(self.deliver(k,r.token,b,c)?)) }
                if f.flags&0o4000!=0 { return Err(EAGAIN) }
                if self.nreaders==READERS { return Err(ENOMEM) }
                let _=t;
                self.readers[self.nreaders]=Reader{token:r.token,k,addr:b,count:c};
                self.nreaders+=1;
                return Ok(Step::Wait)
            }
            29 if b==0x541b=>put(r.token,c,&(self.notifiers[k].len as u32).to_le_bytes()),
            29=>Err(ENOTTY),
            80=>self.anon_stat(f,r.token,b),
            62|223=>Err(-29),
            50|61=>Err(ENOTDIR),
            7|10|13|16=>Err(EOPNOTSUPP),
            _=>Err(-22),
        };
        Ok(Step::Reply(result?))
    }

    pub(super) fn anon_stat(&mut self,f:Description,token:Token,addr:usize)->Reply {
        let mut out=[0u8;128];
        out[..8].copy_from_slice(&13u64.to_le_bytes());
        out[8..16].copy_from_slice(&(self.notifiers[f.ino as usize].serial as u64|1<<32).to_le_bytes());
        out[16..24].copy_from_slice(&(0o600u64|1<<32).to_le_bytes());
        out[56..64].copy_from_slice(&PAGE.to_le_bytes());
        put(token,addr,&out)
    }

    // Whole events, as many as fit in count.
    pub(super) fn deliver(&mut self,k:usize,token:Token,addr:usize,count:usize)->Reply {
        let n=self.notifiers[k];
        let q=queue(k);
        let mut total=0;
        while total<n.len {
            let size=16+u32::from_le_bytes(q[total+12..total+16].try_into().unwrap()) as usize;
            if total+size>count { break }
            total+=size;
        }
        if total==0 { return Err(-22) }
        copy_out(token,addr,&q[..total])?;
        q.copy_within(total..n.len,0);
        let n=&mut self.notifiers[k];
        n.len-=total;
        n.last=if n.last!=usize::MAX && n.last>=total {n.last-total} else {usize::MAX};
        info(k)[1]=n.len as u32;
        Ok(total as i64)
    }

    pub(super) fn enqueue(&mut self,k:usize,wd:i32,mask:u32,cookie:u32,name:&[u8]) {
        let pad=if name.is_empty() {0} else {(name.len()+16)&!15};
        let mut event=[0u8;16+272];
        event[..4].copy_from_slice(&wd.to_le_bytes());
        event[4..8].copy_from_slice(&mask.to_le_bytes());
        event[8..12].copy_from_slice(&cookie.to_le_bytes());
        event[12..16].copy_from_slice(&(pad as u32).to_le_bytes());
        event[16..16+name.len()].copy_from_slice(name);
        let event=&event[..16+pad];
        let n=self.notifiers[k];
        let q=queue(k);
        // A repeat of the last unread event merges with it.
        if n.last!=usize::MAX && n.last+event.len()==n.len && &q[n.last..n.len]==event { return }
        let (event,size)=if n.len+event.len()+16>QUEUE {
            if n.last!=usize::MAX && u32::from_le_bytes(q[n.last+4..n.last+8].try_into().unwrap())==IN_Q_OVERFLOW { return }
            let mut o=[0u8;16];
            o[..4].copy_from_slice(&(-1i32).to_le_bytes());
            o[4..8].copy_from_slice(&IN_Q_OVERFLOW.to_le_bytes());
            (o,16)
        } else {
            let mut e=[0u8;16]; e.copy_from_slice(&event[..16]);
            q[n.len+16..n.len+event.len()].copy_from_slice(&event[16..]);
            (e,event.len())
        };
        q[n.len..n.len+16].copy_from_slice(&event);
        let n=&mut self.notifiers[k];
        n.last=n.len;
        n.len+=size;
        n.generation=n.generation.wrapping_add(1);
        info(k)[1]=n.len as u32;
        self.ipc_touch();
    }

    // Waiting readers take what arrived; Python hears of it if it waits.
    pub(super) fn delivered(&mut self,k:usize) {
        let mut j=0;
        while j<self.nreaders && self.notifiers[k].len>0 {
            let w=self.readers[j];
            if w.k!=k { j+=1; continue }
            let result=self.deliver(k,w.token,w.addr,w.count);
            w.token.reply(result.unwrap_or_else(|e|e) as usize,&[]);
            self.readers.copy_within(j+1..self.nreaders,j);
            self.nreaders-=1;
        }
        if info(k)[2]!=0 && self.notifiers[k].len>0 { try_send_host(WAKE|self.notifiers[k].serial as i64); }
    }

    // An event on a guest inode: `own` for watches on it, `up` for watches
    // on the directory that names it. A gone inode's watches end.
    pub(super) fn notify(&mut self,fs:Backend,ino:i64,own:u32,parent:i64,name:&[u8],up:u32,cookie:u32,dir:bool,gone:bool) {
        if self.nwatch==0 { return }
        let isdir=if dir {IN_ISDIR} else {0};
        let mut touched=0u128;
        // The inode's own watches first, then its directory's.
        for (second,j) in (0..2*WATCHES).map(|n| (n>=WATCHES,n%WATCHES)) {
            let w=self.watches[j];
            if w.inst==0 || w.fs!=fs { continue }
            let k=w.inst as usize-1;
            let (mask,named)=if !second && w.ino==ino && own&w.mask!=0 {(own&w.mask,&[][..])}
                else if second && parent!=0 && w.ino==parent && up&w.mask!=0 {(up&w.mask,name)}
                else if !second && w.ino==ino && gone {(0,&[][..])}
                else { continue };
            if mask!=0 { self.enqueue(k,w.wd,mask|isdir,cookie,named); }
            if w.mask&IN_ONESHOT!=0 && mask!=0 || w.ino==ino && gone {
                self.enqueue(k,w.wd,IN_IGNORED,0,&[]);
                self.watches[j].inst=0;
                self.nwatch-=1;
                if self.nwatch==0 { self.nanofs[0].set_watch_active(false); }
            }
            touched|=1<<k;
        }
        for k in 0..NOTIFIERS { if touched&1<<k!=0 { self.delivered(k); } }
    }

    // An event on an open guest file, for it and the directory it was opened in.
    pub(super) fn fd_event(&mut self,i:usize,mask:u32) {
        if self.nwatch==0 { return }
        let f=self.files[i];
        if f.backend.proxy() || f.backend==Backend::Notify { return }
        let n=name_of(i);
        let len=n[0] as usize;
        let mut name=[0u8;255];
        name[..len].copy_from_slice(&n[1..1+len]);
        let dir=f.handle<0;
        self.notify(f.backend,f.ino,mask,if len>0 {f.parent} else {0},&name[..len],mask,0,dir,false);
    }

    pub(super) fn named(&mut self,i:usize,parent:i64,name:&[u8]) {
        self.files[i].parent=parent;
        let n=name_of(i);
        let len=if name.len()<256 {name.len()} else {0};
        n[0]=len as u8;
        n[1..1+len].copy_from_slice(&name[..len]);
    }

    // Whether an inode is gone after a name for it went away.
    // An open file stays until its last close.
    pub(super) fn unlinked(&mut self,fs:Backend,ino:i64,dir:bool)->bool {
        if dir { return true }
        if self.files[3..].iter().any(|f| f.refs>0 && f.backend==fs && f.ino==ino) { return false }
        self.call(fs,INFO,ino,0,0,0).is_err() || word(&self.buf.0,4)==0
    }

    pub(super) fn host_events(&mut self) {
        let r=ring();
        let (head_,mut tail)=(r[0],r[1]);
        let mut touched=0u128;
        while tail<head_ {
            let rec=area(EVENT_RING+(tail%EVENT_RECS) as usize*512,512);
            let get=|i:usize| u32::from_le_bytes(rec[i*4..i*4+4].try_into().unwrap());
            let (serial,k,mask,wd,cookie,len)=(get(0),get(1) as usize,get(2),get(3) as i32,get(4),(get(5) as usize).min(255));
            if k<NOTIFIERS && self.notifiers[k].used && self.notifiers[k].serial==serial {
                let mut name=[0u8;255];
                name[..len].copy_from_slice(&rec[24..24+len]);
                self.enqueue(k,wd,mask,cookie,&name[..len]);
                touched|=1<<k;
            }
            tail+=1;
        }
        r[1]=tail;
        if r[2]!=0 {
            r[2]=0;
            for k in 0..NOTIFIERS {
                if self.notifiers[k].used && self.notifiers[k].host { self.enqueue(k,-1,IN_Q_OVERFLOW,0,&[]); touched|=1<<k; }
            }
        }
        for k in 0..NOTIFIERS { if touched&1<<k!=0 { self.delivered(k); } }
    }

    // The coordinator RPC window always belongs to image zero.
    // Drain remote mutation events from nanofs-coord (other VMs or macOS NFSv3).
    pub(super) fn nanofs_events(&mut self) {
        if !self.nanofs[0].shared { return }
        // Ack device IRQ before draining so any concurrent event re-asserts it.
        self.nanofs[0].ack_events();
        let mut batch: [(i64, i64, u32, u32, u32, bool, bool, u8, [u8; 255]); 16] = [(0, 0, 0, 0, 0, false, false, 0, [0; 255]); 16];
        let mut overflow = false;
        loop {
            let mut n = 0usize;
            if self.nanofs[0].drain_events(|ino, parent, own, up, cookie, dir, gone, name| {
                if n < batch.len() {
                    let mut buf = [0u8; 255];
                    let len = name.len().min(255);
                    buf[..len].copy_from_slice(&name[..len]);
                    batch[n] = (ino, parent, own, up, cookie, dir, gone, len as u8, buf);
                    n += 1;
                }
            }) {
                overflow = true;
            }
            if n == 0 { break }
            for &(ino, parent, own, up, cookie, dir, gone, len, ref buf) in &batch[..n] {
                self.notify(Backend::NanoFs(0), ino, own, parent, &buf[..len as usize], up, cookie, dir, gone);
            }
        }
        if overflow {
            let mut touched = 0u128;
            for j in 0..WATCHES {
                let w = self.watches[j];
                if w.inst != 0 && w.fs == Backend::NanoFs(0) {
                    let k = w.inst as usize - 1;
                    self.enqueue(k, -1, IN_Q_OVERFLOW, 0, &[]);
                    touched |= 1 << k;
                }
            }
            for k in 0..NOTIFIERS { if touched & (1 << k) != 0 { self.delivered(k); } }
        }
    }
}
