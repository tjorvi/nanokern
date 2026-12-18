use super::*;

// Record locks and flock on guest files, as Linux keeps them: POSIX locks
// belong to the process and go with any close of the file, OFD and flock
// locks to the open description and go with its last close. flock locks
// never conflict with the others.
impl Vfs {
    pub(super) fn conflicts(&self,l:&Lock)->Option<usize> {
        self.locks[..self.nlocks].iter().position(|h| {
            h.fs==l.fs && h.ino==l.ino && (h.kind==FLOCK)==(l.kind==FLOCK)
                && !(h.owner==l.owner && h.kind==l.kind) && (h.write || l.write)
                && h.start<l.end && l.start<h.end
        })
    }

    // Replaces the owner's locks over the range with l, or removes them.
    pub(super) fn apply(&mut self,l:Lock,unlock:bool)->Result<(),i64> {
        let mut kept=[NO_LOCK;LOCKS];
        let mut n=0;
        for h in &self.locks[..self.nlocks] {
            let mine=h.fs==l.fs && h.ino==l.ino && h.owner==l.owner && h.kind==l.kind;
            if !mine || h.end<=l.start || l.end<=h.start { kept[n]=*h; n+=1; continue }
            for (a,b) in [(h.start,l.start),(l.end,h.end)] {
                if a<b {
                    if n==LOCKS { return Err(ENOLCK) }
                    kept[n]=Lock{start:a,end:b,..*h};
                    n+=1;
                }
            }
        }
        if !unlock {
            if n==LOCKS { return Err(ENOLCK) }
            kept[n]=l;
            n+=1;
        }
        self.locks=kept;
        self.nlocks=n;
        Ok(())
    }

    pub(super) fn grant_waiters(&mut self) {
        let mut i=0;
        while i<self.nwaits {
            let w=self.waits[i];
            if self.conflicts(&w.lock).is_none() {
                let result=self.apply(w.lock,false).map_or_else(|e|e,|_|0);
                w.token.reply(result as usize,&[]);
                self.waits.copy_within(i+1..self.nwaits,i);
                self.nwaits-=1;
                i=0;
                continue
            }
            i+=1;
        }
    }

    pub(super) fn unlock_owner(&mut self,kind:u8,owner:usize,file:Option<(Backend,i64)>) {
        let before=self.nlocks;
        let mut n=0;
        for i in 0..before {
            let h=self.locks[i];
            let gone=h.kind==kind && h.owner==owner && file.is_none_or(|(fs,ino)| h.fs==fs && h.ino==ino);
            if !gone { self.locks[n]=h; n+=1; }
        }
        self.nlocks=n;
        if n!=before { self.grant_waiters(); }
    }

    // A wait for one of the owner's blockers, which itself waits for the owner.
    pub(super) fn deadlock(&self,owner:usize,l:&Lock)->bool {
        let mut blockers=[0usize;16];
        let mut n=0;
        for h in &self.locks[..self.nlocks] {
            if h.kind==POSIX && h.fs==l.fs && h.ino==l.ino && h.owner!=owner && (h.write||l.write)
                && h.start<l.end && l.start<h.end && n<16 { blockers[n]=h.owner; n+=1; }
        }
        let mut depth=0;
        while n>0 && depth<8 {
            let mut next=[0usize;16];
            let mut m=0;
            for w in &self.waits[..self.nwaits] {
                if w.lock.kind!=POSIX || !blockers[..n].contains(&w.lock.owner) { continue }
                for h in &self.locks[..self.nlocks] {
                    if h.kind==POSIX && h.fs==w.lock.fs && h.ino==w.lock.ino && h.owner!=w.lock.owner
                        && (h.write||w.lock.write) && h.start<w.lock.end && w.lock.start<h.end {
                        if h.owner==owner { return true }
                        if m<16 { next[m]=h.owner; m+=1; }
                    }
                }
            }
            blockers=next;
            n=m;
            depth+=1;
        }
        false
    }

    pub(super) fn lock_or_wait(&mut self,r:&Request,l:Lock,unlock:bool,wait:bool)->Result<Step,i64> {
        if unlock {
            self.apply(l,true)?;
            self.grant_waiters();
            return Ok(Step::Reply(0))
        }
        if self.conflicts(&l).is_none() {
            self.apply(l,false)?;
            self.grant_waiters();
            return Ok(Step::Reply(0))
        }
        if !wait { return Err(EAGAIN) }
        if l.kind==POSIX && self.deadlock(l.owner,&l) { return Err(EDEADLK) }
        if self.nwaits==WAITS { return Err(ENOLCK) }
        self.waits[self.nwaits]=Wait{token:r.token,lock:l};
        self.nwaits+=1;
        Ok(Step::Wait)
    }

    pub(super) fn fcntl_lock(&mut self,t:usize,r:&Request,i:usize)->Result<Step,i64> {
        let [_,cmd,addr,..]=r.args;
        let f=self.files[i];
        let mut raw=[0u8;32];
        if !r.token.read(addr,&mut raw) { return Err(EFAULT) }
        let kind_=i16::from_le_bytes([raw[0],raw[1]]);
        let whence=i16::from_le_bytes([raw[2],raw[3]]);
        let (mut start,length)=(word(&raw,1),word(&raw,2));
        let pid=i32::from_le_bytes(raw[24..28].try_into().unwrap());
        let ofd=matches!(cmd,36|37|38);
        if !matches!(kind_,0|1|2) || ofd && pid!=0 { return Err(-22) }
        if f.flags&O_PATH!=0 || f.handle<0 { return Err(EBADF) }
        start=start.checked_add(match whence {
            0=>0,
            1=>self.call(f.backend,SEEK,f.handle,0,1,0)?,
            2=>self.size(f.backend,f.ino)?,
            _=>return Err(-22),
        }).ok_or(-75)?;
        let (s,e)=if length<0 { (start+length,start) } else { (start,if length==0 {i64::MAX} else {start.saturating_add(length)}) };
        if s<0 { return Err(-22) }
        let end=if e==i64::MAX {END} else {e as u64};
        let group=self.tables[t].group;
        let owner=if ofd {i<<32|f.serial as usize} else {group};
        let l=Lock{fs:f.backend,ino:f.ino,start:s as u64,end,write:kind_==1,owner,kind:if ofd{OFD}else{POSIX},pid:group};
        if matches!(cmd,5|36) {
            if kind_==2 { return Err(-22) }
            let mut out=raw;
            match self.conflicts(&l) {
                Some(h)=>{
                    let h=self.locks[h];
                    out[..2].copy_from_slice(&(h.write as i16).to_le_bytes());
                    out[2..4].copy_from_slice(&0i16.to_le_bytes());
                    out[8..16].copy_from_slice(&(h.start as i64).to_le_bytes());
                    let len=if h.end==END {0} else {(h.end-h.start) as i64};
                    out[16..24].copy_from_slice(&len.to_le_bytes());
                    let pid=if h.kind==POSIX {self.pid_for(t,h.pid as u32) as i32} else {-1};
                    out[24..28].copy_from_slice(&pid.to_le_bytes());
                }
                None=>out[..2].copy_from_slice(&2i16.to_le_bytes()),
            }
            put(r.token,addr,&out)?;
            return Ok(Step::Reply(0))
        }
        let access=f.flags&3;
        if kind_==0 && access==1 || kind_==1 && access==0 { return Err(EBADF) }
        self.lock_or_wait(r,l,kind_==2,matches!(cmd,7|38))
    }

    pub(super) fn flock(&mut self,t:usize,r:&Request,i:usize)->Result<Step,i64> {
        let op=r.args[1] as u32 as usize;
        let f=self.files[i];
        let shape=op&!4;
        if !matches!(shape,1|2|8) { return Err(-22) }
        if f.flags&O_PATH!=0 { return Err(EBADF) }
        let owner=i<<32|f.serial as usize;
        let l=Lock{fs:f.backend,ino:f.ino,start:0,end:END,write:shape==2,owner,kind:FLOCK,pid:self.tables[t].group};
        if shape!=8 {
            // Converting drops the old lock first, as on Linux.
            let held=self.locks[..self.nlocks].iter().any(|h| h.kind==FLOCK && h.owner==owner && h.write!=l.write);
            if held { self.apply(l,true)?; self.grant_waiters(); }
        }
        self.lock_or_wait(r,l,shape==8,op&4==0)
    }

    // A waiting caller's check: Python decides whether a signal ends the
    // wait or the call simply starts again.
    pub(super) fn woken(&mut self,t:usize,r:Request)->Message {
        if let Some(i)=self.waits[..self.nwaits].iter().position(|w| w.token==r.token) {
            self.waits.copy_within(i+1..self.nwaits,i);
            self.nwaits-=1;
        }
        if let Some(i)=self.readers[..self.nreaders].iter().position(|w| w.token==r.token) {
            self.readers.copy_within(i+1..self.nreaders,i);
            self.nreaders-=1;
        }
        // Without the service only a signal ends a lock wait: the server
        // restarts the call or ends it with -EINTR.
        if self.alone { return r.token.forward_with(ipc::INTERRUPTED_SYS) }
        match self.stage(&r) {
            Ok(s)=>{ head(s)[0]|=STAGE_RESTART; self.proxy(t,&r,Backend::Host,Some(s)) }
            Err(e)=>r.token.reply_and_receive(e as usize,&[]),
        }
    }

    pub(super) fn revoke(&mut self) {
        self.ipc_revoke();
        let mut kept=0;
        for i in 0..self.nwaits {
            if self.waits[i].token.live() { self.waits[kept]=self.waits[i]; kept+=1; }
        }
        self.nwaits=kept;
        let mut kept=0;
        for i in 0..self.nreaders {
            if self.readers[i].token.live() { self.readers[kept]=self.readers[i]; kept+=1; }
        }
        self.nreaders=kept;
    }
}
