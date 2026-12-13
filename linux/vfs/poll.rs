use super::*;

// Poll and select. Regular files and directories are always ready. A set
// with only guest descriptors is answered here, one with Python's too
// names the guest ones for Python, which treats them as ready.
impl Vfs {
    pub(super) fn ready_set(&mut self,r:&Request,bits:&[u8;128],notifiers:&[(usize,usize)])->Result<Step,i64> {
        let s=self.stage(r)?;
        head(s)[0]|=STAGE_READY;
        area(slot_base(s)+HEAD,128).copy_from_slice(bits);
        if !notifiers.is_empty() { self.list_notifiers(s,notifiers); }
        Ok(Step::Proxy(Backend::Host,Some(s)))
    }

    pub(super) fn poll(&mut self,t:usize,r:&Request)->Result<Step,i64> {
        let [a,b,..]=r.args;
        if b>FDS { return Err(-22) }
        let (mut guest,mut host,mut ready)=(false,false,0);
        let mut bits=[0u8;128];
        let mut entries=[[0u8;8];FDS];
        let (mut notifiers,mut nn)=([(0usize,0usize);64],0);
        for (i,entry) in entries.iter_mut().take(b).enumerate() {
            if !r.token.read(a.wrapping_add(i*8),entry) { return Err(EFAULT) }
            let fd=i32::from_le_bytes(entry[..4].try_into().unwrap());
            if fd<0 { continue }
            if let Some(k)=self.notifier_of(t,fd as usize) {
                // Python waits on inotify instances with its own descriptors.
                if nn<64 { notifiers[nn]=(fd as usize,k); nn+=1; }
                host=true;
                continue
            }
            if self.guest_fd(t,fd as usize).is_some() {
                guest=true;
                bits[fd as usize/8]|=1<<(fd%8);
                let events=u16::from_le_bytes([entry[4],entry[5]]);
                let revents=events&(0x1|0x4|0x40|0x100);
                entry[6..8].copy_from_slice(&revents.to_le_bytes());
                if revents!=0 { ready+=1; }
            } else { host=true; }
        }
        if !guest && nn==0 { return Ok(Step::Proxy(Backend::Host,None)) }
        if host || ready==0 { return self.ready_set(r,&bits,&notifiers[..nn]) }
        for (i,entry) in entries.iter().take(b).enumerate() { put(r.token,a+i*8,entry)?; }
        Ok(Step::Reply(ready))
    }

    pub(super) fn select(&mut self,t:usize,r:&Request)->Result<Step,i64> {
        let [n,reads,writes,excepts,..]=r.args;
        let n=(n as u32 as i32).clamp(0,FDS as i32) as usize;
        let size=n.div_ceil(64)*8;
        let mut sets=[[0u8;128];3];
        for (set,&addr) in sets.iter_mut().zip(&[reads,writes,excepts]) {
            if addr!=0 && size>0 { copy(r.token,addr,&mut set[..size],false)?; }
        }
        let (mut guest,mut host,mut ready)=(false,false,0);
        let mut bits=[0u8;128];
        let (mut notifiers,mut nn)=([(0usize,0usize);64],0);
        for fd in 0..n {
            let wanted=sets.iter().any(|s| s[fd/8]&1<<(fd%8)!=0);
            if !wanted { continue }
            if let Some(k)=self.notifier_of(t,fd) {
                if nn<64 { notifiers[nn]=(fd,k); nn+=1; }
                host=true;
                continue
            }
            if self.guest_fd(t,fd).is_some() {
                guest=true;
                bits[fd/8]|=1<<(fd%8);
                sets[2][fd/8]&=!(1<<(fd%8));
                ready+=sets[..2].iter().filter(|s| s[fd/8]&1<<(fd%8)!=0).count();
            } else { host=true; }
        }
        if !guest && nn==0 { return Ok(Step::Proxy(Backend::Host,None)) }
        if host || ready==0 { return self.ready_set(r,&bits,&notifiers[..nn]) }
        for (set,&addr) in sets.iter_mut().zip(&[reads,writes,excepts]) {
            if addr!=0 && size>0 { copy(r.token,addr,&mut set[..size],true)?; }
        }
        Ok(Step::Reply(ready as i64))
    }
}
