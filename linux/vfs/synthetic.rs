// The guest dispatcher supplies node metadata and open-time contents.
// Only the VFS allocates descriptors and advances shared file positions.
use super::*;
use crate::handoff;

const LIMIT:usize=32768;
struct Snapshot {
    used:bool,
    info:handoff::Metadata,
    len:usize,
    data:[u8;LIMIT],
}
static mut POOL:[Snapshot;128]=[const { Snapshot{used:false,info:[0;13],len:0,data:[0;LIMIT]} };128];

pub(super) fn inside(path:&[u8])->bool { under(path,b"/proc") || under(path,b"/dev") }

impl Vfs {
    pub(super) fn synthetic_path(&mut self,r:&Request,name:&[u8],follow:bool,slash:bool)->Result<Step,i64> {
        match r.number {
            79 if r.args[3]&!0x1900!=0=>return Err(EINVAL),
            291 if r.args[2]&!0x7900!=0 || r.args[2]&0x6000==0x6000 || r.args[3]&0x80000000!=0=>return Err(EINVAL),
            43|48|49|56|78|79|291|439=>(),
            _=>return Err(EROFS),
        }
        let s=self.stage(r)?;
        let h=head(s);
        h[0]=handoff::SYNTHETIC as i64;
        h[2]=r.number as i64;
        h[3]=r.args[2] as u32 as i64;
        store(pending(s),name);
        Ok(Step::Snapshot(handoff::SYNTHETIC | (slash as usize)<<45 | (follow as usize)<<44 |
            (h[15] as u32 as usize)<<12 | s))
    }

    // Private fcntl. Validate both the binding and staging generation.
    // Never resolve a path again from mutable client memory.
    pub(super) fn synthetic_control(&mut self,r:&Request)->Reply {
        let [group,_,op,key,addr,len]=r.args;
        let t=self.tables.iter().position(|x|group!=0 && x.group==group &&
            r.group!=0 && x.dispatcher==r.group).ok_or(EPERM)?;
        if op==6 {
            // Export mount identity and flags, never private backend handles.
            let mut used=0;
            for m in self.mounts(self.tns[self.fx(t)] as usize) {
                let mount=rec(m);
                let path=mount.path();
                let size=20+path.len();
                if used+size>len { return Err(ERANGE) }
                let fields=[mount.id,mount.parent,mount.kind&255,mount.flags&3,path.len() as u32];
                let at=addr.checked_add(used).ok_or(EFAULT)?;
                copy_out(r.token,at,fields.map(u32::to_le_bytes).as_flattened())?;
                copy_out(r.token,at.checked_add(20).ok_or(EFAULT)?,path)?;
                used+=size;
            }
            return Ok(used as i64)
        }
        if op==2 {
            let mut bits=[0u8;FDS/8];
            for (fd,&slot) in self.tables[t].slots.iter().enumerate() {
                if slot!=0 { bits[fd/8]|=1<<(fd%8); }
            }
            copy_out(r.token,addr,&bits)?;
            return Ok(0)
        }
        if op==3 || op==4 {
            let path=if op==4 {stored(cwd(self.fx(t)))} else {
                let i=self.tables[t].index(key)?;
                match self.files[i].backend {
                    Backend::Host=>b"/dev/console" as &[u8],
                    Backend::Ipc=>ipc::label(self.files[i].ino),
                    _=>stored(fd_path(i)),
                }
            };
            copy_out(r.token,addr,path)?;
            return Ok(path.len() as i64)
        }
        let s=key&4095;
        let h=head(s);
        if self.slot_groups[s]!=group as u32 || self.slot_tids[s]==u32::MAX ||
            h[0]!=handoff::SYNTHETIC as i64 || h[15] as u32!=(key>>12) as u32 { return Err(ENOENT) }
        let name=stored(pending(s));
        if op==0 {
            copy_out(r.token,addr,name)?;
            return Ok(name.len() as i64)
        }
        if op==5 && h[2]==49 {
            store(cwd(self.fs_of(t,self.slot_tids[s] as usize)),name);
            h[0]=0;
            return Ok(0)
        }
        if op!=1 || h[2]!=56 { return Err(EINVAL) }
        let flags=h[3] as usize;
        let fd=self.tables[t].free(0)?;
        let mut raw=[0;104];
        if !r.token.read(addr,&mut raw) { return Err(EFAULT) }
        let info:handoff::Metadata=core::array::from_fn(|i|word(&raw,i) as u64);
        let mode=info[4] as i64;
        if flags&0o300==0o300 { return Err(EEXIST) }
        if flags&O_PATH==0 {
            if flags&3==3 { return Err(EINVAL) }
            if mode&TYPE==DIR && flags&3!=0 { return Err(EISDIR) }
            if mode&TYPE!=CHR && flags&3!=0 { return Err(EACCES) }
        }
        if flags&0o40000!=0 && mode&TYPE!=DIR { return Err(ENOTDIR) }
        if matches!(info[1],0x500|0x501) && flags&O_PATH==0 {
            if info[1]==0x500 && !self.has_tty(t) { return Err(ENXIO) }
            self.tables[t].slots[fd]=1|if flags&0o2000000!=0 {CLOEXEC} else {0};
            h[0]=0;
            return Ok(fd as i64)
        }
        if len>LIMIT { return Err(-27) }
        let pool=unsafe { &mut *(&raw mut POOL) };
        let k=pool.iter().position(|p|!p.used).ok_or(ENFILE)?;
        let p=&mut pool[k];
        copy(r.token,addr.checked_add(raw.len()).ok_or(EFAULT)?,&mut p.data[..len],false)?;
        let i=self.describe(Description{backend:Backend::Proc,ino:k as i64,handle:-1,flags,refs:1,..EMPTY})?;
        if mode&TYPE==DIR {
            let dir=self.keep_dir(name);
            if dir==0 { self.files[i]=EMPTY; return Err(ENFILE) }
            self.files[i].dir=dir;
        }
        p.info=info;
        p.len=len;
        p.used=true;
        store(fd_path(i),name);
        self.tables[t].slots[fd]=i as u16 | if flags&0o2000000!=0 {CLOEXEC} else {0};
        h[0]=0;
        Ok(fd as i64)
    }

    pub(super) fn release_synthetic(&self,f:Description) {
        unsafe { POOL[f.ino as usize].used=false; }
    }

    pub(super) fn synthetic_fd(&mut self,t:usize,r:&Request,i:usize)->Result<Step,i64> {
        let f=self.files[i];
        let p=unsafe { &*(&raw const POOL[f.ino as usize]) };
        let [_,addr,count,offset,..]=r.args;
        let device=p.info[1];
        let n=match r.number {
            57=>return self.by_fd(t,r,i),
            79|80|291=>{
                let s=self.stage(r)?;
                head(s)[0]=handoff::STAGE_STAT;
                head(s)[16..29].copy_from_slice(&p.info.map(|x|x as i64));
                return Ok(Step::Proxy(Backend::Host,Some(s)))
            }
            44=>return Ok(Step::Snapshot(handoff::SYNTHETIC|p.info[0] as usize&255)),
            78 if p.info[4] as i64&TYPE==0o120000=>{
                return self.synthetic_path(r,stored(fd_path(i)),false,false)
            }
            50 if f.dir!=0=>return self.fchdir_host(t,r,f),
            50=>return Err(ENOTDIR),
            _ if f.flags&O_PATH!=0=>return Err(EBADF),
            29=>return Err(ENOTTY),
            62=>{
                if device!=0 { return Ok(Step::Reply(0)) }
                let base=match count {0=>0,1=>f.cursor,2=>p.len,_=>return Err(EINVAL)};
                let pos=(base as i64).checked_add(addr as i64).filter(|&v|v>=0).ok_or(EINVAL)?;
                self.files[i].cursor=pos as usize;
                pos
            }
            61=>{
                if f.dir==0 { return Err(ENOTDIR) }
                let mut end=f.cursor;
                while end<p.len {
                    if p.len-end<20 { return Err(EIO) }
                    let size=u16::from_le_bytes([p.data[end+16],p.data[end+17]]) as usize;
                    if size<20 || size>p.len-end { return Err(EIO) }
                    if end+size-f.cursor>count { break }
                    end+=size;
                }
                if end==f.cursor && end<p.len { return Err(EINVAL) }
                if end<=f.cursor { return Ok(Step::Reply(0)) }
                copy_out(r.token,addr,&p.data[f.cursor..end])?;
                self.files[i].cursor=end;
                (end-f.cursor) as i64
            }
            63..=70=>{
                let write=r.number%2==0;
                if f.flags&3==if write {0} else {1} { return Err(EBADF) }
                if f.dir!=0 { return Err(EISDIR) }
                let positional=r.number>=67;
                if positional && (offset as i64)<0 { return Err(EINVAL) }
                let mut pos=if positional {offset} else {f.cursor};
                let vector=matches!(r.number,65|66|69|70);
                if vector && count>1024 { return Err(EINVAL) }
                if !write && matches!(device,0x108|0x109) {
                    return Ok(Step::Snapshot(handoff::ENTROPY))
                }
                let mut done=0;
                for j in 0..if vector {count} else {1} {
                    let (a,len)=if vector {
                        let mut v=[0;16];
                        if !r.token.read(addr.wrapping_add(j*16),&mut v) { return Err(EFAULT) }
                        (word(&v,0) as usize,word(&v,1) as usize)
                    } else {(addr,count)};
                    let len=len.min(0x7ffff000-done);
                    if len==0 {continue}
                    if write {
                        if device==0x107 { return Err(-28) }
                        done+=len;
                    } else if device==0 {
                        let size=len.min(p.len.saturating_sub(pos));
                        if size==0 {break}
                        copy_out(r.token,a,&p.data[pos..pos+size])?;
                        pos+=size;
                        done+=size;
                        if size<len {break}
                    } else if device==0x103 { break }
                    else {
                        let zeros=[0;4096];
                        for off in (0..len).step_by(zeros.len()) {
                            copy_out(r.token,a.checked_add(off).ok_or(EFAULT)?,&zeros[..zeros.len().min(len-off)])?;
                        }
                        done+=len;
                    }
                }
                if !positional { self.files[i].cursor=pos; }
                done as i64
            }
            _=>return Err(EOPNOTSUPP),
        };
        Ok(Step::Reply(n))
    }
}
