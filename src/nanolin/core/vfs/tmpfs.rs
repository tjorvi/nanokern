// Runtime tmpfs mounts share an in-memory NanoFs volume backed by the 256 MiB
// guest RAM pool. Each mount instance has its own root inode, quota and device
// identity, so cloning a namespace or binding a subtree shares the same volume.
use super::*;

#[derive(Clone,Copy)]
pub(super) struct Instance {
    pub(super) root:i64,
    pub(super) pages:i64,
    pub(super) mounts:u32,
    pub(super) writable:bool,
}

impl Instance {
    pub(super) fn new(root:i64, bytes:u64, writable:bool) -> Self {
        let pages=(bytes/PAGE).clamp(1,RAM_PAGES as u64) as i64;
        Self { root, pages, writable, mounts:0 }
    }
}

fn number(bytes:&[u8],radix:u32)->Result<u32,i64> {
    let s=core::str::from_utf8(bytes).map_err(|_|EINVAL)?;
    u32::from_str_radix(s,radix).map_err(|_|EINVAL)
}

// Sizes beyond the shared pool, as kubelet's 8 GiB volumes, are accepted
// and limited to the pool.
fn capacity(bytes:&[u8])->Result<u64,i64> {
    let max=RAM_PAGES as u64*PAGE;
    let big=|v:&[u8]| core::str::from_utf8(v).ok().and_then(|s| s.parse::<u64>().ok()).ok_or(EINVAL);
    let n=match bytes.split_last() {
        Some((b'%' ,v))=>{
            let pct=number(v,10)?;
            if pct>100 { return Err(EINVAL) }
            max*pct as u64/100
        }
        Some((b'K'|b'k',v))=>big(v)?.saturating_mul(1<<10),
        Some((b'M'|b'm',v))=>big(v)?.saturating_mul(1<<20),
        Some((b'G'|b'g',v))=>big(v)?.saturating_mul(1<<30),
        _=>big(bytes)?,
    };
    Ok(if n==0 {max} else {n})
}

impl Vfs {
    pub(super) fn ensure_tmpfs(&mut self) -> bool {
        if self.tmpfs.mounted { return true }
        let now = self.now();
        self.tmpfs.init_ram(RAM_BASE, RAM_BYTES, now)
    }

    pub(super) fn writable(&self,fs:Backend)->bool {
        match fs {
            Backend::Directory(_) | Backend::Remote(_)=>true, // Mount flags carry the access restriction.
            Backend::Tmp(id)=>self.tmp[id as usize].writable,
            Backend::NanoFs(id)=>self.nanofs[id as usize].writable,
            _=>false,
        }
    }

    pub(super) fn dev(&self,fs:Backend)->u64 {
        match fs {
            Backend::Directory(id)=>0x7f000000+id as u64,
            Backend::Remote(id)=>0x7e000000+id as u64,
            Backend::Tmp(id)=>0x7d000002+id as u64,
            Backend::NanoFs(0)=>0x7d000000,
            Backend::NanoFs(id)=>0x7c000000+id as u64,
            _=>0,
        }
    }

    pub(super) fn mount_tmpfs(&mut self,ns:usize,target:&[u8],flags:usize,r:&Request)->Reply {
        let mut size=RAM_PAGES as u64*PAGE;
        let (mut mode,mut uid,mut gid)=(0o1777,0,0);
        if r.args[4]!=0 {
            let mut buf=[0;PATH];
            let n=path(r.token,r.args[4],&mut buf)?;
            for option in buf[..n].split(|&b|b==b',') {
                if let Some(v)=option.strip_prefix(b"size=") { size=capacity(v)?; }
                if let Some(v)=option.strip_prefix(b"mode=") { mode=number(v,8)?&0o7777; }
                if let Some(v)=option.strip_prefix(b"uid=") { uid=number(v,10)?; }
                if let Some(v)=option.strip_prefix(b"gid=") { gid=number(v,10)?; }
            }
        }
        if target.len()>MOUNT_PATH {return Err(ENAMETOOLONG)}
        let id=self.new_tmpfs(size,mode,uid,gid)?;
        let root=self.tmp[id].root;
        self.changing(ns);
        self.drop_under(ns,target,true);
        let ro=if flags&MS_RDONLY!=0 { MOUNT_RO } else { 0 };
        let result=self.add_mount(ns,target,1|(id as u32)<<8,root as u64,ro);
        self.changing(ns);
        if result.is_err() { self.reap=true; }
        result.map(|_|0)
    }

    // Slot zero is reserved for the backing store. Instances last until the
    // last mount, description and mapping release their references.
    pub(super) fn new_tmpfs(&mut self,size:u64,mode:u32,uid:u32,gid:u32)->Result<usize,i64> {
        let id=(1..MOUNTS).find(|&i|self.tmp[i].root==0).ok_or(ENOMEM)?;
        if !self.ensure_tmpfs() { return Err(ENOMEM) }
        let now=self.now();
        let root=self.tmpfs.create_root_dir(mode,uid,gid,now)?;
        self.tmp[id]=Instance::new(root,size,true);
        Ok(id)
    }

    pub(super) fn check_detached(&mut self,fs:Backend) {
        if let Backend::Tmp(id)=fs {
            self.reap |= self.tmp[id as usize].mounts==0;
        }
    }

    // Only run between requests. A move, bind or namespace change may
    // transiently unlink the last mount while constructing its replacement.
    pub(super) fn reap_tmpfs(&mut self) {
        self.reap=false;
        for id in 1..MOUNTS {
            let instance=self.tmp[id];
            if instance.root==0 || instance.mounts!=0 || id==self.trust as usize { continue }
            let fs=Backend::Tmp(id as u16);
            if self.stack_refs.iter().enumerate().any(|(i,&n)|n!=0 && self.stacks[i].contains(&self.layers,fs))
                || self.files.iter().any(|f|f.refs!=0 && (f.backend==fs || f.view.is_some_and(|v|v.contains(&self.layers,fs))))
                || self.entries.iter().any(|e|e.used && e.fs==fs) {continue}
            self.tmpfs.drop_subtree(instance.root);
            for i in 0..WATCHES {
                let w=self.watches[i];
                if w.inst!=0 && w.fs==fs {
                    self.watches[i].inst=0;
                    self.nwatch-=1;
                    let k=w.inst as usize-1;
                    self.enqueue(k,w.wd,IN_IGNORED,0,&[]);
                    self.delivered(k);
                }
            }
            self.tmp[id].root=0;
        }
    }
}
