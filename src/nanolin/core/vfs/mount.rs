use super::*;

pub(super) const MS_RDONLY: usize = 1;
pub(super) const MS_REMOUNT: usize = 32;
pub(super) const MS_BIND: usize = 4096;
pub(super) const MS_MOVE: usize = 8192;
pub(super) const MS_REC: usize = 16384;
pub(super) const MS_PROPAGATION: usize = 0xf << 17;

// mount, umount2, pivot_root and chroot change the calling namespace's
// table here. Python only builds backends for new host file systems and
// canonicalizes paths that pass through host mounts.
impl Vfs {
    // Python canonicalizes these path arguments and the call restarts.
    pub(super) fn canon(&mut self,r:&Request,paths:&[(usize,Option<usize>,bool,&Resolved,&[u8])])->Result<Step,i64> {
        let s=self.stage(r)?;
        for (k,&(arg,dirfd,follow,res,out)) in paths.iter().enumerate() {
            if !res.raw { self.stage_path(s,k,arg,dirfd,out,res); }
            let h=head(s);
            h[12]|=1<<k | (follow as i64)<<(4+k);
            h[19+k]=arg as i64;
            h[21+k]=dirfd.map_or(-1,|d| d as i64);
        }
        head(s)[0]|=STAGE_CANON;
        Ok(Step::Proxy(Backend::Host,Some(s)))
    }

    pub(super) fn is_dir(&mut self,res:&Resolved)->Result<(),i64> {
        if self.guest(res.mount) {
            let node=res.node.ok_or(ENOENT)?;
            return if node.dir() {Ok(())} else {Err(ENOTDIR)}
        }
        // Mode zero: trusted without asking Python, a mount point or above.
        if res.mode!=0 && res.mode&TYPE!=DIR { return Err(if res.mode<0 {res.mode} else {ENOTDIR}) }
        Ok(())
    }

    pub(super) fn umount(&mut self,t:usize,path:&[u8],flags:usize,exists:bool)->Reply {
        if flags & !15 !=0 { return Err(-22) }
        let ns=self.tns[self.fx(t)] as usize;
        let detach=flags&2!=0;
        if path==b"/" {
            let f=&mut nsrec(ns).flags;
            if detach && *f&STACKED!=0 { *f=(*f&!STACKED)|DETACHED; return Ok(0) }
            if detach && *f&DETACHED!=0 { *f&=!DETACHED; return Err(-22) }
            return Err(EBUSY)
        }
        if path==b"/dev/pts" && !self.alone { return Ok(0) }
        let at=self.mounts(ns).any(|m| rec(m).path()==path);
        let children=self.mounts(ns).any(|m| matches_path(rec(m).path(),path) && rec(m).path()!=path);
        if !at && !(detach && children) { return Err(if exists {-22} else {ENOENT}) }
        if at && children && !detach { return Err(EBUSY) }
        self.changing(ns);
        self.drop_under(ns,path,at);
        self.changing(ns);
        Ok(0)
    }

    pub(super) fn mount_call(&mut self,t:usize,r:&Request)->Result<Step,i64> {
        let [source,_,fstype,flags,_,_]=r.args;
        let ns=self.tns[self.fx(t)] as usize;
        let at=AT_FDCWD as usize;
        if r.number==41 {
            let (mut o1,mut o2)=([0u8;PATH],[0u8;PATH]);
            let a=self.user_path(t,r,0,at,true,&mut o1)?;
            let b=self.user_path(t,r,1,at,true,&mut o2)?;
            if a.trusted<a.len || b.trusted<b.len {
                return self.canon(r,&[(0,None,true,&a,&o1[..]),(1,None,true,&b,&o2[..])])
            }
            self.is_dir(&a)?;
            self.is_dir(&b)?;
            return Ok(Step::Reply(self.pivot(t,&o1[..a.len],&o2[..b.len])?))
        }
        let flags=flags&0xffff_ffff;
        let (mut tout,mut sout)=([0u8;PATH],[0u8;PATH]);
        let target=self.user_path(t,r,1,at,true,&mut tout)?;
        let wants_source=flags&(MS_BIND|MS_MOVE)!=0 && flags&MS_REMOUNT==0 && flags&MS_PROPAGATION==0;
        if wants_source && source==0 { return Err(-22) }
        let src=if wants_source { Some(self.user_path(t,r,0,at,true,&mut sout)?) } else { None };
        let unsure=|x:&Resolved| x.trusted<x.len;
        if unsure(&target) || src.as_ref().is_some_and(unsure) {
            return match src {
                Some(s)=>self.canon(r,&[(0,None,true,&s,&sout[..]),(1,None,true,&target,&tout[..])]),
                None=>self.canon(r,&[(1,None,true,&target,&tout[..])]),
            }
        }
        if flags&MS_PROPAGATION!=0 { return Ok(Step::Reply(0)) }
        let tpath=&tout[..target.len];
        if flags&MS_REMOUNT!=0 { return Ok(Step::Reply(self.remount(ns,tpath,flags&MS_RDONLY!=0)?)) }
        if let Some(step)=self.check_target(r,&target,tpath,flags&MS_BIND==0)? { return Ok(step) }
        if flags&MS_BIND!=0 {
            let s=src.unwrap();
            if self.guest(target.mount) { target.node.ok_or(ENOENT)?; }
            else if target.mode<0 { return Err(target.mode) }
            if self.guest(s.mount) {
                let node=s.node.ok_or(ENOENT)?;
                return Ok(Step::Reply(self.bind_guest(ns,&s,node,&sout[..s.len],tpath,flags)?))
            }
            if self.alone {
                return if s.fs==Backend::Proc { self.bind_node(r,&s,&sout[..s.len],tpath,flags) } else { Err(ENOENT) }
            }
            return self.mount_python(r,&target,&tout,src.as_ref(),&sout,flags)
        }
        self.is_dir(&target)?;
        if flags&MS_MOVE!=0 { return Ok(Step::Reply(self.move_mount(ns,&sout[..src.unwrap().len],tpath)?)) }
        if fstype==0 { return Err(-22) }
        let mut ty=[0u8;32];
        let n=path(r.token,fstype,&mut ty)?;
        if &ty[..n]==b"nanolin.trust" {
            if ns!=0 || tpath!=b"/" || self.tables[t].dispatcher!=0 {return Err(EPERM)}
            return self.install_trust(r).map(Step::Reply)
        }
        if &ty[..n]==b"tmpfs" {
            return self.mount_tmpfs(ns,tpath,flags,r).map(Step::Reply)
        }
        if &ty[..n]==b"overlay" {
            return self.mount_overlay(t,r,tpath).map(Step::Reply)
        }
        let kind=if self.alone {synthetic::kind_of(&ty[..n]).or((self.tables[t].dispatcher!=0).then_some(0))}
            else {(&ty[..n]==b"proc").then_some(3)};
        // No other file systems exist without the service.
        if kind==Some(0) { return Err(-19) }
        if kind.is_some() && &ty[..n]==b"cgroup2" {
            return self.bind_node(r,&NOWHERE,b"/cgroup2//",tpath,flags&MS_RDONLY)
        }
        if let Some(kind)=kind {
            if matches!(&ty[..n],b"devtmpfs"|b"sysfs") && self.mount_of(ns,tpath).is_some_and(|m| rec(m).path()==tpath) {
                return Ok(Step::Reply(0))
            }
            self.changing(ns);
            self.drop_under(ns,tpath,true);
            let added=self.add_mount(ns,tpath,kind,0,(flags&MS_RDONLY) as u32);
            self.changing(ns);
            return Ok(Step::Reply(added.map(|_|0)?))
        }
        self.mount_python(r,&target,&tout,None,&sout,flags)
    }

    // Python builds the backend and reports it with NOTE_MOUNT.
    pub(super) fn mount_python(&mut self,r:&Request,target:&Resolved,tout:&[u8],src:Option<&Resolved>,sout:&[u8],flags:usize)->Result<Step,i64> {
        let s=self.stage(r)?;
        if self.guest(target.mount) {
            self.is_dir(target).or_else(|e| if flags&MS_BIND!=0 && e==ENOTDIR {Ok(())} else {Err(e)})?;
            self.stage_path(s,1,1,None,tout,target);
            head(s)[0]|=STAGE_GUEST_TARGET;
        } else if !target.raw {
            self.stage_path(s,1,1,None,tout,target);
        }
        if let Some(x)=src {
            // Recursive binds copy submounts from the canonical source.
            self.stage_path(s,0,0,None,sout,x);
        }
        head(s)[0]|=STAGE_MOUNT;
        head(s)[18]=flags as i64;
        Ok(Step::Proxy(Backend::Host,Some(s)))
    }

    pub(super) fn submounts(&self,ns:usize,from:&[u8])->Smallvec {
        self.mounts(ns).filter(|&m| matches_path(rec(m).path(),from) && rec(m).path()!=from).collect()
    }

    // Copies of the mounts below `from`, below `to` instead.
    pub(super) fn copy_below(&mut self,ns:usize,list:&Smallvec,from:&[u8],to:&[u8],ro:u32)->Result<(),i64> {
        for &m in list.iter() {
            let r=rec(m as usize);
            let suffix=&r.path()[from.len()..];
            let mut path=[0u8;PATH];
            let base=if to==b"/" {0} else {to.len()};
            if base+suffix.len()>MOUNT_PATH { return Err(ENAMETOOLONG) }
            path[..base].copy_from_slice(&to[..base]);
            path[base..base+suffix.len()].copy_from_slice(suffix);
            let (kind,backend,flags)=(r.kind,r.backend,r.flags|ro);
            self.add_mount(ns,&path[..base+suffix.len()],kind,backend,flags)?;
        }
        Ok(())
    }

    pub(super) fn bind_guest(&mut self,ns:usize,s:&Resolved,node:Node,from:&[u8],to:&[u8],flags:usize)->Reply {
        let source=rec(s.mount.unwrap());
        let kind=match s.view {
            Some(view) if source.path()!=from=>self.register_view(view)?,
            _=>source.kind,
        };
        let mut ro=source.flags | (flags&MS_RDONLY!=0) as u32*MOUNT_RO;
        if s.view.is_some_and(|v|v.lower()) {ro|=MOUNT_RO|BACKEND_RO}
        let list=if flags&MS_REC!=0 { self.submounts(ns,from) } else { Smallvec{items:[0;MOUNTS],n:0} };
        self.changing(ns);
        self.drop_under(ns,to,true);
        let done=self.add_mount(ns,to,kind,node.ino as u64,ro).and_then(|_| self.copy_below(ns,&list,from,to,ro));
        self.changing(ns);
        done.map(|_|0)
    }

    pub(super) fn remount(&mut self,ns:usize,path:&[u8],ro:bool)->Reply {
        let m=self.mounts(ns).find(|&m| rec(m).path()==path).ok_or(-22)?;
        let r=rec(m);
        if !ro && (r.flags&BACKEND_RO!=0 || (r.kind&255)<2 && !self.writable(kind_backend(r.kind))) { return Err(EACCES) }
        self.changing(ns);
        if ro { r.flags|=MOUNT_RO } else { r.flags&=!MOUNT_RO }
        self.changing(ns);
        Ok(0)
    }

    pub(super) fn move_mount(&mut self,ns:usize,from:&[u8],to:&[u8])->Reply {
        if from==b"/" || under(to,from) { return Err(-22) }
        if !self.mounts(ns).any(|m| rec(m).path()==from) { return Err(-22) }
        let moved:Smallvec=self.mounts(ns).filter(|&m| under(rec(m).path(),from)).collect();
        self.changing(ns);
        loop {
            let found=self.mounts(ns).find(|&m| under(rec(m).path(),to) && !moved.iter().any(|&x| x as usize==m));
            let Some(m)=found else { break };
            self.drop_mount(ns,m);
        }
        let mut result=Ok(0);
        for &m in moved.iter() {
            let r=rec(m as usize);
            let mut path=[0u8;PATH];
            let suffix=&r.path()[from.len()..];
            path[..to.len()].copy_from_slice(to);
            path[to.len()..to.len()+suffix.len()].copy_from_slice(suffix);
            if let Err(e)=self.rename_mount(m as usize,&path[..to.len()+suffix.len()]) { result=Err(e); }
        }
        self.changing(ns);
        result
    }

    // pivot_root: the mount at `new` becomes the root, the old root moves
    // to `old`, and the namespace's root and working directories follow.
    pub(super) fn pivot(&mut self,t:usize,new:&[u8],old:&[u8])->Reply {
        let ns=self.tns[self.fx(t)] as usize;
        if new==b"/" { return Err(EBUSY) }
        if !self.mounts(ns).any(|m| rec(m).path()==new) { return Err(-22) }
        if !under(old,new) { return Err(-22) }
        let mut keep=[0u8;PATH];
        let rel_len=old.len()-new.len();
        keep[..rel_len].copy_from_slice(&old[new.len()..]);
        let rel=&keep[..rel_len];
        let stacked=rel.is_empty();
        // Rebases a canonical path: below `new` it loses that prefix,
        // elsewhere it moves below `rel` (or goes, when stacking).
        let rebase=|path:&[u8],out:&mut [u8;PATH]|->Option<usize> {
            if under(path,new) {
                let s=&path[new.len()..];
                if s.is_empty() { out[0]=b'/'; return Some(1) }
                out[..s.len()].copy_from_slice(s);
                Some(s.len())
            } else if stacked { None } else {
                let s=if path==b"/" {&path[..0]} else {path};
                if rel.len()+s.len()>=PATH { return None }
                out[..rel.len()].copy_from_slice(rel);
                out[rel.len()..rel.len()+s.len()].copy_from_slice(s);
                Some(rel.len()+s.len())
            }
        };
        self.changing(ns);
        let all:Smallvec=self.mounts(ns).collect();
        for &m in all.iter() {
            let mut out=[0u8;PATH];
            // The public trust tree follows the new root.
            if self.trust_mount(m as usize) {continue}
            match rebase(rec(m as usize).path(),&mut out) {
                Some(n) if n<=MOUNT_PATH => { let _=self.rename_mount(m as usize,&out[..n]); }
                _ => self.drop_mount(ns,m as usize),
            }
        }
        let f=&mut nsrec(ns).flags;
        *f=if stacked {STACKED} else {0};
        self.changing(ns);
        for u in 0..GROUPS {
            if self.tables[u].group==0 || self.tns[u] as usize!=ns { continue }
            for at in [root_path(u),cwd(u)] {
                let mut out=[0u8;PATH];
                let n=rebase(stored(at),&mut out).unwrap_or_else(|| { out[0]=b'/'; 1 });
                store(at,&out[..n]);
            }
        }
        store(root_path(self.fx(t)),b"/");
        store(cwd(self.fx(t)),b"/");
        Ok(0)
    }

    // Python's reply to a mount: records of mounts to add.
    pub(super) fn mounted(&mut self,t:usize,s:usize) {
        let ns=self.tns[t] as usize;
        let flags=head(s)[18] as usize;
        let page=area(pending(s),PATH);
        let count=u64::from_le_bytes(page[..8].try_into().unwrap()) as usize;
        let mut source=[0u8;PATH];
        let src=stored(slot_base(s)+PATH);
        source[..src.len()].copy_from_slice(src);
        let source=&source[..src.len()];
        let list=if flags&(MS_BIND|MS_REC)==MS_BIND|MS_REC && !source.is_empty() { self.submounts(ns,source) } else { Smallvec{items:[0;MOUNTS],n:0} };
        self.changing(ns);
        let mut at=8;
        for k in 0..count {
            if at+24>PATH { break }
            let word=|i:usize| u64::from_le_bytes(page[i..i+8].try_into().unwrap());
            let (kind,mflags)=(word(at) as u32,(word(at)>>32) as u32);
            let backend=word(at+8);
            let len=word(at+16) as usize;
            if at+24+len>PATH { break }
            let mut path=[0u8;MOUNT_PATH];
            if len>MOUNT_PATH { break }
            path[..len].copy_from_slice(&page[at+24..at+24+len]);
            at+=24+len.div_ceil(8)*8;
            self.drop_under(ns,&path[..len],true);
            if self.add_mount(ns,&path[..len],kind,backend,mflags).is_err() { break }
            if k==0 && list.n>0 {
                let ro=mflags&MOUNT_RO;
                let _=self.copy_below(ns,&list,source,&path[..len],ro);
            }
        }
        self.changing(ns);
    }

    // Python's initial table, then the guest mounts, in the first namespace.
    pub(super) fn init_mounts(&mut self) {
        let page=area(INIT,65536);
        let word=|i:usize| u64::from_le_bytes(page[i..i+8].try_into().unwrap());
        self.changing(0);
        nsrec(0).id=word(0);
        let count=word(8) as usize;
        let mut at=16;
        let mut view=None;
        for _ in 0..count {
            let (kind,flags)=(word(at) as u32,(word(at)>>32) as u32);
            let backend=word(at+8);
            let len=word(at+16) as usize;
            if len>MOUNT_PATH || at+24+len>65536 { break }
            let mut path=[0u8;MOUNT_PATH];
            path[..len].copy_from_slice(&page[at+24..at+24+len]);
            at+=24+len.div_ceil(8)*8;
            if kind==6 {
                self.initial_layer(&mut view,backend,flags!=0).expect("initial overlay capacity");
                continue
            }
            let (kind,backend)=if kind==4 {
                self.initial_overlay(view.take().expect("empty overlay"),flags).expect("initial overlay")
            } else {(kind,backend)};
            let _=self.add_mount(0,&path[..len],kind,backend,flags);
        }
        self.changing(0);
    }
}
