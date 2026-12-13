use super::*;

// Mount namespaces. Each lists its mounts by canonical path; a path belongs
// to its longest matching mount point. Records live in the grant, where
// Python reads them to walk host paths. A namespace's generation is odd
// while its records change.
impl Vfs {
    pub(super) fn mount_of(&self,ns:usize,path:&[u8])->Option<usize> {
        let (mut best,mut length)=(None,0);
        let mut i=self.nshead[ns];
        while i!=0 {
            let m=(i-1) as usize;
            let p=rec(m).path();
            if under(path,p) && (best.is_none() || p.len()>length) { best=Some(m); length=p.len(); }
            i=self.mnext[m];
        }
        best
    }

    pub(super) fn mounts(&self,ns:usize)->impl Iterator<Item=usize>+'_ {
        let mut i=self.nshead[ns];
        core::iter::from_fn(move || {
            if i==0 { return None }
            let m=(i-1) as usize;
            i=self.mnext[m];
            Some(m)
        })
    }

    // A mount point or a directory above one: canonical when mounted.
    pub(super) fn mount_related(&self,ns:usize,path:&[u8])->bool {
        self.mounts(ns).any(|m| under(rec(m).path(),path))
    }

    // Mount paths are canonical. When the remaining components name a
    // deeper mount directly, its ancestors need no backend lookups. In
    // particular a guest volume stays local under a host-backed root.
    pub(super) fn mount_ahead(&self,ns:usize,prefix:&[u8],rest:&[u8])->bool {
        self.mounts(ns).any(|i| {
            let Some(tail)=rec(i).path().strip_prefix(prefix) else {return false};
            tail.starts_with(b"/") && under(rest,tail)
        })
    }

    pub(super) fn guest(&self,m:Option<usize>)->bool { m.is_some_and(|m| matches!(rec(m).kind&255,0|1|4)) }

    pub(super) fn backend_of(&self,m:Option<usize>)->Backend {
        let Some(m)=m else {return Backend::Host};
        match self.view(m) {
            Some(view)=>view.backend(),
            None=>kind_backend(rec(m).kind),
        }
    }

    pub(super) fn layer_root(&mut self,t:usize,name:&[u8])->Result<(overlay::View,bool),i64> {
        if name.len()>=PATH {return Err(ENAMETOOLONG)}
        let mut out=[0;PATH];
        let res=self.resolve(t,AT_FDCWD as usize,name,true,&mut out)?;
        if res.fs.proxy() {
            let (fs,ino)=self.host_layer(&res,&out[..res.len])?;
            let ro=rec(res.mount.unwrap()).flags&(MOUNT_RO|BACKEND_RO)!=0;
            return Ok((overlay::View::single(Location{fs,ino}),ro))
        }
        self.is_dir(&res)?;
        let root=Location{fs:res.fs,ino:res.node.ok_or(ENOENT)?.ino};
        Ok((res.view.unwrap_or(overlay::View::single(root)),res.ro))
    }

    pub(super) fn changing(&self,ns:usize) {
        let g=&mut nsrec(ns).generation;
        unsafe { core::ptr::write_volatile(g,*g+1); }
        barrier();
    }

    pub(super) fn add_mount(&mut self,ns:usize,path:&[u8],kind:u32,backend:u64,flags:u32)->Result<usize,i64> {
        if path.len()>MOUNT_PATH { return Err(ENAMETOOLONG) }
        let m=(0..MOUNTS).find(|&i| rec(i).ns==0).ok_or(ENOMEM)?;
        self.mount_id+=1;
        let r=rec(m);
        r.flags=flags; r.backend=backend; r.id=self.mount_id; r.parent=0;
        r.len=path.len() as u32; r.kind=kind;
        r.path[..path.len()].copy_from_slice(path);
        r.ns=ns as u32+1;
        if let Backend::Tmp(id)=kind_backend(kind) { self.tmp[id as usize].mounts+=1; }
        if let Some(i)=overlay::index(kind) { self.stack_refs[i]+=1; }
        // Append, so a listing keeps mount order.
        self.mnext[m]=0;
        let tail=self.mounts(ns).last();
        match tail {
            Some(tail)=>self.mnext[tail]=m as u16+1,
            None=>self.nshead[ns]=m as u16+1,
        }
        Ok(m)
    }

    pub(super) fn drop_mount(&mut self,ns:usize,m:usize) {
        let next=self.mnext[m];
        if self.nshead[ns]==m as u16+1 { self.nshead[ns]=next; }
        else {
            let p=self.mounts(ns).find(|&p| self.mnext[p]==m as u16+1);
            if let Some(p)=p { self.mnext[p]=next; }
        }
        if let Backend::Tmp(id)=kind_backend(rec(m).kind) {
            self.tmp[id as usize].mounts-=1;
            self.reap |= self.tmp[id as usize].mounts==0;
        }
        if let Some(i)=overlay::index(rec(m).kind) {
            self.stack_refs[i]-=1;
            self.reap |= self.stack_refs[i]==0;
        }
        rec(m).ns=0;
    }

    // Mounts at or below `path`, or strictly below.
    pub(super) fn drop_under(&mut self,ns:usize,path:&[u8],itself:bool) {
        loop {
            let found=self.mounts(ns).find(|&m| under(rec(m).path(),path) && (itself || rec(m).path()!=path));
            let Some(m)=found else { break };
            self.drop_mount(ns,m);
        }
    }

    pub(super) fn rename_mount(&mut self,m:usize,path:&[u8])->Result<(),i64> {
        if path.len()>MOUNT_PATH { return Err(ENAMETOOLONG) }
        let r=rec(m);
        r.path[..path.len()].copy_from_slice(path);
        r.len=path.len() as u32;
        Ok(())
    }

    pub(super) fn ns_index(&self,id:u64)->Option<usize> {
        (0..NSES).find(|&n| nsrec(n).id==id && (n==0 || self.nsrefs[n]>0))
    }

    pub(super) fn copy_ns(&mut self,from:usize,id:u64)->Option<usize> {
        let n=(1..NSES).find(|&n| self.nsrefs[n]==0 && self.nshead[n]==0)?;
        self.changing(n);
        nsrec(n).id=id;
        nsrec(n).flags=nsrec(from).flags;
        let list:Smallvec=self.mounts(from).collect();
        for &m in list.iter() {
            let r=rec(m as usize);
            let mut path=[0u8;MOUNT_PATH];
            let len=r.len as usize;
            path[..len].copy_from_slice(r.path());
            if self.add_mount(n,&path[..len],r.kind,r.backend,r.flags).is_err() { break }
        }
        self.changing(n);
        Some(n)
    }

    pub(super) fn set_ns(&mut self,t:usize,n:usize) {
        let old=self.tns[t] as usize;
        self.nsrefs[n]+=1;
        self.tns[t]=n as u16;
        grec(t)[1]=n as u64;
        self.release_ns(old);
    }

    pub(super) fn release_ns(&mut self,n:usize) {
        self.nsrefs[n]=self.nsrefs[n].saturating_sub(1);
        if self.nsrefs[n]>0 || n==0 { return }
        self.changing(n);
        loop {
            let first=self.mounts(n).next();
            let Some(m)=first else { break };
            self.drop_mount(n,m);
        }
        nsrec(n).id=0;
        self.changing(n);
    }
}
