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

    pub(super) fn guest(&self,m:Option<usize>)->bool { m.is_some_and(|m| matches!(rec(m).kind&255,0|1|4|7)) }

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
        abi::forget();
        unsafe { core::ptr::write_volatile(g,*g+1); }
        barrier();
    }

    pub(super) fn add_mount(&mut self,ns:usize,path:&[u8],kind:u32,backend:u64,flags:u32)->Result<usize,i64> {
        if path.len()>MOUNT_PATH { return Err(ENAMETOOLONG) }
        abi::forget();
        let m=(0..MOUNTS).find(|&i| rec(i).ns==0).ok_or(ENOMEM)?;
        self.mount_id+=1;
        let r=rec(m);
        r.flags=flags; r.backend=backend; r.id=self.mount_id; r.parent=0;
        r.len=path.len() as u32; r.kind=kind;
        r.path[..path.len()].copy_from_slice(path);
        r.ns=ns as u32+1;
        if let Backend::Tmp(id)=kind_backend(kind) { self.tmp[id as usize].mounts+=1; }
        synthetic::count_root(kind,backend,true);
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
        abi::forget();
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
        synthetic::count_root(rec(m).kind,rec(m).backend,false);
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
        abi::forget();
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
            if self.add_mount(n,&path[..len],r.kind,r.backend,r.flags).is_err() {
                // A partial copy could lose a read-only mount or trust layer.
                self.drop_under(n,b"/",true);
                nsrec(n).id=0;
                self.changing(n);
                return None
            }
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

    // Private fcntl for the dispatcher: a thread leaves the mounts, root and
    // working directory it shares with its process's others, as with
    // CLONE_FS (1), also gets a copy of the mounts under a new number (2),
    // joins a namespace (3), or has exited (4). It moves to a network
    // namespace (5), or starts with private loopback (6). Only the
    // dispatcher knows whether the process has other threads.
    pub(super) fn edit_ns(&mut self,r:&Request)->Reply {
        abi::forget();
        let [group,_,op,tid,id,alone]=r.args;
        let t=self.tables.iter().position(|x|x.group==group && group!=0 &&
            x.dispatcher==r.group && r.group!=0).ok_or(EPERM)?;
        if op==5 { return self.set_net(t,tid,id as u32,alone!=0) }
        if op==6 { return self.private_network(t) }
        let mut c=self.fs_of(t,tid);
        if op==4 {
            self.forget_nets(group,Some(tid));
            if c!=t { self.thread_fs(group,tid,false); }
            return Ok(0)
        }
        let found=if op==3 {Some(self.ns_index(id as u64).ok_or(-22)?)} else {None};
        if c==t && alone==0 {
            if self.tables.iter().all(|x|x.group!=0) { return Err(EAGAIN) }
            self.thread_fs(group,tid,true);
            c=self.fs_of(t,tid);
        }
        if op==1 { return Ok(0) }
        let n=match found { Some(n)=>n, None=>self.copy_ns(self.tns[c] as usize,id as u64).ok_or(-28)? };
        self.set_ns(c,n);
        if op==3 { store(root_path(c),b"/"); store(cwd(c),b"/"); }
        Ok(0)
    }

    // Group `arg` moves to mount namespace `id`, or a copy of t's under it.
    pub(super) fn notice_ns(&mut self,arg:usize,t:usize,id:usize) {
        abi::forget();
        let (target,id)=(self.table(arg),id as u64);
        let n=match self.ns_index(id) {
            Some(n)=>Some(n),
            None=>self.copy_ns(self.tns[if self.alone {target} else {t}] as usize,id),
        };
        if let Some(n)=n { self.set_ns(target,n); }
    }

    // What processes in deeper PID namespaces call each other. The table is
    // the supervisor's (handoff.rs).
    fn pids(&self)->&'static [crate::handoff::Pid] {
        use crate::handoff::{PIDS,Pid};
        let used=unsafe { core::ptr::read_volatile((GRANT+PIDS) as *const u32) } as usize;
        unsafe { core::slice::from_raw_parts((GRANT+PIDS+16) as *const Pid,used) }
    }

    fn pid_space(&self,t:usize)->u32 {
        let group=self.tables[t].group as u32;
        self.pids().iter().find(|p|p[0]==group && p[3]!=0).map_or(0,|p|p[1])
    }

    // Process `pid` as table t's process knows it, zero if it does not.
    pub(super) fn pid_for(&self,t:usize,pid:u32)->u32 {
        let space=self.pid_space(t);
        if space==0 { return pid }
        self.pids().iter().find(|p|p[0]==pid && p[1]==space && pid!=0).map_or(0,|p|p[2])
    }

    // The process that table t's process calls `number`, zero if none.
    pub(super) fn pid_from(&self,t:usize,number:u32)->u32 {
        let space=self.pid_space(t);
        if space==0 { return number }
        self.pids().iter().find(|p|p[0]!=0 && p[1]==space && p[2]==number).map_or(0,|p|p[0])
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
