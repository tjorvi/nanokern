use super::*;

// Path resolution. Canonical paths are namespace-absolute. Inside guest
// mounts each component is looked up. Elsewhere the walk is lexical, and
// only trusted (known canonical) up to a mount point or a directory above
// one: past that, a `..` or a guest mount could hide behind a host
// symlink, so Python walks the rest from the trusted prefix.
impl Vfs {
    pub(super) fn resolve(&mut self,t:usize,dirfd:usize,raw:&[u8],follow:bool,out:&mut [u8;PATH])->Result<Resolved,i64> {
        if raw.is_empty() { return Err(ENOENT) }
        let base:&[u8]=if raw[0]==b'/' { stored(root_path(self.fx(t))) } else {
            let fd=dirfd as u32 as i32;
            if fd==AT_FDCWD { stored(cwd(self.fx(t))) } else {
                if fd<0 { return Err(EBADF) }
                let f=self.files[self.tables[t].index(fd as usize)?];
                if f.dir==0 {
                    // Python resolves against its own description.
                    if f.backend.proxy() { return Ok(Resolved{raw:true,..NOWHERE}) }
                    return Err(ENOTDIR)
                }
                stored(dir_path(f.dir))
            }
        };
        let len=base.len();
        out[..len].copy_from_slice(base);
        self.resolve_at(t,out,len,false,raw,follow)
    }

    // Whether only calls to this server change what is under a mount.
    fn steady(&self,m:Option<usize>)->bool {
        m.is_some_and(|m| self.view(m).is_none() && match kind_backend(rec(m).kind) {
            Backend::Tmp(_)=>true,
            Backend::NanoFs(id)=>!self.nanofs[id as usize].shared,
            _=>false,
        })
    }

    // Lets the kernel answer a call like this one: an absolute path that
    // leads nowhere, or not to a symlink, in our own volumes. For a caller
    // with the first root and no checks to pass, so its mounts are all that
    // sets it apart. Whatever changes a name, a mount or who a caller is
    // calls abi::forget.
    pub(super) fn remember(&self,t:usize,r:&Request,e:i64) {
        let matter=match r.number {
            56 if r.args[2]&0o100==0 => 1, // openat's flags
            48 => 1,
            78|79 => 2, // a size, or flags
            _=>return,
        };
        let creds=&self.tables[t].creds;
        let fs=self.caller.1;
        if !(e==ENOENT || e==ENOTDIR || e==EINVAL && r.number==78) || !self.asked.1 || self.asked.0[0]==0
            || !self.alone || creds.fs.0!=0 || creds.real.0!=0 || stored(root_path(fs))!=b"/" { return }
        abi::remember(r.token,r.number,self.tns[fs] as usize,matter,[r.args[2],r.args[3]],&self.asked.0,e as usize);
    }

    // Resolves `raw` from the canonical path in out[..len].
    pub(super) fn resolve_at(&mut self,t:usize,out:&mut [u8;PATH],mut len:usize,mut touched:bool,raw:&[u8],follow:bool)->Result<Resolved,i64> {
        let ns=self.tns[self.fx(t)] as usize;
        let slash=raw.ends_with(b"/");
        let mut work_uninit=core::mem::MaybeUninit::<[u8;PATH]>::uninit();
        let work=unsafe { &mut *work_uninit.as_mut_ptr() };
        work[..raw.len()].copy_from_slice(raw);
        let (mut pos,mut end)=(0,raw.len());
        let mut trusted=len;
        let mut m=self.mount_of(ns,&out[..len]);
        let mut leaf_mount=self.guest(m) && !self.mount_related(ns,&out[..len]);
        let bound=self.tables[t].dispatcher!=0;
        let synthetic=|m:Option<usize>| bound && synthetic::mounted(m);
        if self.guest(m) { touched=true; }
        self.asked.1&=self.trust==0 && self.steady(m);
        let mut view=None;
        let mut node:Option<Node>=None; // Of out[..len], inside a guest mount
        let (mut parent,mut found,mut exact)=(0,None,false);
        let mut links=0;
        let mut handoff=false;
        loop {
            // A dirfd, cwd or ".." can start inside a directory supplied
            // entirely by the fallback, with no inode in the image.
            if self.trust!=0 && node.is_none() && len>1 && trusted==len
                && let Some(mi)=m.filter(|_|self.guest(m))
                && let Some((source,extra))=self.trust_path(t,&out[..len])
                && matches!(self.walk_mount(mi,&out[..len]),Err(ENOENT)) {
                m=Some(source);
                leaf_mount=true;
                view=None;
                node=Some(self.node(extra.fs,extra.ino)?);
                (parent,found,exact)=(0,node,true);
            }
            while pos<end && work[pos]==b'/' { pos+=1 }
            if pos==end { break }
            let start=pos;
            while pos<end && work[pos]!=b'/' { pos+=1 }
            let n=pos-start;
            if n>255 { return Err(ENAMETOOLONG) }
            let name=&work[start..pos];
            let last=work[pos..end].iter().all(|&b| b==b'/');
            // Search precedes even "." and ".." and crossing a mount.
            if self.alone && self.guest(m) && self.tables[t].creds!=credentials::ROOT {
                let dir=match node {
                    Some(dir)=>dir,
                    None=>self.walk_mount(m.unwrap(),&out[..len])?.0,
                };
                if !dir.dir() { return Err(ENOTDIR) }
                self.check_mode(t,self.backend_of(m),dir.ino,1)?;
            }
            if name==b"." { continue }
            exact=false;
            let untrusted=trusted<len;
            if name==b".." && !untrusted {
                if &out[..len]==stored(root_path(self.fx(t))) { continue }
                while len>1 && out[len-1]!=b'/' { len-=1 }
                if len>1 { len-=1 }
                trusted=len;
                node=None;
                m=self.mount_of(ns,&out[..len]);
                leaf_mount=self.guest(m) && !self.mount_related(ns,&out[..len]);
                if self.guest(m) { touched=true; }
                continue
            }
            let before=len;
            let prev=m;
            if before+n+1>=PATH { return Err(ENAMETOOLONG) }
            if before!=1 { out[len]=b'/'; len+=1; }
            out[len..len+n].copy_from_slice(name);
            len+=n;
            if !leaf_mount {
                m=self.mount_of(ns,&out[..len]);
                if self.guest(m) && !self.mount_related(ns,&out[..len]) { leaf_mount=true; }
            }
            self.asked.1&=self.steady(m);
            if name==b".." || untrusted && (self.guest(m) || m!=prev) {
                // Python walks the rest from what is known.
                len=before;
                let rest=&work[start..end];
                if len+1+rest.len()>=PATH { return Err(ENAMETOOLONG) }
                out[len]=b'/';
                out[len+1..len+1+rest.len()].copy_from_slice(rest);
                len+=1+rest.len();
                handoff=true;
                break
            }
            if !leaf_mount && !last && !untrusted && self.mount_ahead(ns,&out[..len],&work[pos..end]) {
                trusted=len;
                node=None;
                view=None;
                continue
            }
            if synthetic(m) {
                trusted=len;
                node=None;
                view=None;
                continue
            }
            // Synthetic devices have no directory entry in a layered root.
            if last && !bound && &out[..before]==b"/dev" && self.guest(m)
                && (name==b"ptmx" || DEVICES.iter().any(|d|d.2==name)) {
                return Ok(Resolved{len,trusted:len,raw:false,slash,..NOWHERE})
            }
            if !self.guest(m) {
                node=None;
                if !untrusted && self.mount_related(ns,&out[..len]) { trusted=len; }
                continue
            }
            touched=true;
            let mi=m.unwrap();
            let mut fs=self.backend_of(m);
            if len==rec(mi).len as usize {
                let root=self.node(fs,rec(mi).backend as i64)?;
                view=self.view(mi);
                node=Some(root);
                (parent,found,exact)=(0,Some(root),true);
                trusted=len;
                continue
            }
            let dir=match node {
                Some(p) if prev==m => p,
                _=>{
                    let (parent,at)=self.walk_mount(mi,&out[..before])?;
                    view=at;
                    parent
                }
            };
            if !dir.dir() { return Err(ENOTDIR) }
            let mut next=None;
            let child=if let Some(parents)=view {
                self.layer_child(parents,name).map(|(n,v)| {
                    fs=v.backend();
                    next=Some(v);
                    n
                })
            } else {self.lookup_name(fs,dir.ino,name)};
            // Container names win over the trust layer. DNS is configured
            // by the gateway even when the image shipped a resolv.conf.
            if self.trust!=0 && (matches!(child,Err(ENOENT)) || name==b"resolv.conf")
                && let Some((source,extra))=self.trust_path(t,&out[..len]) {
                let child=self.node(extra.fs,extra.ino)?;
                m=Some(source);
                leaf_mount=true;
                view=None;
                node=Some(child);
                trusted=len;
                (parent,found,exact)=(0,node,true);
                continue
            }
            match child {
                Err(ENOENT) if last => { (parent,found,exact)=(dir.ino,None,true); node=None; trusted=len; }
                Err(e) => return Err(e),
                Ok(child) if child.link() && (!last || follow || slash) => {
                    links+=1;
                    if links>40 { return Err(ELOOP) }
                    let size=self.call(fs,INFO,child.ino,0,0,0)? as usize;
                    let rest=end-pos;
                    if size==0 { return Err(ENOENT) }
                    if size+1+rest>=PATH { return Err(ENAMETOOLONG) }
                    let mut next_uninit=core::mem::MaybeUninit::<[u8;PATH]>::uninit();
                    let next=unsafe { &mut *next_uninit.as_mut_ptr() };
                    next[..size].copy_from_slice(&self.buf.0[88..88+size]);
                    next[size]=b'/';
                    next[size+1..size+1+rest].copy_from_slice(&work[pos..end]);
                    work[..size+1+rest].copy_from_slice(&next[..size+1+rest]);
                    (pos,end)=(0,size+1+rest);
                    if work[0]==b'/' {
                        let root=stored(root_path(self.fx(t)));
                        len=root.len();
                        out[..len].copy_from_slice(root);
                        node=None;
                        m=self.mount_of(ns,&out[..len]);
                        leaf_mount=self.guest(m) && !self.mount_related(ns,&out[..len]);
                    } else {
                        len=before;
                        node=Some(dir);
                        m=Some(mi);
                    }
                    trusted=len;
                }
                Ok(child) => {
                    view=next;
                    node=Some(child);
                    trusted=len;
                    if last { (parent,found,exact)=(dir.ino,Some(child),true); }
                }
            }
        }
        if synthetic(m) {
            return Ok(Resolved{fs:Backend::Proc,mount:m,len,trusted:len,raw:false,slash,..NOWHERE})
        }
        if handoff || !self.guest(m) {
            let fs=self.backend_of(self.mount_of(ns,&out[..trusted.min(len)]));
            return Ok(Resolved{fs,mount:m,len,trusted,raw:!touched,slash,..NOWHERE})
        }
        let mi=m.unwrap();
        let mut fs=self.backend_of(m);
        if !exact {
            let top=rec(mi).len as usize;
            let (node,at)=self.walk_mount(mi,&out[..len])?;
            found=Some(node);
            view=at;
            parent=if len==top {0} else {
                let i=out[..len].iter().rposition(|&b|b==b'/').unwrap();
                self.walk_mount(mi,&out[..i.max(1)])?.0.ino
            };
        }
        if slash && found.is_some_and(|n| !n.dir()) { return Err(ENOTDIR) }
        let ro=rec(mi).flags&MOUNT_RO!=0 || !self.writable(fs);
        if found.is_none() {view=None}
        if let Some(v)=view {fs=v.backend()}
        Ok(Resolved{fs,view,mount:m,len,trusted:len,parent,node:found,raw:false,slash,ro,mode:0})
    }

    // A canonical path inside guest mount m.
    pub(super) fn walk_mount(&mut self,m:usize,name:&[u8])->Result<(Node,Option<overlay::View>),i64> {
        if self.view(m).is_some() {return self.overlay_walk(m,name,false).map(|(n,v)|(n,Some(v)))}
        let fs=kind_backend(rec(m).kind);
        let mut node=self.node(fs,rec(m).backend as i64)?;
        let top=rec(m).len as usize;
        for part in name[top.min(name.len())..].split(|&b|b==b'/') {
            if part.is_empty() {continue}
            if !node.dir(){return Err(ENOTDIR)}
            node=self.lookup_name(fs,node.ino,part)?;
        }
        Ok((node,None))
    }

    // The path argument `arg`: Python's redirect for it if it left one,
    // else the caller's string.
    pub(super) fn user_path(&mut self,t:usize,r:&Request,arg:usize,dirfd:usize,follow:bool,out:&mut [u8;PATH])->Result<Resolved,i64> {
        let addr=r.args[arg];
        if let Some(k)=(0..2).find(|&k| self.rlen[k]>0 && self.rva[k]==addr) {
            let (base,len)=(self.rbase[k],self.rlen[k]);
            out[..base].copy_from_slice(&self.rbuf[k][..base]);
            let mut rest=[0u8;PATH];
            let n=len-base;
            rest[..n].copy_from_slice(&self.rbuf[k][base..len]);
            let mode=self.rmode[k];
            self.rlen[k]=0;
            let mut res=self.resolve_at(t,out,base,true,&rest[..n],follow)?;
            res.mode=mode;
            return Ok(res)
        }
        let mut raw_uninit=core::mem::MaybeUninit::<[u8;PATH]>::uninit();
        let raw=unsafe { &mut *raw_uninit.as_mut_ptr() };
        let len=path(r.token,addr,raw)?;
        if let Some(res)=self.magic_fd(t,&raw[..len],follow,out) { return res }
        // Opening, running, inspecting or bind-mounting the program.
        if matches!(r.number,40|48|56|79|221|281|291|439) {
            if let Some(res)=self.magic_exe(t,&raw[..len],follow,out) { return res }
        }
        if len<88 && raw[0]==b'/' {
            self.asked=([0;88],true);
            self.asked.0[..len].copy_from_slice(&raw[..len]);
        }
        let res=self.resolve(t,dirfd,&raw[..len],follow,out)?;
        if self.tables[t].dispatcher==0 || res.fs!=Backend::Proc { return Ok(res) }
        // The same magic links can be reached via a dirfd or a disk symlink.
        let mut name=[0u8;PATH];
        let (n,..)=self.node_name(&res,&out[..res.len],&mut name)?;
        let name=&name[..n];
        let alias:&[u8]=match name {
            b"/dev/stdin" if follow=>b"/proc/self/fd/0",
            b"/dev/stdout" if follow=>b"/proc/self/fd/1",
            b"/dev/stderr" if follow=>b"/proc/self/fd/2",
            b"/dev/fd" if follow=>b"/proc/self/fd",
            _=>name,
        };
        let mut renamed=alias!=name;
        let len=if let Some(rest)=alias.strip_prefix(b"/dev/fd/") {
            renamed=true;
            let prefix=b"/proc/self/fd/";
            let len=prefix.len()+rest.len();
            if len>=PATH {return Err(ENAMETOOLONG)}
            raw[..prefix.len()].copy_from_slice(prefix);
            raw[prefix.len()..len].copy_from_slice(rest);
            len
        } else {
            raw[..alias.len()].copy_from_slice(alias);
            alias.len()
        };
        let path=&raw[..len];
        if let Some(result)=self.magic_fd(t,path,follow,out) { return result }
        if let Some(result)=self.magic_exe(t,path,follow,out) { return result }
        if !renamed { return Ok(res) }
        out[..len].copy_from_slice(path);
        Ok(Resolved{mount:None,parent:0,len,trusted:len,..res})
    }

    // /proc/self, /proc/thread-self, /proc/<pid> and /proc/<pid>/task/<tid>.
    fn proc_target<'a>(&self,t:usize,raw:&'a [u8])->Option<(usize,&'a [u8])> {
        let rest=raw.strip_prefix(b"/proc/")?;
        if let Some(after)=rest.strip_prefix(b"self/").or_else(|| rest.strip_prefix(b"thread-self/")) {
            return Some((t,after))
        }
        let slash=rest.iter().position(|&b|b==b'/')?;
        let pid_bytes=&rest[..slash];
        if pid_bytes.is_empty() || pid_bytes.len()>10 || !pid_bytes.iter().all(u8::is_ascii_digit) { return None }
        let mut pid:u64=0;
        for &b in pid_bytes { pid=pid*10+(b-b'0') as u64; }
        let pid=u32::try_from(pid).ok()?;
        let mut after=&rest[slash+1..];
        if let Some(task)=after.strip_prefix(b"task/") {
            let s=task.iter().position(|&b|b==b'/')?;
            if s==0 || s>10 || !task[..s].iter().all(u8::is_ascii_digit) { return None }
            after=&task[s+1..];
        }
        let group=self.pid_from(t,pid) as usize;
        if group==0 { return None }
        let owner=self.tables.iter().position(|x|x.group==group)?;
        Some((owner,after))
    }

    // /proc/{self,thread-self,<pid>[/task/<tid>]}/fd/N names the file a guest
    // descriptor opened, as the kernel follows that magic link. runc
    // mounts onto such paths and reopens handles via thread-self dirfds.
    pub(super) fn magic_fd(&mut self,t:usize,raw:&[u8],follow:bool,out:&mut [u8;PATH])->Option<Result<Resolved,i64>> {
        let (owner,after)=self.proc_target(t,raw)?;
        let rest=after.strip_prefix(b"fd/")?;
        let end=rest.iter().position(|&b|b==b'/').unwrap_or(rest.len());
        if end==0 || end>4 || !rest[..end].iter().all(u8::is_ascii_digit) { return None }
        let fd=rest[..end].iter().fold(0usize,|n,&b|n*10+(b-b'0') as usize);
        let tail=&rest[end..];
        // The link itself, without following, is Python's /proc entry.
        if tail.is_empty() && !follow { return None }
        if owner!=t && self.tables[t].creds.fs.0!=0 && self.tables[t].creds.fs.0!=self.tables[owner].creds.fs.0 {
            return Some(Err(EACCES))
        }
        if self.tables[t].dispatcher!=0 && follow && tail.is_empty() {
            let Ok(i)=self.tables[owner].index(fd) else {return Some(Err(ENOENT))};
            // Terminals and the log have names here, unlike pipes.
            let named=self.files[i].backend==Backend::Ipc && stored(fd_path(i)).first()==Some(&b'/');
            if i==1 || named || self.files[i].backend==Backend::Proc {
                let name=if i==1 {b"/dev/console" as &[u8]} else {stored(fd_path(i))};
                let len=name.len();
                out[..len].copy_from_slice(name);
                let parent=if self.files[i].backend==Backend::Proc && i>2 {i as i64} else {0};
                return Some(Ok(Resolved{fs:Backend::Proc,parent,len,trusted:len,raw:false,..NOWHERE}))
            }
        }
        let i=self.guest_fd(owner,fd)?;
        if self.files[i].backend==Backend::Ipc && follow && tail.is_empty() {
            return Some(Ok(Resolved{fs:Backend::Ipc,mount:Some(i),raw:false,..NOWHERE}))
        }
        let name=stored(fd_path(i));
        if name.first()!=Some(&b'/') || name.len()>=PATH { return None }
        let base=name.len();
        out[..base].copy_from_slice(name);
        let found=self.resolve_at(t,out,base,true,tail,follow);
        if !tail.is_empty() { return Some(found) }
        // The link leads to the descriptor's file even where its path no
        // longer does, as after runc's pivot_root it reopens its exec FIFO.
        let f=self.files[i];
        if matches!(&found,Ok(res) if res.fs==f.backend && res.node.is_some_and(|n|n.ino==f.ino)) { return Some(found) }
        if f.backend.proxy() || matches!(f.backend,Backend::Notify|Backend::Ipc) { return Some(found) }
        let node=match self.node(f.backend,f.ino) { Ok(n)=>n, Err(_)=>return Some(found) };
        let ns=self.tns[self.fx(t)] as usize;
        let mount=self.mounts(ns).find(|&m| matches!(rec(m).kind&255,0|1|7) && kind_backend(rec(m).kind)==f.backend);
        Some(Ok(Resolved{fs:f.backend,view:f.view,node:Some(node),mount,ro:f.flags&VIA_RO!=0,
            len:base,trusted:base,raw:false,..NOWHERE}))
    }

    // /proc/self/exe (and /proc/<pid>/exe) names the program itself, even once
    // its path is gone, as runc's cloned copy of itself relies on.
    pub(super) fn magic_exe(&mut self,t:usize,raw:&[u8],follow:bool,out:&mut [u8;PATH])->Option<Result<Resolved,i64>> {
        if !follow { return None }
        let (owner,after)=self.proc_target(t,raw)?;
        if after!=b"exe" { return None }
        if owner!=t && self.tables[t].creds.fs.0!=0 && self.tables[t].creds.fs.0!=self.tables[owner].creds.fs.0 {
            return Some(Err(EACCES))
        }
        let (fs,ino,ro)=self.exe[owner];
        if ino==0 { return None }
        let node=match self.node(fs,ino) { Ok(n)=>n, Err(_)=>return None };
        out[..raw.len()].copy_from_slice(raw);
        // A bind mount takes its backend and flags from a mount of it.
        let ns=self.tns[self.fx(t)] as usize;
        let mount=self.mounts(ns).find(|&m| matches!(rec(m).kind&255,0|1|7) && kind_backend(rec(m).kind)==fs);
        Some(Ok(Resolved{fs,node:Some(node),mount,ro,len:raw.len(),trusted:raw.len(),raw:false,..NOWHERE}))
    }

    // Python's redirects for this call, if they match it.
    pub(super) fn take_redirect(&mut self,r:&Request)->Result<(),i64> {
        self.rlen=[0;2];
        self.redirect_lengths=[0;2];
        let slot=self.probe_slot(r.tid).ok();
        self.start_query(r,slot);
        let Some(s)=slot else {return Ok(())};
        let h=head(s);
        let flags=h[0];
        if flags==hostfs::QUERY {return Ok(())}
        h[0]&=!(REDIRECT0|REDIRECT1);
        if flags&(REDIRECT0|REDIRECT1)==0 || h[9]!=r.number as i64 { self.rcount[s]=0; return Ok(()) }
        self.rcount[s]+=1;
        if self.rcount[s]>40 { self.rcount[s]=0; return Err(ELOOP) }
        for k in 0..2 {
            if flags&(REDIRECT0<<k)==0 { continue }
            let at=slot_base(s)+(1+k)*PATH;
            let a=area(at,PATH);
            let base=a.iter().position(|&b| b==0).unwrap_or(0);
            let rest=a[base+1..].iter().position(|&b| b==0).unwrap_or(0);
            if base==0 || base+rest>=PATH { continue }
            self.rbuf[k][..base].copy_from_slice(&a[..base]);
            self.rbuf[k][base..base+rest].copy_from_slice(&a[base+1..base+1+rest]);
            self.rbase[k]=base;
            self.rlen[k]=base+rest;
            self.redirect_lengths[k]=base+rest;
            self.rva[k]=h[10+k] as usize;
            self.rmode[k]=h[if k==0 {13} else {16}];
        }
        Ok(())
    }
}
