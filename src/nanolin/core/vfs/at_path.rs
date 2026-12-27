// Calls on a resolved path: open, create, stat, rename and friends.

use super::*;

impl Vfs {
    pub(super) fn at_path(&mut self,t:usize,r:&Request,mut res:Resolved,out:&[u8;PATH],arg:usize,dirfd:Option<usize>)->Result<Step,i64> {
        let n=r.number;
        let [a,b,c,d,e,_]=r.args;
        // Two-path calls resolve their destination too.
        if matches!(n,37|38|276) {
            let mut out2_uninit=core::mem::MaybeUninit::<[u8;PATH]>::uninit();
            let out2=unsafe { &mut *out2_uninit.as_mut_ptr() };
            let mut dest=self.user_path(t,r,3,c,false,out2)?;
            let guest=!res.fs.proxy() || !dest.fs.proxy();
            if guest && res.mount!=dest.mount || res.fs.proxy()!=dest.fs.proxy() { return Err(EXDEV) }
            if res.fs.proxy() {
                if let Some(step)=self.host_path(t,r,&res,out,arg,Some((&dest,out2)))? {return Ok(step)}
                let s=self.stage(r)?;
                if !(res.raw && dest.raw) {
                    self.stage_path(s,0,1,Some(0),&out[..],&res);
                    self.stage_path(s,1,3,Some(2),&out2[..],&dest);
                }
                return Ok(Step::Proxy(res.fs,Some(s)))
            }
            if let Some(m)=res.mount.filter(|&m|self.view(m).is_some()) {
                let (from,to)=(&out[..res.len],&out2[..dest.len]);
                self.overlay_pair(m,r,&mut res,from,&mut dest,to)?;
                if matches!(res.fs,Backend::Remote(_)) {
                    return self.host_path(t,r,&res,out,arg,Some((&dest,out2)))?.ok_or(EOPNOTSUPP)
                }
            }
            if res.ro || dest.ro { return Err(EROFS) }
            if n!=37 { self.change_dirent(t,&res,true)?; }
            self.change_dirent(t,&dest,n!=37)?;
            return Ok(Step::Reply(self.two_paths(r,res,&out[..res.len],dest,&out2[..dest.len])?))
        }
        if n==27 { return self.add_watch(t,r,&res,out,arg) }
        if res.fs.proxy() {
            if let Some(step)=self.host_path(t,r,&res,out,arg,None)? {return Ok(step)}
            return match n {
                // Python reports the canonical path of a new working
                // directory, root or directory description in the page.
                49|51=>{
                    let s=self.stage(r)?;
                    if !res.raw { self.stage_path(s,0,arg,dirfd,&out[..],&res); }
                    head(s)[0]|=if n==49 {STAGE_CHDIR} else {STAGE_CHROOT};
                    store(pending(s),b"");
                    Ok(Step::Proxy(res.fs,Some(s)))
                }
                56 => {
                    let s=self.stage(r)?;
                    if !res.raw { self.stage_path(s,0,arg,dirfd,&out[..],&res); }
                    store(pending(s),b"");
                    Ok(Step::Proxy(res.fs,Some(s)))
                }
                39 if res.trusted<res.len => self.canon(r,&[(0,None,b&8==0,&res,&out[..])]),
                39 => Ok(Step::Reply(self.umount(t,&out[..res.len],b,res.mode>=0)?)),
                _=>self.forward(r,&res,&out[..],arg,dirfd),
            }
        }
        // Device nodes open the service's fake devices; sockets don't open.
        if n==56 && c&O_PATH==0 {
            if let Some(node)=res.node {
                if node.mode&TYPE==SOCK { return Err(ENXIO) }
                if node.mode&TYPE==CHR { return self.guest_device(r,res.fs,node.ino) }
                if node.mode&TYPE==FIFO && self.alone {
                    let mut want=match c&3 {0=>4,1=>2,_=>6};
                    if c&0o1000!=0 { want|=2; }
                    self.check_mode(t,res.fs,node.ino,want)?;
                    return self.open_fifo(t,r,res.fs,node.ino,&out[..res.len])
                }
                // Python opens a host FIFO kept for this node.
                if node.mode&TYPE==FIFO && !matches!(res.fs,Backend::Remote(_)) {
                    let identity=self.identity(res.fs,node.ino);
                    return self.stage_name(r,b"/.nano-fifo",&identity,1)
                }
            }
        }
        let name=&out[..res.len];
        let writable=!res.ro;
        // A read-only mount refuses changes; a read-only volume refuses them too.
        let changes=match n {
            5|6|14|15|33|34|35|36|45|53|54|88|452 => true,
            56 => c&O_PATH==0 && (c&3!=0 || c&0o1000!=0 || c&0o100!=0 && res.node.is_none()),
            _ => false,
        };
        if changes && res.ro { return Err(EROFS) }
        let overlay=res.mount.filter(|&m|self.view(m).is_some());
        if changes {
            if let Some(m)=overlay {
                if let Some(result)=self.overlay_change(m,&mut res,name,r)? {return Ok(Step::Reply(result))}
            }
        }
        let fs=res.fs;
        if let Backend::Remote(id)=fs {
            if changes || matches!(n,56|79|291) && res.node.is_some_and(|node|!node.dir()) {
                if let Some(step)=self.host_path(t,r,&res,out,arg,None)? {return Ok(step)}
                return Err(EOPNOTSUPP)
            }
            // The loader runs on the host. Pass it the selected backend
            // object directly instead of copying the ELF through two caches.
            if n==221 || n==281 {
                let node=res.node.ok_or(ENOENT)?;
                let s=self.stage(r)?;
                self.stage_path(s,0,arg,dirfd,name,&res);
                head(s)[0]|=STAGE_REMOTE_EXEC;
                head(s)[6]=id as i64;
                head(s)[7]=node.ino;
                return Ok(Step::Proxy(Backend::Host,Some(s)))
            }
        }
        let exists=|res:&Resolved| res.node.ok_or(ENOENT);
        let mask=self.tables[t].mask;
        let perm=|mode:usize| (mode&0o7777&!mask) as i64;
        let base=last_name(name);
        if matches!(n,33..=36) { self.change_dirent(t,&res,n==35)?; }
        if n==51 && self.tables[t].creds.fs.0!=0 { return Err(EPERM) }
        let result=match n {
            33=>{
                let kind=c as i64&TYPE;
                if kind!=0 && kind!=REG && kind!=CHR && kind!=FIFO { return Err(EPERM) }
                // A device node keeps its number as its target.
                let rdev=(d as u32 as u64).to_le_bytes();
                let ino=if kind==CHR { self.create(&res,name,CHR|perm(c),0,&rdev)? }
                    else if kind==FIFO { self.create(&res,name,FIFO|perm(c),0,&[])? }
                    else { self.create(&res,name,REG|perm(c),0,&[])? };
                self.notify(fs,ino,0,res.parent,base,IN_CREATE,0,false,false);
                Ok(0)
            }
            34=>{
                let ino=self.create(&res,name,DIR|perm(c),0,&[])?;
                self.notify(fs,ino,0,res.parent,base,IN_CREATE,0,true,false);
                Ok(0)
            }
            35=>{
                let old=exists(&res)?;
                if res.parent==0 { return Err(EBUSY) }
                if old.dir()!=(c&512!=0){return Err(if old.dir(){EISDIR}else{ENOTDIR})}
                self.buf.0[..base.len()].copy_from_slice(base);
                let done=self.call(fs,REMOVE,res.parent,base.len() as i64,old.dir() as i64,0)?;
                if self.nwatch>0 {
                    let gone=self.unlinked(fs,old.ino,old.dir());
                    self.notify(fs,old.ino,if gone {IN_DELETE_SELF} else {IN_ATTRIB},res.parent,base,IN_DELETE,0,old.dir(),gone);
                }
                Ok(done)
            }
            36=>{
                let mut target=[0u8;PATH];
                let len=path(r.token,a,&mut target)?;
                if len==0 { return Err(ENOENT) }
                let ino=self.create(&res,name,LINK|0o777,0,&target[..len])?;
                self.notify(fs,ino,0,res.parent,base,IN_CREATE,0,false,false);
                Ok(0)
            }
            43=>self.statfs(self.backend_of(res.mount),r.token,b,overlay.is_some(),res.ro),
            45=>{
                let node=exists(&res)?;
                if node.dir() { return Err(EISDIR) }
                if node.mode&TYPE!=REG { return Err(EINVAL) }
                self.check_mode(t,fs,node.ino,2)?;
                let r=self.call(fs,RESIZE,node.ino,b as i64,0,0)?;
                self.truncated(fs,node.ino,b as u64);
                self.notify(fs,node.ino,IN_MODIFY,res.parent,base,IN_MODIFY,0,false,false);
                Ok(r)
            }
            48|439=>{
                let node=exists(&res)?;
                if self.tables[t].dispatcher!=0 {
                    self.check_mode(t,fs,node.ino,(c&7) as i64)?;
                    let mode=self.node_mode(fs,node.ino)? as u32 as usize;
                    return Ok(Step::Snapshot(mode | (res.ro as usize)<<32))
                }
                if c&2!=0 && !writable { Err(EROFS) }
                else if c&1!=0 && !node.dir() && self.node_mode(fs,node.ino)?&0o111==0 { Err(EACCES) }
                else { Ok(0) }
            }
            49|51=>{
                let node=exists(&res)?;
                if !node.dir() { return Err(ENOTDIR) }
                self.check_mode(t,fs,node.ino,1)?;
                if n==51 { abi::forget(); }
                store(if n==49 {cwd(self.fx(t))} else {root_path(self.fx(t))},name);
                Ok(0)
            }
            39=>self.umount(t,name,b,res.node.is_some()),
            53|452|54|88=>{
                let node=exists(&res)?;
                self.check_attr(t,fs,node.ino,r)?;
                let done=match n {
                    53|452=>self.call(fs,ATTR,node.ino,0,c as i64,0),
                    54=>self.call(fs,ATTR,node.ino,1,c as u32 as i64,d as u32 as i64),
                    _=>self.utimes(fs,node.ino,r.token,c),
                }?;
                self.notify(fs,node.ino,IN_ATTRIB,res.parent,base,IN_ATTRIB,0,node.dir(),false);
                Ok(done)
            }
            56=>self.open(t,&res,name,c,perm(d)),
            78=>{
                let node=exists(&res)?;
                if !node.link() { return Err(-22) }
                let size=(self.call(fs,INFO,node.ino,0,0,0)? as usize).min(d);
                copy(r.token,c,&mut self.buf.0[88..88+size],true)?;
                Ok(size as i64)
            }
            79=>self.stat(fs,exists(&res)?.ino,r.token,c),
            291=>self.statx(fs,exists(&res)?.ino,r.token,e),
            221|281=>return self.exec(t,r,&res,name,arg,dirfd),
            5|6|8|9|11|12|14|15=>{
                let node=exists(&res)?;
                self.xattr(t,r,fs,node.ino,res.ro)
            }
            _=>Err(EOPNOTSUPP),
        };
        Ok(Step::Reply(result?))
    }

    pub(super) fn node_mode(&mut self,fs:Backend,ino:i64)->Reply {
        self.call(fs,INFO,ino,0,0,0)?;
        Ok(word(&self.buf.0,1))
    }

    pub(super) fn create(&mut self,res:&Resolved,name:&[u8],mut mode:i64,source:i64,target:&[u8])->Reply {
        if res.node.is_some() { return Err(EEXIST) }
        if res.parent==0 { return Err(EEXIST) }
        let base=last_name(name);
        if base.len()>255 { return Err(ENAMETOOLONG) }
        if matches!(res.fs, Backend::NanoFs(_) | Backend::Tmp(_)) {
            let now=self.now();
            let owner=self.tables[self.caller.0].creds.fs;
            let store=if let Backend::NanoFs(id)=res.fs { &mut self.nanofs[id as usize] } else { &mut self.tmpfs };
            return store.add_absent(res.parent,base,mode as u32,source,target,now,owner);
        }
        let inherit_gid=if source==0 {
            match self.ownership(res.fs,res.parent) {
                Ok((pmode,_,pgid)) if pmode&0o2000!=0 => {
                    if mode&TYPE==DIR { mode|=0o2000; }
                    else if mode&0o2000!=0 {
                        let creds=self.tables[self.caller.0].creds;
                        if creds.fs.0!=0 && creds.fs.1!=pgid && !creds.member(creds.fs.1,pgid) { mode&=!0o2000; }
                    }
                    Some(pgid)
                }
                _=>None,
            }
        } else { None };
        self.buf.0[..base.len()].copy_from_slice(base);
        self.buf.0[base.len()..base.len()+target.len()].copy_from_slice(target);
        let ino=self.call(res.fs,ADD,res.parent,base.len() as i64,mode,if source!=0 {source} else {target.len() as i64})?;
        if let Some(pgid)=inherit_gid {
            let _=self.call(res.fs,ATTR,ino,1,u32::MAX as i64,pgid as i64);
        }
        Ok(ino)
    }

    pub(super) fn two_paths(&mut self,r:&Request,old:Resolved,from:&[u8],dest:Resolved,to:&[u8])->Reply {
        let fs=old.fs;
        let node=old.node.ok_or(ENOENT)?;
        if r.number==37 {
            if node.dir(){return Err(EPERM)}
            self.create(&dest,to,0,node.ino,&[])?;
            self.notify(fs,node.ino,IN_ATTRIB,dest.parent,last_name(to),IN_CREATE,0,false,false);
            return Ok(0)
        }
        let flags=if r.number==276 {r.args[4]} else {0};
        if flags & !1 !=0 { return Err(-22) }
        if old.parent==0 || dest.parent==0 && dest.node.is_some() { return Err(EBUSY) }
        if node.dir() && to!=from && matches_path(to,from) {return Err(-22)}
        if let Some(dst)=dest.node {
            if flags&1!=0 { return Err(EEXIST) }
            if dst.dir()!=node.dir() {return Err(if dst.dir(){EISDIR}else{ENOTDIR})}
        }
        let (x,y)=(last_name(from),last_name(to));
        if y.len()>255 { return Err(ENAMETOOLONG) }
        self.buf.0[..x.len()].copy_from_slice(x);
        self.buf.0[x.len()..x.len()+y.len()].copy_from_slice(y);
        let done=self.call(fs,RENAME,old.parent,dest.parent,x.len() as i64,if node.dir(){-(y.len() as i64)}else{y.len() as i64})?;
        // Open descriptions follow the file to its new name.
        for i in 3..=self.max_file {
            let f=self.files[i];
            if f.refs>0 && f.backend==fs && f.ino==node.ino { self.named(i,dest.parent,y); }
        }
        if self.nwatch>0 {
            self.cookie=self.cookie.wrapping_add(1).max(1);
            let cookie=self.cookie;
            if let Some(dst)=dest.node.filter(|d| d.ino!=node.ino) {
                let gone=self.unlinked(fs,dst.ino,dst.dir());
                self.notify(fs,dst.ino,if gone {IN_DELETE_SELF} else {IN_ATTRIB},0,&[],0,0,dst.dir(),gone);
            }
            self.notify(fs,node.ino,IN_MOVE_SELF,old.parent,x,IN_MOVED_FROM,cookie,node.dir(),false);
            self.notify(fs,node.ino,0,dest.parent,y,IN_MOVED_TO,cookie,node.dir(),false);
        }
        Ok(done)
    }

    pub(super) fn xattr(&mut self,t:usize,r:&Request,fs:Backend,ino:i64,ro:bool)->Reply {
        let [_,b,c,d,e,_]=r.args;
        let xname=|addr:usize,out:&mut [u8;crate::limits::files::XATTR_NAME+1]|->Result<usize,i64> {
            let n=path(r.token,addr,out).map_err(|err| if err==ENAMETOOLONG {ERANGE} else {err})?;
            if n==0 { return Err(ERANGE) }
            if !out[..n].contains(&b'.') { return Err(EOPNOTSUPP) }
            Ok(n)
        };
        match r.number {
            5|6|7=>{
                if ro || !self.writable(fs) { return Err(EROFS) }
                let mut raw=[0u8;crate::limits::files::XATTR_NAME+1];
                let n=xname(b,&mut raw)?;
                let name=&raw[..n];
                if (name.starts_with(b"security.") || name.starts_with(b"trusted.")) && self.tables[t].creds.fs.0!=0 {
                    return Err(EPERM)
                }
                if d>crate::limits::files::XATTR_VALUE { return Err(-7) } // E2BIG
                if e&!3!=0 { return Err(-22) }
                self.buf.0[..n].copy_from_slice(name);
                if d>0 { copy(r.token,c,&mut self.buf.0[n..n+d],false)?; }
                self.call(fs,XATTR_SET,ino,n as i64,d as i64,e as i64)
            }
            8|9|10=>{
                let mut raw=[0u8;crate::limits::files::XATTR_NAME+1];
                let n=xname(b,&mut raw)?;
                self.buf.0[..n].copy_from_slice(&raw[..n]);
                let cap=d.min(crate::limits::files::XATTR_VALUE);
                let got=self.call(fs,XATTR_GET,ino,n as i64,cap as i64,0)? as usize;
                if d>0 { copy_out(r.token,c,&self.buf.0[..got])?; }
                Ok(got as i64)
            }
            11|12|13=>{
                let cap=c.min(crate::limits::files::XATTR_VALUE);
                let got=self.call(fs,XATTR_LIST,ino,cap as i64,0,0)? as usize;
                if c>0 { copy_out(r.token,b,&self.buf.0[..got])?; }
                Ok(got as i64)
            }
            14|15|16=>{
                if ro || !self.writable(fs) { return Err(EROFS) }
                let mut raw=[0u8;crate::limits::files::XATTR_NAME+1];
                let n=xname(b,&mut raw)?;
                let name=&raw[..n];
                if (name.starts_with(b"security.") || name.starts_with(b"trusted.")) && self.tables[t].creds.fs.0!=0 {
                    return Err(EPERM)
                }
                self.buf.0[..n].copy_from_slice(name);
                self.call(fs,XATTR_REMOVE,ino,n as i64,0,0)
            }
            _=>Err(EOPNOTSUPP),
        }
    }

    pub(super) fn open(&mut self,t:usize,res:&Resolved,name:&[u8],flags:usize,mode:i64)->Reply {
        let fs=res.fs;
        if flags&O_TMPFILE==O_TMPFILE { return self.open_tmpfile(t,res,name,flags,mode) }
        let fd=self.tables[t].free(0)?;
        let path=flags&O_PATH!=0;
        let create=flags&0o100!=0 && !path;
        let writing=flags&(3|0o1000)!=0 && !path;
        let node=match res.node {
            Some(_) if create && flags&0o200!=0=>return Err(EEXIST),
            Some(n)=>n,
            None if create && flags&0o40000==0 && !res.slash=>{
                self.change_dirent(t,res,false)?;
                let ino=self.create(res,name,REG|mode,0,&[])?;
                self.notify(fs,ino,0,res.parent,last_name(name),IN_CREATE,0,false,false);
                Node {ino,mode:REG}
            }
            None=>return Err(ENOENT),
        };
        if node.dir() && (writing||create) {return Err(EISDIR)}
        if !node.dir() && flags&0o40000!=0 {return Err(ENOTDIR)}
        if writing && !self.writable(fs) {return Err(EROFS)}
        if node.link() && !path {return Err(ELOOP)}
        if !path && res.node.is_some() {
            let mut want=match flags&3 {0=>4,1=>2,_=>6};
            if flags&0o1000!=0 { want|=2; }
            self.check_mode(t,fs,node.ino,want)?;
        }
        let mut view=match res.view {
            Some(v)=>Some(v),
            None=>res.mount.and_then(|m|self.view(m)).map(|v|v.upper_file(node.ino)),
        };
        // Merge listings only. Creates in a real directory still go to the
        // container's filesystem, including an overlay with its own upper.
        if node.dir() && let Some((_,extra))=self.trust_path(t,name) && extra.fs!=fs && self.node(extra.fs,extra.ino)?.dir() {
            let base=view.unwrap_or(overlay::View::single(Location{fs,ino:node.ino}));
            view=Some(self.with_fallback(base,extra)?);
        }
        // An O_PATH descriptor of a file or named pipe keeps it alive too, as on Linux:
        // runc execs one after unlinking its name.
        let handle=if node.dir() || path && !matches!(node.mode&TYPE,REG|FIFO) {-1} else {
            if flags&0o1000!=0 && !path {
                self.call(fs,RESIZE,node.ino,0,0,0)?;
                self.truncated(fs,node.ino,0);
                self.notify(fs,node.ino,IN_MODIFY,res.parent,last_name(name),IN_MODIFY,0,false,false);
            }
            // Read and write intent for the directory provider. Internal
            // opens (e.g. the page cache) use zero for best available access.
            let access=if path {1} else {match flags&3 {0=>1,1=>2,_=>3}};
            self.call(fs,OPEN,node.ino,access,0,0)?
        };
        let dir=if node.dir() { self.keep_dir(name) } else { 0 };
        let idx=match self.describe(Description{route:(0,0),view,backend:fs,ino:node.ino,handle,flags:flags|if res.ro {VIA_RO} else {0},refs:1,cursor:0,dir,serial:0,parent:res.parent}) {
            Ok(i)=>i,
            Err(e)=>{
                if handle>=0 { let _=self.call(fs,CLOSE,handle,0,0,0); }
                if dir!=0 { self.dirs[dir as usize-1]=false; }
                return Err(e)
            }
        };
        self.tables[t].slots[fd]=idx as u16 | if flags&0o2000000!=0 {CLOEXEC}else{0};
        store(fd_path(idx),name);
        self.named(idx,res.parent,last_name(name));
        if !path { self.fd_event(idx,IN_OPEN); }
        Ok(fd as i64)
    }

    // O_TMPFILE: creates an unnamed, unlinked regular file in an existing
    // directory on DiskFS, EL0 tmpfs, or an overlay's upper layer.
    fn open_tmpfile(&mut self,t:usize,res:&Resolved,name:&[u8],flags:usize,mode:i64)->Reply {
        if flags&3==0 { return Err(-22) }
        let dir=res.node.ok_or(ENOENT)?;
        if !dir.dir() { return Err(ENOTDIR) }
        let fs=res.fs;
        if res.ro || !self.writable(fs) { return Err(EROFS) }
        self.check_mode(t,fs,dir.ino,3)?;
        let fd=self.tables[t].free(0)?;
        let mut tmp=[0u8;32];
        tmp[..10].copy_from_slice(b".nano-tmp-");
        let mut ino=0;
        let mut tlen=0;
        let mut mode=mode;
        let inherit_gid=match self.ownership(fs,dir.ino) {
            Ok((pmode,_,pgid)) if pmode&0o2000!=0 => {
                if mode&0o2000!=0 {
                    let creds=self.tables[t].creds;
                    if creds.fs.0!=0 && creds.fs.1!=pgid && !creds.member(creds.fs.1,pgid) { mode&=!0o2000; }
                }
                Some(pgid)
            }
            _=>None,
        };
        for _ in 0..16 {
            self.generation=self.generation.wrapping_add(1);
            let mut g=self.generation;
            let mut p=10;
            for _ in 0..8 {
                let d=(g&15) as u8;
                tmp[p]=if d<10 {b'0'+d} else {b'a'+d-10};
                g>>=4; p+=1;
            }
            self.buf.0[..p].copy_from_slice(&tmp[..p]);
            match self.call(fs,ADD,dir.ino,p as i64,REG|mode,0) {
                Ok(n)=>{ ino=n; tlen=p; break }
                Err(EEXIST)=>continue,
                Err(e)=>return Err(e),
            }
        }
        if tlen==0 { return Err(EEXIST) }
        let (uid,gid)=self.tables[t].creds.fs;
        let target_gid=inherit_gid.unwrap_or(gid);
        if uid!=0 || target_gid!=0 { let _=self.call(fs,ATTR,ino,1,uid as i64,target_gid as i64); }
        let handle=self.call(fs,OPEN,ino,0,0,0);
        self.buf.0[..tlen].copy_from_slice(&tmp[..tlen]);
        let _=self.call(fs,REMOVE,dir.ino,tlen as i64,0,0);
        let handle=handle?;
        let view=res.mount.and_then(|m|self.view(m)).map(|v|v.upper_file(ino));
        let idx=match self.describe(Description{route:(0,0),view,backend:fs,ino,handle,flags,refs:1,cursor:0,dir:0,serial:0,parent:dir.ino}) {
            Ok(i)=>i,
            Err(e)=>{ let _=self.call(fs,CLOSE,handle,0,0,0); return Err(e) }
        };
        self.tables[t].slots[fd]=idx as u16|if flags&0o2000000!=0 {CLOEXEC} else {0};
        let mut shown=[0u8;PATH];
        let base=name.len().min(PATH-16);
        shown[..base].copy_from_slice(&name[..base]);
        let tail=b"/#tmp (deleted)";
        shown[base..base+tail.len()].copy_from_slice(tail);
        store(fd_path(idx),&shown[..base+tail.len()]);
        Ok(fd as i64)
    }

    pub(super) fn stage_stat(&mut self,r:&Request,fs:Backend,ino:i64)->Result<Step,i64> {
        let info=self.metadata(fs,ino)?;
        self.stage_info(r,&info)
    }

    pub(super) fn metadata(&mut self,fs:Backend,ino:i64)->Result<crate::handoff::Metadata,i64> {
        let length=self.call(fs,INFO,ino,0,0,0)?;
        let get=|i|word(&self.buf.0,i) as u64;
        Ok([self.dev(fs),self.rdev(length),PAGE,
            get(0),get(1),get(2),get(3),get(4),get(5),get(6),get(7),get(8),get(10)])
    }

    // Inode fields for the dispatcher to pack.
    pub(super) fn stage_info(&mut self,r:&Request,info:&crate::handoff::Metadata)->Result<Step,i64> {
        let s=self.stage(r)?;
        head(s)[0]=crate::handoff::STAGE_STAT;
        head(s)[16..16+info.len()].copy_from_slice(&info.map(|x|x as i64));
        Ok(Step::Proxy(Backend::Host,Some(s)))
    }

    pub(super) fn put_stat(info:&crate::handoff::Metadata,token:Token,addr:usize)->Reply {
        let [dev,rdev,block,ino,mode,uid,gid,links,size,atime,mtime,ctime,pages]=*info;
        let mut out=[0u8;128];
        let mut store=|i:usize,n:u64|out[i*8..i*8+8].copy_from_slice(&n.to_le_bytes());
        store(0,dev); store(1,ino);
        store(2,mode|(links<<32)); store(3,uid|(gid<<32));
        store(4,rdev);
        // A device node's target is its number, not its size.
        store(6,if mode as i64&TYPE==CHR {0} else {size}); store(7,block); store(8,pages*(block/512));
        for (i,t) in [(0,atime),(1,mtime),(2,ctime)] {
            store(9+i*2,t/1_000_000_000);
            store(10+i*2,t%1_000_000_000);
        }
        put(token,addr,&out)
    }

    pub(super) fn put_statx(info:&crate::handoff::Metadata,token:Token,addr:usize)->Reply {
        let [dev,rdev,block,ino,mode,uid,gid,links,size,atime,mtime,ctime,pages]=*info;
        let mut out=[0u8;256];
        let mut put32=|at:usize,n:u32|out[at..at+4].copy_from_slice(&n.to_le_bytes());
        put32(0,0x7ff);
        put32(4,block as u32);
        put32(16,links as u32);
        put32(20,uid as u32);
        put32(24,gid as u32);
        put32(128,((rdev>>8)&0xfff) as u32);
        put32(132,((rdev&0xff)|((rdev>>12)&!0xff)) as u32);
        put32(136,((dev>>8)&0xfff) as u32);
        put32(140,((dev&0xff)|((dev>>12)&!0xff)) as u32);
        out[28..30].copy_from_slice(&(mode as u16).to_le_bytes());
        out[32..40].copy_from_slice(&ino.to_le_bytes());
        out[40..48].copy_from_slice(&(if mode as i64&TYPE==CHR {0} else {size}).to_le_bytes());
        out[48..56].copy_from_slice(&(pages*(block/512)).to_le_bytes());
        // atime, btime (ctime stands in), ctime, mtime
        for (at,t) in [(64,atime),(80,ctime),(96,ctime),(112,mtime)] {
            out[at..at+8].copy_from_slice(&(t/1_000_000_000).to_le_bytes());
            out[at+8..at+12].copy_from_slice(&((t%1_000_000_000) as u32).to_le_bytes());
        }
        copy_out(token,addr,&out)?;
        Ok(0)
    }

    pub(super) fn stat(&mut self,fs:Backend,ino:i64,token:Token,addr:usize)->Reply{
        let info=self.metadata(fs,ino)?;
        Self::put_stat(&info,token,addr)
    }

    pub(super) fn statx(&mut self,fs:Backend,ino:i64,token:Token,addr:usize)->Reply{
        let info=self.metadata(fs,ino)?;
        Self::put_statx(&info,token,addr)
    }

    pub(super) fn utimes(&mut self,fs:Backend,ino:i64,token:Token,addr:usize)->Reply {
        if !self.writable(fs) { return Err(EROFS) }
        let now=self.now();
        self.call(fs,INFO,ino,0,0,0)?;
        let mut times=[word(&self.buf.0,6),word(&self.buf.0,7)];
        if addr==0 { times=[now,now]; } else {
            let mut raw=[0u8;32];
            if !token.read(addr,&mut raw) { return Err(EFAULT) }
            for (i,time) in times.iter_mut().enumerate() {
                let (sec,nsec)=(word(&raw,2*i),word(&raw,2*i+1));
                match nsec {
                    0x3fff_ffff=>*time=now,
                    0x3fff_fffe=>(),
                    0..=999_999_999=>*time=sec.saturating_mul(1_000_000_000).saturating_add(nsec),
                    _=>return Err(-22),
                }
            }
        }
        self.call(fs,ATTR,ino,2,times[0],times[1])
    }

    pub(super) fn statfs(&mut self,fs:Backend,token:Token,addr:usize,overlay:bool,ro:bool)->Reply{
        let (magic,total)=match fs {
            Backend::Tmp(id)=>(0x01021994,self.tmp[id as usize].pages as u64),
            Backend::NanoFs(id)=>(0x4e414e4f,self.nanofs[id as usize].capacity()/PAGE),
            Backend::Directory(_)=>(0x6969,self.call(fs,USED,0,1,0,0)? as u64),
            Backend::Remote(_)=>(0x01021994,0),
            _=>return Err(EOPNOTSUPP),
        };
        let magic=if overlay {0x794c7630} else {magic};
        let free=total.saturating_sub(self.call(fs,USED,0,0,0,0).unwrap_or(0) as u64);
        let mut out=[0;120];
        for (i,n) in [magic,PAGE,total,free,free,0,0,0,255,PAGE,32+(ro || !self.writable(fs)) as u64].iter().enumerate(){
            out[8*i..8*i+8].copy_from_slice(&n.to_le_bytes());
        }
        put(token,addr,&out)
    }

}
