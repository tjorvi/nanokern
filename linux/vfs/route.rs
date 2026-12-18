// Request dispatch: which calls the VFS answers, which go to a backend in
// Python, and the descriptor-only calls with no path.

use super::*;

impl Vfs {
    // Some backends use a temporary object handle for addressing. Only
    // the filesystem inode number may be used in persistent metadata.
    pub(super) fn inode_number(&mut self,fs:Backend,ino:i64)->Reply {
        if !matches!(fs,Backend::Remote(_)) {return Ok(ino)}
        self.call(fs,INFO,ino,0,0,0)?;
        Ok(word(&self.buf.0,0))
    }

    pub(super) fn node(&mut self,fs:Backend,ino:i64)->Result<Node,i64>{
        match fs {
            Backend::Disk => {
                unsafe { select_db(0); RAM_LIMIT=0; }
                match unsafe { inode_mode(ino) } {
                    -1 => Err(ENOENT),
                    m if m < 0 => Err(EIO),
                    mode => Ok(Node{ino,mode}),
                }
            }
            Backend::Tmp(id) => {
                self.tmp[id as usize].select(&mut self.volumes[1]);
                match unsafe { inode_mode(ino) } {
                    -1 => Err(ENOENT),
                    m if m < 0 => Err(EIO),
                    mode => Ok(Node{ino,mode}),
                }
            }
            Backend::NanoFs => self.nanofs.inode_mode(ino).map(|mode| Node{ino,mode}),
            _ => {
                self.call(fs,INFO,ino,0,0,0)?;
                Ok(Node{ino,mode:word(&self.buf.0,1)})
            }
        }
    }

    pub(super) fn lookup_name(&mut self,fs:Backend,parent:i64,name:&[u8])->Result<Node,i64>{
        if let Backend::Remote(id)=fs {return self.host_child(id,parent,name)}
        if fs==Backend::NanoFs {
            let (ino,mode)=self.nanofs.lookup_mode(parent,name)?;
            return Ok(Node{ino,mode})
        }
        if !(1..=255).contains(&name.len()) { return Err(ENAMETOOLONG) }
        if name.contains(&0) || name.contains(&b'/') || matches!(name, b"." | b"..") { return Err(EINVAL) }
        match fs {
            Backend::Disk => unsafe { select_db(0); RAM_LIMIT=0; },
            Backend::Tmp(id) => self.tmp[id as usize].select(&mut self.volumes[1]),
            _ => return Err(EOPNOTSUPP),
        }
        let mut mode:i64 = 0;
        let ino=unsafe { lookup_mode(parent,name.as_ptr(),name.len() as i32,&mut mode) };
        if ino == -1 { return Err(ENOENT) }
        if ino < 0 { return Err(EIO) }
        Ok(Node{ino,mode})
    }

    // The resolved path again for Python, unless it can use its own.
    // Every forwarded path call has a staging page, where Python can leave
    // a redirect when a host symlink leads into a guest mount.
    pub(super) fn forward(&mut self,r:&Request,res:&Resolved,out:&[u8],arg:usize,dirfd:Option<usize>)->Result<Step,i64> {
        let s=self.stage(r)?;
        if !res.raw { self.stage_path(s,0,arg,dirfd,out,res); }
        Ok(Step::Proxy(res.fs,Some(s)))
    }

    pub(super) fn proxy(&mut self,t:usize,r:&Request,backend:Backend,slot:Option<usize>)->Message {
        let [a,b,c,..]=r.args;
        let (count,low)=match r.number {
            59|199=>(2,0),
            212|243=>(4,0),
            25 if b==0 || b==1030=>(1,c),
            74 if a as i32 == -1 =>(1,0),
            280 if a==5 =>(1,0),
            29 if b==0x5441 =>(1,0), // TIOCGPTPEER
            19|20|23|26|56|85|180|198|202|242|279|434|438=>(1,0),
            _=>(0,0),
        };
        if backend==Backend::Proc { self.publish_tables(); }
        // Without the service nothing past this server opens descriptors.
        let count=if self.alone {0} else {count};
        let mut handoff=0x5646usize<<48 | backend.continuation()<<44;
        let mut fds=[0usize;4];
        for fd in fds.iter_mut().take(count) {
            let Ok(n)=self.tables[t].free(low) else {break};
            // A reserved slot is unavailable to concurrent opens.
            self.tables[t].slots[n]=1;
            *fd=n+1;
        }
        match slot {
            Some(s)=>{
                let h=head(s);
                for i in 0..4 { h[2+i]=fds[i] as i64; }
                handoff|=1<<47 | s | (h[15] as u32 as usize)<<12;
            }
            None=>for (i,&fd) in fds.iter().enumerate() { handoff|=fd<<(i*11); },
        }
        r.token.forward_with(handoff)
    }

    // Python lists and follows /proc/<pid>/fd links to guest descriptors
    // from these copies.
    pub(super) fn publish_tables(&self) {
        for (t,table) in self.tables.iter().enumerate() {
            if table.group==0 { continue }
            let out=unsafe { &mut *((FD_TABLES+t*FDS*2) as *mut [u16;FDS]) };
            *out=table.slots;
        }
        barrier();
    }

    pub(super) fn dispatch(&mut self,r:Request)->Message {
        if self.alone && r.handoff&!crate::handoff::VALUE==crate::handoff::PAGE_IN { return self.page_in(r) }
        self.collect_layers();
        if self.reap { self.reap_tmpfs(); }
        // Writeback runs between requests: the VFS has no timer of its own.
        if due() { let _=self.sync(Backend::Disk,SYNC_COMMIT,0); }
        let t=self.table(r.group);
        self.caller=(t,self.fs_of(t,r.tid as usize));
        if r.event!=0 {
            if let Some(m)=self.ipc_event(&r) { return m }
            return self.woken(t,r)
        }
        if let Err(e)=self.take_redirect(&r) { return r.token.reply_and_receive(e as usize,&[]) }
        self.real_access=r.number==48 || r.number==439 && r.args[3]&0x200==0;
        let result=self.route(t,&r);
        self.real_access=false;
        // Closing an end of a pipe, say, ends other threads' waits on it.
        self.ipc_settle();
        if matches!(result,Err(hostfs::DEFER)) {return self.defer_query(r)}
        self.finish_query();
        match result {
            Ok(Step::Snapshot(value))=>r.token.forward_with(crate::handoff::SNAPSHOT | value),
            // A call that raised a signal checks in with the supervisor, which
            // has the notice by then, as Linux delivers one to its own caller.
            Ok(Step::Reply(n))=>{
                let ops=if core::mem::take(&mut self.ipc.posted) {&[[ipc::CHECK_IN,0,0,0]] as &[_]} else {&[]};
                r.token.reply_and_receive(n as usize,ops)
            }
            Ok(Step::Proxy(backend,slot))=>self.proxy(t,&r,backend,slot),
            Ok(Step::Wait)=>r.token.wait_and_receive(CHECK,0),
            Ok(Step::Until(deadline))=>r.token.wait_and_receive(ipc::mask(deadline),deadline),
            Err(e)=>{
                // It may be that a shared mapping's page is not there yet.
                if self.alone && e==EFAULT && let Some((address,write))=r.token.missing() {
                    let write=if write {crate::handoff::COPY_WRITE} else {0};
                    return r.token.forward_with(crate::handoff::COPY_FAULT | write | address&(crate::handoff::COPY_WRITE-1))
                }
                let signal=if self.alone {ipc::sigpipe(r.number,&r.args,r.tid,e)} else {&[]};
                r.token.reply_and_receive(e as usize,signal)
            }
        }
    }

    // Without the service the console's descriptors are placeholders for
    // the supervisor's: they dup, close and keep close-on-exec here, and
    // their other calls go on to the supervisor, which takes any
    // descriptor it is handed for the console.
    fn console_fd(&mut self,t:usize,r:&Request)->Result<Option<Step>,i64> {
        let [a,b,c,..]=r.args;
        let n=r.number;
        if !matches!(n,23|24|25|57) { return Ok(None) }
        let fd=a as u32 as usize;
        let Some(&slot)=self.tables[t].slots.get(fd) else { return Ok(None) };
        if slot&!CLOEXEC!=1 { return Ok(None) }
        let new=match (n,b) {
            (57,_)=>{ self.tables[t].slots[fd]=0; return Ok(Some(Step::Reply(0))) }
            (25,1)=>return Ok(Some(Step::Reply((slot&CLOEXEC!=0) as i64))),
            (25,2)=>{ self.tables[t].slots[fd]=1|if c&1!=0 {CLOEXEC} else {0}; return Ok(Some(Step::Reply(0))) }
            (25,0|1030)=>self.tables[t].free(c)?,
            (23,_)=>self.tables[t].free(0)?,
            (24,_)=>{
                if b>=FDS || b==fd || c & !0o2000000!=0 { return Err(-22) }
                let _=self.close(t,b);
                b
            }
            _=>return Ok(None),
        };
        let cloexec=n==24 && c!=0 || n==25 && b==1030;
        self.tables[t].slots[new]=1|if cloexec {CLOEXEC} else {0};
        Ok(Some(Step::Reply(new as i64)))
    }

    pub(super) fn guest_fd(&self,t:usize,fd:usize)->Option<usize> {
        let i=self.tables[t].index(fd).ok()?;
        (!self.files[i].backend.proxy()).then_some(i)
    }

    // Private fcntl operation for the dispatcher. Resolve both slots at
    // commit time, in one VFS turn, even if another thread closed the fd.
    fn edit_fd(&mut self,r:&Request)->Reply {
        let [group,_,fd,op,arg,cloexec]=r.args;
        let t=self.tables.iter().position(|x|x.group==group && group!=0 &&
            x.dispatcher==r.group && r.group!=0).ok_or(EPERM)?;
        if fd>=FDS { return Err(EBADF) }
        let i=self.tables[t].index(fd)?;
        let slot=i as u16 | if cloexec!=0 {CLOEXEC} else {0};
        match op {
            1|2=>{
                let new=if op==1 {
                    if arg>=FDS { return Err(-22) }
                    self.tables[t].free(arg)?
                } else {
                    if arg>=FDS { return Err(EBADF) }
                    if arg==fd { return Err(-22) }
                    let _=self.close(t,arg);
                    arg
                };
                if i>2 { self.files[i].refs+=1; }
                self.tables[t].slots[new]=slot;
                Ok(new as i64)
            }
            3=>{ self.tables[t].slots[fd]=slot; Ok(0) }
            4=>{
                if i>2 {
                    let flags=&mut self.files[i].flags;
                    if *flags&O_PATH!=0 { return Err(EBADF) }
                    *flags=(*flags&!0o6000)|(arg&0o6000);
                }
                Ok(0)
            }
            _=>Err(-22),
        }
    }

    pub(super) fn route(&mut self,t:usize,r:&Request)->Result<Step,i64> {
        let [a,b,c,d,e,_]=r.args;
        let n=r.number;
        // Each exec attempt stages its own program, or none from here.
        if matches!(n,221|281) && self.redirect_lengths==[0,0] { self.next_exe[t]=(Backend::Disk,0,false); }
        // Path calls: (dirfd argument, path argument, follow the last link).
        let spec=match n {
            33|34|35|78=>Some((Some(0),1,false)),
            36=>Some((Some(1),2,false)),
            37=>Some((Some(0),1,e&0x400!=0)),
            38|276=>Some((Some(0),1,false)),
            43|45|49|221|5|8|11|14=>Some((None,0,true)),
            6|9|12|15=>Some((None,0,false)),
            51=>Some((None,0,true)),
            39=>Some((None,0,b&8==0)),
            27=>Some((None,1,c&0x0200_0000==0)),
            48=>Some((Some(0),1,true)),
            53=>Some((Some(0),1,true)),
            439|452=>Some((Some(0),1,d&AT_SYMLINK_NOFOLLOW==0)),
            54|281=>Some((Some(0),1,e&AT_SYMLINK_NOFOLLOW==0)),
            56=>Some((Some(0),1,c&0o100000==0 && c&0o300!=0o300)),
            79|88=>Some((Some(0),1,d&AT_SYMLINK_NOFOLLOW==0)),
            291=>Some((Some(0),1,c&AT_SYMLINK_NOFOLLOW==0)),
            _=>None,
        };
        if self.alone {
            if n==25 && b==0x4e505243 { return Ok(Step::Reply(self.synthetic_control(r)?)) }
            if n==25 && b==0x4e475250 { return Ok(Step::Reply(self.set_groups(r)?)) }
            if n==25 && b==0x4e434150 { return Ok(Step::Reply(self.set_caps(r)?)) }
            if n==25 && b==0x4e434151 { return Ok(Step::Reply(self.exe_caps(r)?)) }
            if n==25 && b==0x4e434152 { return Ok(Step::Reply(self.exe_meta(r)?)) }
            if n==25 && b==0x4e545459 { return Ok(Step::Reply(self.console_control(r)?)) }
            if n==25 && b==0x4e534e53 { return Ok(Step::Reply(self.edit_ns(r)?)) }
            if n==25 && b==0x4e464453 { return Ok(Step::Reply(self.edit_fd(r)?)) }
            if self.tables[t].dispatcher!=0 && (matches!(n,23|24) || n==25 && matches!(b,0|2|4|1030)) {
                return Ok(Step::Snapshot(0))
            }
            // Give Python one consistent view of the slot and description.
            // Never expose an internal file index or mount flags.
            if self.tables[t].dispatcher!=0 && n==25 && matches!(b,1|3) {
                let fd=a as u32 as usize;
                let i=self.tables[t].index(fd)?;
                let flags=if i==1 {2} else {self.files[i].flags as u32 as usize};
                let cloexec=(self.tables[t].slots[fd]&CLOEXEC!=0) as usize;
                return Ok(Step::Snapshot(flags | cloexec<<32))
            }
            if matches!(n,29|64|66) && self.tables[t].dispatcher!=0 && self.tables[t].index(a)==Ok(1) {
                let size=ipc::terminal();
                if n==29 {
                    let change=matches!(b,0x5402..=0x5404|0x5410);
                    let flag=if change && self.background(t,false) { crate::handoff::BACKGROUND } else { 0 };
                    return Ok(Step::Snapshot(size | flag))
                }
                if size!=0 && c!=0 && self.background(t,true) {
                    return Ok(Step::Snapshot(crate::handoff::BACKGROUND))
                }
            }
            if let Some(step)=self.ipc_route(t,r)? { return Ok(step) }
            if let Some(step)=self.console_fd(t,r)? { return Ok(step) }
        }
        if matches!(n,40|41) { return self.mount_call(t,r) }
        if matches!(n,200|203|206|211) {
            if let Some(step)=self.guest_socket(t,r)? { return Ok(step) }
        }
        if let Some((dirfd,arg,follow))=spec {
            let dirfd_value=dirfd.map_or(AT_FDCWD as usize,|i| r.args[i]);
            let addr=r.args[arg];
            // An empty path with AT_EMPTY_PATH, and futimens, name the
            // descriptor. readlinkat needs no flag: it reads an O_PATH
            // descriptor of a symlink, as runc does with /proc/self/fd links.
            let flags=match n { 37|54|281=>e, 79|88|439|452=>d, 291=>c, 78=>AT_EMPTY_PATH, _=>0 };
            // A restarted call's redirect names a path, as for an exec's loader.
            let redirected=(0..2).any(|k| self.rlen[k]>0 && self.rva[k]==addr);
            if n==88 && addr==0 || flags&AT_EMPTY_PATH!=0 && !redirected && {
                let mut probe=[0u8;1];
                r.token.read(addr,&mut probe) && probe[0]==0
            } {
                let fd=dirfd_value as u32 as i32;
                if fd==AT_FDCWD && n==78 { return Err(ENOENT) }
                if fd==AT_FDCWD && n!=88 {
                    // The working directory itself.
                    let mut out=[0u8;PATH];
                    let res=self.resolve(t,AT_FDCWD as usize,b".",true,&mut out)?;
                    if self.tables[t].dispatcher!=0 && res.fs==Backend::Proc {
                        return self.synthetic_path(r,&res,&out[..res.len],follow,false)
                    }
                    return self.at_path(t,r,res,&out,arg,dirfd)
                }
                let i=self.tables[t].index(fd as usize)?;
                let f=self.files[i];
                if self.alone && f.backend==Backend::Proc { return self.synthetic_fd(t,r,i) }
                if n==37 { return self.link_fd(t,r,f) }
                if n==281 && f.backend==Backend::Ipc { return Err(EACCES) }
                if n==281 && !f.backend.proxy() && f.backend!=Backend::Notify { return self.exec_fd(t,r,i,f) }
                if f.handle==hostfs::FILE {
                    if let Some(step)=self.host_fd(r)? {return Ok(step)}
                }
                if f.backend.proxy() { return Ok(Step::Proxy(f.backend,None)) }
                if self.tables[t].dispatcher!=0 && matches!(n,79|291) && !matches!(f.backend,Backend::Ipc|Backend::Notify) {
                    return self.stage_stat(r,f.backend,f.ino)
                }
                if self.tables[t].dispatcher!=0 && matches!(n,79|291) && f.backend==Backend::Ipc {
                    let info=self.ipc_info(f);
                    return self.stage_info(r,&info)
                }
                if !matches!(f.backend,Backend::Ipc|Backend::Notify) {
                    if matches!(n,54|88|452) { self.check_attr(t,f.backend,f.ino,r)?; }
                    if n==439 { self.check_mode(t,f.backend,f.ino,(c&7) as i64)?; }
                }
                let done=self.fd_meta(t,r,f)?;
                if matches!(n,54|88|452) { self.fd_event(i,IN_ATTRIB); }
                return Ok(Step::Reply(done))
            }
            let mut out_uninit=core::mem::MaybeUninit::<[u8;PATH]>::uninit();
            let out=unsafe { &mut *out_uninit.as_mut_ptr() };
            let res=self.user_path(t,r,arg,dirfd_value,follow,out)?;
            if res.fs==Backend::Ipc { return self.ipc_path(t,r,res.mount.unwrap()) }
            if self.tables[t].dispatcher!=0 && res.fs==Backend::Proc && n!=39 {
                return self.synthetic_path(r,&res,&out[..res.len],follow,res.slash)
            }
            return self.at_path(t,r,res,out,arg,dirfd)
        }
        match n {
            17=>{
                // The working directory as the root sees it.
                let (here,root)=(stored(cwd(self.fx(t))),stored(root_path(self.fx(t))));
                let mut buf=[0u8;PATH+16];
                let n=if root==b"/" { buf[..here.len()].copy_from_slice(here); here.len() }
                else if here==root { buf[0]=b'/'; 1 }
                else if matches_path(here,root) { let k=here.len()-root.len(); buf[..k].copy_from_slice(&here[root.len()..]); k }
                else { buf[..13].copy_from_slice(b"(unreachable)"); buf[13..13+here.len()].copy_from_slice(here); 13+here.len() };
                if n+1>b { return Err(ERANGE) }
                copy_out(r.token,a,&buf[..n+1])?;
                Ok(Step::Reply(n as i64+1))
            }
            26=>self.inotify_init(t,a),
            28=>self.rm_watch(t,r),
            72=>self.select(t,r),
            73=>self.poll(t,r),
            // Exits write mappings back. The initial process's exit ends
            // the VM, so it cleans the image as an unmount would. msync
            // with MS_SYNC (4) and sync make everything durable.
            81|93|94|227=>{
                if n!=93 || r.tid as usize==r.group { self.flush_maps(); }
                let mode=match n {
                    94 if r.group==self.init_group=>Some(SYNC_CLEAN),
                    93 if r.group==self.init_group && r.tid as usize==r.group=>Some(SYNC_CLEAN),
                    81=>Some(SYNC_COMMIT),
                    227 if c&4!=0=>Some(SYNC_COMMIT),
                    _=>None,
                };
                if let Some(mode)=mode {
                    if !self.roots[0].is_empty() {
                        if let Err(e)=self.sync(Backend::Disk,mode,0) {
                            if n==81 || n==227 {return Err(e)}
                        }
                    }
                    if self.nanofs.mounted && mode==SYNC_CLEAN {
                        self.nanofs.sync_superblock();
                    }
                }
                if n==93 { self.drop_slot(r.tid); }
                Ok(Step::Proxy(Backend::Host,None))
            }
            166=>{
                let old=core::mem::replace(&mut self.tables[t].mask,a&0o777);
                if self.alone { Ok(Step::Snapshot(old)) } else { Ok(Step::Proxy(Backend::Host,None)) }
            }
            21=>match self.notifier_of(t,c) {
                Some(k)=>{
                    let s=self.stage(r)?;
                    self.list_notifiers(s,&[(c,k)]);
                    Ok(Step::Proxy(Backend::Host,Some(s)))
                }
                None if self.guest_fd(t,c).is_some()=>Err(EPERM),
                None=>Ok(Step::Proxy(Backend::Host,None)),
            },
            71|76|285=>{
                let (src,dst)=match n { 71=>(b,a), 76|285=>(a,c), _=>unreachable!() };
                if let (Some(si),Some(di))=(self.guest_fd(t,src),self.guest_fd(t,dst)) {
                    if n==71 || n==285 { return Ok(Step::Reply(self.copy_file(r,si,di)?)) }
                    return Err(-22)
                }
                if self.guest_fd(t,src).is_some() || self.guest_fd(t,dst).is_some() {
                    // Callers fall back to read and write.
                    return Err(if n==285 {EXDEV} else {-22})
                }
                Ok(Step::Proxy(Backend::Host,None))
            }
            // close_range without the service: every descriptor is here.
            436 if self.alone=>{
                let (first,last)=(a as u32 as usize,b as u32 as usize);
                if first>last || c & !6 !=0 { return Err(-22) }
                for fd in first..=last.min(FDS-1) {
                    if self.tables[t].slots[fd]==0 { continue }
                    if c&4!=0 { self.tables[t].slots[fd]|=CLOEXEC; } else { let _=self.close(t,fd); }
                }
                Ok(Step::Reply(0))
            }
            436=>{
                // close_range: guest descriptors here, Python's by proxy.
                let (first,last)=(a as u32 as usize,b as u32 as usize);
                if first>last || c & !6 !=0 { return Err(-22) }
                for fd in first..=last.min(FDS-1) {
                    let slot=self.tables[t].slots[fd];
                    if slot==0 { continue }
                    let host=matches!(slot&!CLOEXEC,1|2) || self.files[(slot&!CLOEXEC) as usize].backend.proxy();
                    if c&4!=0 { self.tables[t].slots[fd]|=CLOEXEC; }
                    else if host && slot&!CLOEXEC<=2 { self.tables[t].slots[fd]=0; }
                    else { let _=self.close(t,fd); }
                }
                Ok(Step::Proxy(Backend::Host,None))
            }
            222=>self.mmap(t,r),
            279 if self.alone=>Ok(Step::Reply(self.memfd(t,r)?)),
            267=>{
                let Ok(i)=self.tables[t].index(a) else {return Err(EBADF)};
                let f=self.files[i];
                if f.backend.proxy(){return Ok(Step::Proxy(f.backend,None))}
                if f.backend==Backend::Notify { return Ok(Step::Reply(0)) }
                self.flush_maps();
                Ok(Step::Reply(self.sync(f.backend,SYNC_COMMIT,0)?))
            }
            7|10|13|16|23|24|25|29|32|44|46|47|50|52|55|57|61..=70|80|82|83|223=>{
                let i=self.tables[t].index(a)?;
                let f=self.files[i];
                if self.alone && f.backend==Backend::Proc { return self.synthetic_fd(t,r,i) }
                if f.backend.proxy(){
                    if f.handle==hostfs::FILE {
                        if let Some(step)=self.host_fd(r)? {return Ok(step)}
                    }
                    if n==50 { return self.fchdir_host(t,r,f) }
                    return Ok(Step::Proxy(f.backend,None))
                }
                if f.backend==Backend::Notify && !matches!(n,23|24|25|57|32) { return self.notify_fd(t,r,i) }
                self.by_fd(t,r,i)
            }
            _=>Ok(Step::Proxy(Backend::Host,None)),
        }
    }

    pub(super) fn fchdir_host(&mut self,t:usize,r:&Request,f:Description)->Result<Step,i64> {
        // A directory Python opened keeps the canonical path it reported.
        if f.dir!=0 { store(cwd(self.fx(t)),stored(dir_path(f.dir))); return Ok(Step::Reply(0)) }
        let s=self.stage(r)?;
        head(s)[0]|=STAGE_CHDIR;
        store(pending(s),b"");
        Ok(Step::Proxy(f.backend,Some(s)))
    }

    // linkat(fd, "", ..., AT_EMPTY_PATH): a new name for the open file.
    pub(super) fn link_fd(&mut self,t:usize,r:&Request,f:Description)->Result<Step,i64> {
        let mut out=[0u8;PATH];
        let dest=self.user_path(t,r,3,r.args[2],false,&mut out)?;
        if f.backend.proxy()!=dest.fs.proxy() { return Err(EXDEV) }
        if f.backend.proxy() { return self.forward_at(r,&dest,&out,3,Some(2),1) }
        if f.view.is_some() || dest.mount.is_some_and(|m|self.view(m).is_some()) {return Err(EOPNOTSUPP)}
        if f.backend!=dest.fs { return Err(EXDEV) }
        if dest.ro { return Err(EROFS) }
        if self.node(f.backend,f.ino)?.dir() { return Err(EPERM) }
        self.change_dirent(t,&dest,false)?;
        self.create(&dest,&out[..dest.len],0,f.ino,&[])?;
        self.notify(f.backend,f.ino,IN_ATTRIB,dest.parent,last_name(&out[..dest.len]),IN_CREATE,0,false,false);
        Ok(Step::Reply(0))
    }

    // A Unix socket path on a guest volume. Sockets are Python's host
    // sockets, but their names live here: bind makes the socket inode and
    // connect and send need one. Python gets the inode's identity, which
    // holds across renames, bind mounts and namespaces, to find its host
    // socket by. Paths elsewhere stay Python's to walk.
    pub(super) fn guest_socket(&mut self,t:usize,r:&Request)->Result<Option<Step>,i64> {
        let n=r.number;
        let (address,len)=match n {
            200|203=>(r.args[1],r.args[2]),
            206=>(r.args[4],r.args[5]),
            _=>{
                let mut header=[0u8;16];
                if !r.token.read(r.args[1],&mut header) { return Ok(None) }
                (u64::from_le_bytes(header[..8].try_into().unwrap()) as usize,
                 u32::from_le_bytes(header[8..12].try_into().unwrap()) as usize)
            }
        };
        let mut start=[0u8;3];
        if address==0 || len<3 || !r.token.read(address,&mut start) { return Ok(None) }
        // AF_UNIX with a path, not an abstract name, on a socket Python holds.
        if u16::from_le_bytes([start[0],start[1]])!=1 || start[2]==0 { return Ok(None) }
        let python=match self.tables[t].index(r.args[0]) {
            Ok(i)=>i<=2 || self.files[i].backend.proxy(),
            Err(_)=>false,
        };
        if !python { return Ok(None) }
        let mut raw=[0u8;PATH];
        let length=path(r.token,address+2,&mut raw)?.min(len-2);
        let bind=n==200;
        let mut out=[0u8;PATH];
        let mut res=self.resolve(t,AT_FDCWD as usize,&raw[..length],!bind,&mut out)?;
        if let Some(m)=res.mount.filter(|&m|self.view(m).is_some()) {
            if bind {
                if res.node.is_some() {return Err(EADDRINUSE)}
                if res.ro {return Err(EROFS)}
                let name=&out[..res.len];
                self.overlay_change(m,&mut res,name,r)?;
            }
            if let Backend::Remote(id)=res.fs {
                let key=if bind {res.parent} else {res.node.ok_or(ENOENT)?.ino};
                let leaf=if bind {last_name(&out[..res.len])} else {&[]};
                let s=self.stage(r)?;
                head(s)[6]=id as i64;
                head(s)[7]=key;
                self.stage_components(s,b"/.nano-remote",leaf,SOCKET_ARG);
                return Ok(Some(Step::Proxy(Backend::Host,Some(s))))
            }
        }
        if res.fs.proxy() || res.trusted<res.len { return Ok(None) }
        let ino=self.socket_node(t,&res,&out[..res.len],bind)?;
        let identity=self.identity(res.fs,ino);
        Ok(Some(self.stage_name(r,b"/.nano-socket",&identity,SOCKET_ARG)?))
    }

    // The inode of a socket's path: a new one for bind.
    pub(super) fn socket_node(&mut self,t:usize,res:&Resolved,name:&[u8],bind:bool)->Reply {
        if !bind {
            let node=res.node.ok_or(ENOENT)?;
            if node.mode&TYPE!=SOCK { return Err(ECONNREFUSED) }
            self.check_mode(t,res.fs,node.ino,2)?;
            return Ok(node.ino)
        }
        if res.node.is_some() { return Err(EADDRINUSE) }
        if res.ro { return Err(EROFS) }
        self.change_dirent(t,res,false)?;
        let mode=SOCK|(0o777&!(self.tables[t].mask as i64));
        let ino=self.create(res,name,mode,0,&[])?;
        self.notify(res.fs,ino,0,res.parent,last_name(name),IN_CREATE,0,false,false);
        Ok(ino)
    }

    // "<dev>-<ino>" in hex: a node's identity for Python, which holds
    // across renames, bind mounts and namespaces.
    pub(super) fn identity(&self,fs:Backend,ino:i64)->[u8;33] {
        let mut out=[b'-';33];
        for (i,value) in [self.dev(fs),ino as u64].into_iter().enumerate() {
            for shift in 0..16 {
                out[i*17+15-shift]=b"0123456789abcdef"[(value>>(shift*4)&15) as usize];
            }
        }
        out
    }

    // Hands Python a call with argument `arg` staged as base and name: a
    // node Python serves by what the VFS found, not by its path.
    pub(super) fn stage_name(&mut self,r:&Request,base:&[u8],name:&[u8],arg:usize)->Result<Step,i64> {
        let s=self.stage(r)?;
        self.stage_components(s,base,name,arg);
        Ok(Step::Proxy(Backend::Host,Some(s)))
    }

    pub(super) fn stage_components(&self,s:usize,base:&[u8],name:&[u8],arg:usize) {
        let a=area(slot_base(s)+PATH,PATH);
        a[..base.len()].copy_from_slice(base);
        a[base.len()]=0;
        a[base.len()+1..base.len()+1+name.len()].copy_from_slice(name);
        a[base.len()+1+name.len()]=0;
        let h=head(s);
        h[0]|=STAGE_PATH0;
        h[1]&=!(0xff|0xff<<16);
        h[1]|=arg as i64|0xff<<16;
    }

    // The Linux device number of a node whose INFO is in the buffer, given
    // INFO's reply: the target length.
    pub(super) fn rdev(&self,length:i64)->u64 {
        let mode=word(&self.buf.0,1);
        if mode&TYPE!=CHR || length!=8 { return 0 }
        u64::from_le_bytes(self.buf.0[88..96].try_into().unwrap())
    }

    // Opens a device node by handing Python the name of the fake device
    // its number names, staged as "/.nano-device" and that name.
    pub(super) fn guest_device(&mut self,r:&Request,fs:Backend,ino:i64)->Result<Step,i64> {
        let length=self.call(fs,INFO,ino,0,0,0)?;
        let rdev=self.rdev(length);
        let (major,minor)=((rdev>>8)&0xfff,(rdev&0xff)|((rdev>>12)&0xfff00));
        let name=DEVICES.iter().find(|d|d.0==major && d.1==minor).ok_or(ENXIO)?.2;
        if self.tables[self.caller.0].dispatcher!=0 {
            let mut path=[0;32];
            path[..5].copy_from_slice(b"/dev/");
            path[5..5+name.len()].copy_from_slice(name);
            return self.synthetic_path(r,&NOWHERE,&path[..5+name.len()],true,false)
        }
        self.stage_name(r,b"/.nano-device",name,1)
    }

    // A forward that stages path argument `arg` as path `which`.
    pub(super) fn forward_at(&mut self,r:&Request,res:&Resolved,out:&[u8],arg:usize,dirfd:Option<usize>,which:usize)->Result<Step,i64> {
        let s=self.stage(r)?;
        if !res.raw { self.stage_path(s,which,arg,dirfd,out,res); }
        Ok(Step::Proxy(res.fs,Some(s)))
    }

    // fstat, statx, fchownat and utimensat of a descriptor itself.
    pub(super) fn fd_meta(&mut self,t:usize,r:&Request,f:Description)->Reply {
        let [_,_,c,d,e,_]=r.args;
        if f.view.is_some_and(|v|v.lower()) && matches!(r.number,54|88|452) {return Err(EOPNOTSUPP)}
        if f.backend==Backend::Notify {
            return match r.number { 79=>self.anon_stat(f,r.token,c), 78=>Err(ENOENT), _=>Err(-22) }
        }
        if f.backend==Backend::Ipc {
            return match r.number {
                79=>self.ipc_stat(f,r.token,c),
                78=>Err(ENOENT),
                54|452=>self.ipc_own_at(t,f,r),
                _=>Err(-22),
            }
        }
        match r.number {
            79=>self.stat(f.backend,f.ino,r.token,c),
            291=>self.statx(f.backend,f.ino,r.token,e),
            54=>self.call(f.backend,ATTR,f.ino,1,c as u32 as i64,d as u32 as i64),
            // fchmodat2 and faccessat2 of the descriptor, as runc uses.
            452=>self.call(f.backend,ATTR,f.ino,0,c as i64,0),
            439=>{
                let node=self.node(f.backend,f.ino)?;
                if c&2!=0 && !self.writable(f.backend) { Err(EROFS) }
                else if c&1!=0 && !node.dir() && node.mode&0o111==0 { Err(EACCES) }
                else { Ok(0) }
            }
            88=>self.utimes(f.backend,f.ino,r.token,c),
            78=>{
                if !self.node(f.backend,f.ino)?.link() { return Err(ENOENT) }
                let size=(self.call(f.backend,INFO,f.ino,0,0,0)? as usize).min(r.args[3]);
                copy(r.token,r.args[2],&mut self.buf.0[88..88+size],true)?;
                Ok(size as i64)
            }
            _=>Err(EBADF),
        }
    }
}
