// Per-call plumbing: backend operations, descriptor and fs tables per
// group and thread, staging pages for Python, and notices it posts.

use super::*;

impl Vfs {
    pub(super) fn mount(&mut self) -> bool {
        let mut p = CONFIG as *const u8;
        let word = |p:&mut *const u8| unsafe {
            let n=(*p as *const u64).read_unaligned();
            *p=p.add(8);
            n
        };
        self.boot=word(&mut p) as i64;
        self.ticks=counter();
        self.alone=word(&mut p)!=0;
        self.internet_available=word(&mut p)!=0;
        self.internet_scoped=word(&mut p)!=0;
        if self.alone {
            unsafe { CACHE=LARGE_CACHE; PATHS=(LARGE_PATHS,LARGE_NAMES); }
            self.log_boot();
        }
        self.files[1].backend=Backend::Host;
        self.files[2].backend=Backend::Proc;
        self.changing(0);
        // FileServer.swift orders parents before children. Backend IDs stay
        // independent of mount order, including after a bind or pivot_root.
        for _ in 0..word(&mut p) {
            let kind=word(&mut p) as u32;
            let mode=word(&mut p) as u8;
            let base=word(&mut p) as usize;
            let size=word(&mut p);
            let len=word(&mut p) as usize;
            let path=unsafe { let s=core::slice::from_raw_parts(p,len); p=p.add(len); s };
            let ro=mode==1 || mode==4;
            let (kind,ino)=match kind_backend(kind) {
                Backend::NanoFs(id)=>{
                    let Some(image)=self.nanofs.get_mut(id as usize) else {return false};
                    if image.mounted {
                        if !ro || image.writable {return false}
                    } else if !image.mount(base,size as usize,if ro {1} else {mode}) {return false}
                    if self.alone {self.log_mount(b"nanofs: mounted on ",path);}
                    (kind,1)
                }
                Backend::Tmp(_)=>{
                    if path!=b"/" {
                        if let Some(m)=self.mount_of(0,b"/") {
                            let root=rec(m);
                            if overlay::index(root.kind).is_some() {
                                if self.layered_mount_point(path).is_err() {return false}
                            } else if let fs@Backend::NanoFs(_)=kind_backend(root.kind) {
                                if self.writable(fs) && self.mount_point(fs,path).is_err() {return false}
                            }
                        }
                    }
                    let Ok(id)=self.new_tmpfs(size,0o1777,0,0) else {return false};
                    self.tmp[id].writable=!ro;
                    if self.alone {self.log_mount(b"tmpfs: mounted on ",path);}
                    (1|(id as u32)<<8,self.tmp[id].root)
                }
                Backend::Directory(_)=>(kind,1),
                _=>return false,
            };
            let flags=if ro {BACKEND_RO|MOUNT_RO} else {0};
            let added=if mode==4 {
                self.mount_layered(path,Location{fs:kind_backend(kind),ino})
            } else { self.add_mount(0,path,kind,ino as u64,flags) };
            if added.is_err() {return false}
        }
        self.changing(0);
        true
    }

    fn mount_point(&mut self,fs:Backend,path:&[u8])->Result<(),i64> {
        let mut dir=1;
        for name in path.split(|&b| b==b'/').filter(|n| !n.is_empty()) {
            dir=match self.lookup_name(fs,dir,name) {
                Ok(node) if node.dir()=>node.ino,
                Ok(_)=>return Err(ENOTDIR),
                Err(ENOENT)=>{
                    self.buf.0[..name.len()].copy_from_slice(name);
                    self.call(fs,ADD,dir,name.len() as i64,DIR|0o755,0)?
                }
                Err(e)=>return Err(e),
            };
        }
        self.sync(fs,SYNC_COMMIT,0).map(|_| ())
    }

    pub(super) fn now(&self)->i64 {
        let frequency:u64;
        unsafe { asm!("mrs {}, cntfrq_el0",out(reg) frequency,options(nomem,nostack)); }
        let t=counter()-self.ticks;
        self.boot + ((t/frequency)*1_000_000_000 + (t%frequency)*1_000_000_000/frequency) as i64
    }

    pub(super) fn call(&mut self, fs:Backend, op:i64, key:i64, a:i64,b:i64,c:i64)->Reply {
        let now=self.now();
        let owner=if op==ADD && self.alone { self.tables[self.caller.0].creds.fs } else { (0,0) };
        match fs {
            Backend::Directory(id)=>directory::request(id,op,key,a,b,c,&mut self.buf.0),
            Backend::Remote(id)=>self.remote(id,op,key,a,b),
            Backend::NanoFs(id)=>{
                if self.direct>0 && matches!(op,WRITE|RESIZE) {
                    let ino=if op==WRITE { self.nanofs[id as usize].opened(key) } else { key };
                    self.unshare(fs,ino);
                }
                let words=[op,key,a,b,c,now];
                let n=self.nanofs[id as usize].request_as(words,&mut self.buf.0,owner)?;
                if n<0 { Err(n) } else { Ok(n) }
            }
            Backend::Tmp(_)=>{
                if op==USED { return Ok(self.tmpfs.used_pages_16k() as i64) }
                let words=[op,key,a,b,c,now];
                let n=self.tmpfs.request_as(words,&mut self.buf.0,owner)?;
                if n<0 { Err(n) } else { Ok(n) }
            }
            _=>Err(EOPNOTSUPP),
        }
    }

    pub(super) fn sync(&mut self,fs:Backend,mode:i64,ino:i64)->Reply {
        if matches!(fs,Backend::Directory(_)) { return self.call(fs,SYNC,ino,mode,0,0) }
        if let Backend::NanoFs(id)=fs {
            return self.nanofs[id as usize].commit(mode)
        }
        Ok(0)
    }

    // Request the backend's sync policy. Disposable NanoFS skips host barriers.
    pub(super) fn write_through(&mut self,f:Description)->Result<(),i64> {
        if f.flags&O_DSYNC==0 { return Ok(()) }
        if f.backend==Backend::NanoFs(0) && self.nanofs[0].durable {
            if let Some(e)=self.entry_for(f.backend,f.ino) { self.write_back(e); }
        }
        let mode=if f.flags&O_SYNC==O_SYNC {SYNC_COMMIT} else {SYNC_DATA};
        self.sync(f.backend,mode,f.ino).map(|_|())
    }

    pub(super) fn size(&mut self,fs:Backend,ino:i64)->Reply {
        self.call(fs,INFO,ino,0,0,0)?;
        Ok(word(&self.buf.0,5))
    }

    // The filesystem table of thread tid in descriptor table t.
    pub(super) fn fs_of(&self,t:usize,tid:usize)->usize {
        if self.threads_fs==0 { return t }
        self.tables.iter().position(|x| x.group==THREAD_FS|tid).unwrap_or(t)
    }

    // Table t's cwd, root and namespace, or the calling thread's own.
    pub(super) fn fx(&self,t:usize)->usize { if t==self.caller.0 {self.caller.1} else {t} }

    pub(super) fn thread_fs(&mut self,group:usize,tid:usize,create:bool) {
        let key=THREAD_FS|tid;
        if let Some(c)=self.tables.iter().position(|x| x.group==key) {
            abi::forget();
            self.release_ns(self.tns[c] as usize);
            self.tables[c]=UNUSED;
            self.tns[c]=0;
            self.owner[c]=0;
            *grec(c)=[0,0];
            self.threads_fs-=1;
        }
        if !create { return }
        let t=self.table(group);
        let c=self.table(key);
        self.owner[c]=group as u32;
        self.threads_fs+=1;
        self.tables[c].slots[..3].fill(0);
        store(cwd(c),stored(cwd(t)));
        store(root_path(c),stored(root_path(t)));
        self.set_ns(c,self.tns[t] as usize);
    }

    pub(super) fn table(&mut self,group:usize)->usize {
        // Searching unused descriptor tables faults in the whole array.
        if let Some(t)=self.tables[..self.table_end].iter().position(|t| t.group==group) { return t }
        let t=self.tables.iter().position(|t| t.group==0).expect("VFS group limit");
        self.table_end=self.table_end.max(t+1);
        // The initial process is the only one until it forks.
        if self.init_group==0 { self.init_group=group; }
        self.tables[t]=UNUSED;
        self.tables[t].slots[..3].fill(1);
        self.tables[t].group=group;
        if self.internet_available && !self.internet_scoped && group==self.init_group {
            // In VM-wide mode retain the VFS fallback even if allocation fails.
            abi::bind_set(group,crate::routes::INTERNET);
            self.tables[t].internet=Some(NetworkContext::INITIAL);
        }
        #[cfg(feature = "internet")]
        if self.alone && group&THREAD_FS==0 { self.origins.root(t,group); }
        self.tables[t].mask=0o22;
        store(cwd(t),b"/");
        store(root_path(t),b"/");
        self.tns[t]=0;
        self.nsrefs[0]+=1;
        *grec(t)=[group as u64,0];
        t
    }

    pub(super) fn describe(&mut self,d:Description)->Result<usize,i64> {
        let idx=(3..if self.alone {DESCRIPTIONS} else {FDS+3}).find(|&i|self.files[i].refs==0).ok_or(ENFILE)?;
        self.serial=self.serial.wrapping_add(1);
        self.files[idx]=Description{serial:self.serial,..d};
        if idx>self.max_file { self.max_file=idx; }
        store(fd_path(idx),match d.backend { Backend::Notify=>b"anon_inode:inotify" as &[u8], _=>b"" });
        Ok(idx)
    }

    pub(super) fn keep_dir(&mut self,path:&[u8])->u16 {
        let Some(i)=self.dirs.iter().position(|&u|!u) else { return 0 };
        self.dirs[i]=true;
        let d=(i+1) as u16;
        store(dir_path(d),path);
        d
    }

    pub(super) fn close(&mut self,t:usize,fd:usize)->Reply {
        let i=self.tables[t].index(fd)?;
        self.publish_socket(t,fd,false);
        self.tables[t].slots[fd]=0;
        if i<=2 { return Ok(0) }
        let f=self.files[i];
        if !f.backend.proxy() && self.nlocks>0 {
            let group=self.tables[t].group;
            self.unlock_owner(POSIX,group,Some((f.backend,f.ino)));
        }
        self.drop_file(i)
    }

    // One reference fewer to description i, from a descriptor or from a
    // message on its way through a Unix socket.
    pub(super) fn drop_file(&mut self,i:usize)->Reply {
        if i<=2 { return Ok(0) }
        let f=self.files[i];
        self.files[i].refs-=1;
        if self.files[i].refs==0 && i==self.max_file {
            while self.max_file>2 && self.files[self.max_file].refs==0 { self.max_file-=1; }
        }
        if f.refs==1 {
            self.check_detached(f.backend);
            if f.dir!=0 && f.view.is_some() {self.reap=true}
        }
        if f.refs>1 { self.collect_sockets(i); return Ok(0) }
        if self.alone && f.backend==Backend::Proc { self.release_synthetic(f); }
        if f.backend==Backend::Notify {
            self.free_notifier(f.ino as usize);
            if self.alone { self.drop_interests(i); }
            return Ok(0)
        }
        if f.backend==Backend::Ipc { self.ipc_release(i); return Ok(0) }
        if !f.backend.proxy() && f.flags&O_PATH==0 {
            self.fd_event(i,if f.flags&3!=0 {IN_CLOSE_WRITE} else {IN_CLOSE_NOWRITE});
        }
        if f.dir!=0 { self.dirs[f.dir as usize-1]=false; }
        if !f.backend.proxy() && self.nlocks>0 {
            self.unlock_owner(OFD,i<<32|f.serial as usize,None);
            self.unlock_owner(FLOCK,i<<32|f.serial as usize,None);
        }
        if f.handle>=0 {
            self.call(f.backend,CLOSE,f.handle,0,0,0)?;
            if self.nwatch>0 && self.unlinked(f.backend,f.ino,false) {
                self.notify(f.backend,f.ino,IN_DELETE_SELF,0,&[],0,0,false,true);
            }
        }
        Ok(0)
    }

    // Staging pages are per thread: a thread has one call at a time.
    // Probe from the same bucket for allocation, redirects and exit. A
    // tombstone is reusable but cannot end a search through a collision.
    pub(super) fn probe_slot(&self,tid:usize)->Result<usize,Option<usize>> {
        let tid=tid as u32;
        let start=(tid as usize).wrapping_mul(2654435761)%SLOTS;
        let mut free=None;
        for k in 0..SLOTS {
            let i=(start+k)%SLOTS;
            match self.slot_tids[i] {
                0=>{ free.get_or_insert(i); break }
                u32::MAX=>{ free.get_or_insert(i); }
                x if x==tid=>return Ok(i),
                _=>(),
            }
        }
        Err(free)
    }

    pub(super) fn slot(&mut self,tid:usize,group:usize)->Option<usize> {
        let i=match self.probe_slot(tid) {
            Ok(i)=>return Some(i),
            Err(free)=>free?,
        };
        self.slot_tids[i]=tid as u32;
        self.slot_groups[i]=group as u32;
        Some(i)
    }

    pub(super) fn drop_slot(&mut self,tid:usize) {
        if let Ok(i)=self.probe_slot(tid) { self.release_scratch(i); self.slot_tids[i]=u32::MAX; }
    }

    pub(super) fn stage(&mut self,r:&Request)->Result<usize,i64> {
        let s=self.slot(r.tid,r.group).ok_or(EAGAIN)?;
        self.seq=self.seq.wrapping_add(1);
        *head(s)=[0;32];
        head(s)[1]=-1;
        head(s)[15]=self.seq as i64;
        Ok(s)
    }

    // A path argument for Python: its canonical base, NUL, and the rest to
    // walk from there. Python ignores the argument's dirfd.
    pub(super) fn stage_path(&mut self,s:usize,which:usize,arg:usize,dirfd:Option<usize>,out:&[u8],res:&Resolved) {
        let a=area(slot_base(s)+(1+which)*PATH,PATH);
        let cut=res.trusted.clamp(1,res.len.max(1));
        let base=&out[..cut];
        let mut rest=&out[cut.min(res.len)..res.len];
        while rest.first()==Some(&b'/') { rest=&rest[1..] }
        a[..base.len()].copy_from_slice(base);
        a[base.len()]=0;
        let mut k=base.len()+1;
        a[k..k+rest.len()].copy_from_slice(rest);
        k+=rest.len();
        if res.slash && k+3<PATH {
            if rest.is_empty() { a[k]=b'.'; k+=1; }
            a[k]=b'/';
            k+=1;
        }
        a[k]=0;
        let h=head(s);
        h[0]|=if which==0 {STAGE_PATH0} else {STAGE_PATH1};
        let shift=which*8;
        h[1]&=!(0xff<<shift | 0xff<<(16+shift));
        h[1]|=(arg as i64)<<shift | (dirfd.unwrap_or(0xff) as i64)<<(16+shift);
    }

    pub(super) fn notice(&mut self,[group,op,arg,kind]:[usize;4]) {
        if group==0 && op==usize::MAX {bridge::ack(); self.ipc_touch(); return}
        if op==0 && group==0 {
            self.nanofs_events();
            return
        }
        if op==3 && self.alone {
            for table in self.tables[..self.table_end].iter_mut().filter(|t|t.dispatcher==group) { table.dispatcher=0; }
            self.session_exited(group);
        }
        if op==3 && !self.tables.iter().any(|x|x.group==group) {return}
        // The supervisor bound a direct child. Fork copies the flag.
        if self.alone && op==crate::handoff::NOTE_DELEGATE {
            if let Some(t)=self.tables.iter().position(|t|t.group==arg) {
                self.tables[t].dispatcher=group;
                self.delegate_mounts(t);
            }
            return
        }
        if self.alone && op==crate::handoff::NOTE_JOB {
            if let Some(table)=self.tables.iter_mut().find(|t|t.group==kind && kind!=0) {
                // A new session starts without a terminal of its own.
                if table.job>>32!=arg>>32 { table.detached=false; }
                table.job=arg;
                self.console_changed();
            }
            return
        }
        if self.alone && op==crate::handoff::NOTE_PASS { self.pty_pass(arg); return }
        if self.alone && matches!(op,crate::handoff::NOTE_UID|crate::handoff::NOTE_GID) {
            let t=self.table(group);
            abi::forget();
            let creds=&mut self.tables[t].creds;
            let ids=(arg as u32,(arg>>32) as u32);
            if op==crate::handoff::NOTE_UID { (creds.real.0,creds.fs.0)=ids; }
            else { (creds.real.1,creds.fs.1)=ids; }
            return
        }
        if self.alone && op==crate::handoff::NOTE_OBJECTS { self.objects_released(); return }
        if self.alone && op==crate::handoff::NOTE_SIGNAL_WAKE { self.signal_wake(); return }
        if op==NOTE_RELEASE { self.release_entry(arg,kind as u32); return }
        let t=self.table(group);
        match op {
            1 => {
                // A namespace Python already gave the child stays.
                let named=self.tables.iter().any(|x| x.group==arg);
                let child=self.table(arg);
                self.tables[child]=self.tables[t];
                self.tables[child].group=arg;
                self.inherit_network(t,kind,child);
                #[cfg(feature = "internet")]
                if self.alone { self.origins.fork(t,child,arg); }
                self.exe[child]=self.exe[t];
                self.next_exe[child]=(Backend::None,0,false);
                // The thread that forked may have a root of its own.
                let from=if self.alone {self.fs_of(t,kind)} else {t};
                store(cwd(child),stored(cwd(from)));
                store(root_path(child),stored(root_path(from)));
                if !named { self.set_ns(child,self.tns[from] as usize); }
                // The parent's descriptors can change between EL1 fork and this
                // notice. Publish from the child's actual table at the copy.
                for (fd,&slot) in self.tables[child].slots.iter().enumerate() {
                    let i=(slot & !CLOEXEC) as usize;
                    if i>2 {
                        self.files[i].refs+=1;
                        self.publish_socket(child,fd,true);
                    }
                }
            }
            2|3 => {
                // An exec's program is the one it staged, if any.
                self.exe[t]=if op==2 {self.next_exe[t]} else {(Backend::None,0,false)};
                #[cfg(feature = "internet")]
                if self.alone && op==2 {
                    let (fs,ino,_)=self.exe[t];
                    self.origins.exec(t,group,self.dev(fs),ino);
                }
                self.next_exe[t]=(Backend::None,0,false);
                for fd in 0..FDS {
                    let slot=self.tables[t].slots[fd];
                    if slot!=0 && (op==3 || slot&CLOEXEC!=0) { let _=self.close(t,fd); }
                    else if slot!=0 { self.publish_socket(t,fd,true); }
                }
                if op==3 {
                    for c in 0..GROUPS {
                        if self.owner[c]==group as u32 && self.tables[c].group&THREAD_FS!=0 {
                            let tid=self.tables[c].group&!THREAD_FS;
                            self.thread_fs(group,tid,false);
                        }
                    }
                    self.unlock_owner(POSIX,group,None);
                    self.drop_groups(t);
                    self.forget_nets(group,None);
                    #[cfg(feature = "internet")]
                    if self.alone { self.origins.exit(t); }
                    self.tables[t]=UNUSED;
                    self.release_ns(self.tns[t] as usize);
                    self.tns[t]=0;
                    *grec(t)=[0,0];
                    for i in 0..SLOTS {
                        if self.slot_groups[i]==group as u32 && !matches!(self.slot_tids[i],0|u32::MAX) {
                            self.release_scratch(i);
                            self.slot_tids[i]=u32::MAX;
                        }
                    }
                }
            }
            // Proxy completions ride the original syscall reply. A failed
            // open releases its reservation, a successful one records the
            // backend and close-on-exec flag. A directory keeps the path the
            // VFS staged for it. No callback to the host.
            NOTE_FD => {
                if arg<FDS {
                    let _=self.close(t,arg);
                    let value=(kind&0xffff) as u16;
                    let s=kind>>16;
                    if kind&hostfs::FD_FILE!=0 && kind&FD_DIR==0 {
                        if let Ok(idx)=self.describe(Description{backend:Backend::Host,handle:hostfs::FILE,refs:1,..EMPTY}) {
                            self.tables[t].slots[arg]=idx as u16 | (value&CLOEXEC);
                            return
                        }
                    }
                    if kind&FD_DIR!=0 && s!=0 && s<=SLOTS && !stored(pending(s-1)).is_empty() {
                        let path=stored(pending(s-1));
                        let backend=if value&3==2 {Backend::Proc} else {Backend::Host};
                        let d=self.keep_dir(path);
                        if d!=0 {
                            let flags=0;
                            if let Ok(idx)=self.describe(Description{view:None,backend,ino:0,handle:if kind&hostfs::FD_FILE!=0 {hostfs::FILE} else {-1},flags,refs:1,cursor:0,dir:d,serial:0,parent:0}) {
                                self.tables[t].slots[arg]=idx as u16 | (value&CLOEXEC);
                                return
                            }
                            self.dirs[d as usize-1]=false;
                        }
                    }
                    self.tables[t].slots[arg]=value&(3|CLOEXEC);
                }
            }
            NOTE_CWD|NOTE_ROOT => {
                if arg<SLOTS {
                    let c=self.fs_of(t,self.slot_tids[arg] as usize);
                    let path=stored(pending(arg));
                    if path.first()==Some(&b'/') { abi::forget(); store(if op==NOTE_CWD {cwd(c)} else {root_path(c)},path); }
                }
            }
            NOTE_FS => self.thread_fs(group,arg,kind!=0),
            NOTE_INIT => self.init_mounts(),
            NOTE_EVENTS => self.host_events(),
            NOTE_MOUNT => if arg<SLOTS { let c=self.fs_of(t,self.slot_tids[arg] as usize); self.mounted(c,arg) },
            crate::handoff::NOTE_NET => {
                let target=self.table(arg);
                self.new_network(target,arg);
                if kind!=0 { self.notice_ns(arg,t,kind); }
            }
            NOTE_NS => self.notice_ns(arg,t,kind),
            _ => (),
        }
    }
}
