// The guest dispatcher supplies node metadata and contents, and takes
// writes. Only the VFS allocates descriptors and advances shared file
// positions. A descriptor keeps a snapshot of its node's contents in cache
// pages. A read from the start asks for new contents first, as a proc file
// rewound on Linux shows its state at that moment.
use super::*;
use crate::handoff;

use crate::limits::files::{SYNTHETIC_BYTES as LIMIT, SYNTHETIC_FILES, SYNTHETIC_MOUNTS};
pub(super) const PAYLOAD:usize=2*PATH; // The most one write passes on
struct Snapshot {
    used:bool,
    fixed:bool, // A one-shot service reply needs no dispatcher on rewind.
    fresh:bool, // The contents just came, for the read that asked
    info:handoff::Metadata,
    len:usize,
    page:u32,
    pages:u32,
    name:[u8;NAME], // What the dispatcher calls it, wherever it is mounted
}
static mut POOL:[Snapshot;SYNTHETIC_FILES]=[const { Snapshot{used:false,fixed:false,fresh:false,info:[0;13],len:0,page:0,pages:0,name:[0;NAME]} };SYNTHETIC_FILES];

// The dispatcher's nodes are mounts of kind 3. The second byte of the kind
// says which file system, whose nodes the dispatcher knows below this name.
// A bind mount of a node inside one has a root of its own instead.
pub(super) const KINDS:[(&[u8],&[u8]);7]=[(b"proc",b"/proc"),(b"devtmpfs",b"/dev"),(b"devpts",b"/dev/pts"),
    (b"sysfs",b"/sys"),(b"cgroup2",b"/cgroup2"),(b"mqueue",b"/mqueue"),(b"nsfs",b"/proc/.ns")];
const NAME:usize=512;
const TARGET:i64=-1; // In place of a bind's flags: the node is what to mount on
#[derive(Clone,Copy)]
struct Root { mounts:u32, name:[u8;NAME] }
static mut ROOTS_BOUND:[Root;SYNTHETIC_MOUNTS]=[Root{mounts:0,name:[0;NAME]};SYNTHETIC_MOUNTS];
fn bound_roots()->&'static mut [Root;SYNTHETIC_MOUNTS] { unsafe { &mut *(&raw mut ROOTS_BOUND) } }

// Whether any open node's name, or mounted one's, is such a one.
pub(super) fn named(is:impl Fn(&[u8])->bool)->bool {
    bound_roots().iter().any(|b|b.mounts>0 && is(text(&b.name)))
        || unsafe { &*(&raw const POOL) }.iter().any(|p|p.used && is(text(&p.name)))
}

fn text(name:&[u8;NAME])->&[u8] { &name[..name.iter().position(|&b|b==0).unwrap_or(NAME)] }
fn set_text(to:&mut [u8;NAME],name:&[u8])->Result<(),i64> {
    if name.len()>=NAME { return Err(ENAMETOOLONG) }
    to[..name.len()].copy_from_slice(name);
    to[name.len()]=0;
    Ok(())
}

pub(super) fn mounted(m:Option<usize>)->bool { m.is_some_and(|m|rec(m).kind&255==3) }

// The kind for mounting a file system by its type's name.
pub(super) fn kind_of(name:&[u8])->Option<u32> {
    KINDS.iter().position(|k|k.0==name && name!=b"nsfs").map(|k|3|(k as u32)<<8)
}

// A mount of kind 3 came or went. Its backend is its bound root's number.
pub(super) fn count_root(kind:u32,backend:u64,up:bool) {
    if kind&255!=3 || backend==0 { return }
    let n=&mut bound_roots()[backend as usize-1].mounts;
    *n=if up {*n+1} else {*n-1};
}

fn root_of(m:usize)->&'static [u8] {
    let r=rec(m);
    if r.backend!=0 { return text(&bound_roots()[r.backend as usize-1].name) }
    KINDS[(r.kind>>8&255) as usize%KINDS.len()].1
}

impl Snapshot {
    fn data(&self)->&'static mut [u8] { cache_bytes(self.page,self.len) }
}

impl Vfs {
    // The dispatcher's name for an open node.
    pub(super) fn opened_name(&self,f:Description)->Option<&'static [u8]> {
        (self.alone && f.backend==Backend::Proc).then(||text(unsafe { &(&*(&raw const POOL))[f.ino as usize].name }))
    }

    // The dispatcher's name for a node at a canonical path: its length, and
    // how much of the path and of the name are the mount's. A descriptor's
    // node is in `parent`, and any other is what its path says.
    pub(super) fn node_name(&self,res:&Resolved,path:&[u8],out:&mut [u8;PATH])->Result<(usize,usize,usize),i64> {
        let (root,base):(&[u8],usize)=match res.mount {
            Some(m)=>(root_of(m),rec(m).path().len()),
            None if res.parent>2=>(text(unsafe { &(&*(&raw const POOL))[self.files[res.parent as usize].ino as usize].name }),path.len()),
            None=>(b"",0),
        };
        let rest=&path[base..];
        if root.len()+rest.len()>=PATH { return Err(ENAMETOOLONG) }
        out[..root.len()].copy_from_slice(root);
        out[root.len()..root.len()+rest.len()].copy_from_slice(rest);
        Ok((root.len()+rest.len(),base,root.len()))
    }

    // The dispatcher's mounts, in a namespace for the processes it serves.
    pub(super) fn delegate_mounts(&mut self,t:usize) {
        let group=self.tables[t].group as u64;
        let Some(n)=self.copy_ns(self.tns[t] as usize,crate::handoff::MOUNTS_OF as u64+group) else {return};
        self.changing(n);
        for k in 0..4 { let _=self.add_mount(n,KINDS[k].1,3|(k as u32)<<8,0,0); }
        let _=self.add_mount(n,b"/sys/fs/cgroup",3|4<<8,0,0);
        self.changing(n);
        self.set_ns(t,n);
    }

    // mount(2) with MS_BIND of a node: the dispatcher finds which it is.
    pub(super) fn bind_node(&mut self,r:&Request,res:&Resolved,from:&[u8],to:&[u8],flags:usize)->Result<Step,i64> {
        let step=self.synthetic_path(r,res,from,true,false)?;
        let Step::Snapshot(key)=step else {return Err(EIO)};
        let s=key&4095;
        store(slot_base(s)+2*PATH,to);
        head(s)[11]=flags as i64;
        Ok(step)
    }

    // Whether a node to mount on exists, and is a directory if it must be,
    // only the dispatcher knows. It notes the answer and has the call start
    // over, which then finds the note.
    pub(super) fn check_target(&mut self,r:&Request,res:&Resolved,path:&[u8],dir:bool)->Result<Option<Step>,i64> {
        if !self.alone || !mounted(res.mount) || core::mem::take(&mut self.checked)==r.tid { return Ok(None) }
        let step=self.synthetic_path(r,res,path,true,dir)?;
        let Step::Snapshot(key)=step else {return Err(EIO)};
        head(key&4095)[11]=TARGET;
        Ok(Some(step))
    }

    fn finish_bind(&mut self,t:usize,s:usize,name:&[u8])->Reply {
        let flags=head(s)[11] as usize;
        let (from,to)=(stored(slot_base(s)+PATH),stored(slot_base(s)+2*PATH));
        let roots=bound_roots();
        let k=roots.iter().position(|b|b.mounts>0 && text(&b.name)==name)
            .or_else(||roots.iter().position(|b|b.mounts==0)).ok_or(ENOMEM)?;
        set_text(&mut roots[k].name,name)?;
        let kind=(0..KINDS.len()).filter(|&k|under(name,KINDS[k].1)).max_by_key(|&k|KINDS[k].1.len()).unwrap_or(0);
        let c=self.fs_of(t,self.slot_tids[s] as usize);
        let ns=self.tns[c] as usize;
        let ro=(flags&mount::MS_RDONLY!=0) as u32*MOUNT_RO;
        let list=if flags&mount::MS_REC!=0 { self.submounts(ns,from) } else { Smallvec{items:[0;MOUNTS],n:0} };
        self.changing(ns);
        if from!=to { self.drop_under(ns,to,true); }
        let done=self.add_mount(ns,to,3|(kind as u32)<<8,k as u64+1,ro).and_then(|_|if from!=to {self.copy_below(ns,&list,from,to,ro)} else {Ok(())});
        self.changing(ns);
        done.map(|_|0)
    }

    pub(super) fn synthetic_path(&mut self,r:&Request,res:&Resolved,path:&[u8],follow:bool,slash:bool)->Result<Step,i64> {
        match r.number {
            79 if r.args[3]&!0x1900!=0=>return Err(EINVAL),
            291 if r.args[2]&!0x7900!=0 || r.args[2]&0x6000==0x6000 || r.args[3]&0x80000000!=0=>return Err(EINVAL),
            34|35 if res.mount.is_some_and(|m|rec(m).flags&MOUNT_RO!=0)=>return Err(EROFS),
            27=>{ self.instance(self.tables.iter().position(|t|t.group==r.group).ok_or(EPERM)?,r.args[0])?; }
            34|35|40|43|48|49|53|54|56|78|79|291|439|452=>(),
            _=>return Err(EROFS),
        }
        let mut name=[0u8;PATH];
        let (len,base,root)=self.node_name(res,path,&mut name)?;
        let s=self.stage(r)?;
        let h=head(s);
        h[0]=handoff::SYNTHETIC as i64;
        h[2]=r.number as i64;
        h[3]=r.args[2] as u32 as i64;
        (h[7],h[8],h[9])=(base as i64,root as i64,r.args[0] as i64);
        h[10]=res.mount.is_some_and(|m|rec(m).flags&MOUNT_RO!=0) as i64;
        store(slot_base(s)+PATH,path);
        store(pending(s),&name[..len]);
        Ok(Step::Snapshot(handoff::SYNTHETIC | (slash as usize)<<45 | (follow as usize)<<44 |
            (h[15] as u32 as usize)<<12 | s))
    }

    // Hands a call on an open node to the dispatcher, by its name.
    fn synthetic_call(&mut self,r:&Request,i:usize,payload:usize)->Result<Step,i64> {
        self.synthetic_send(r,i,payload,text(unsafe { &(&*(&raw const POOL))[self.files[i].ino as usize].name }))
    }

    pub(super) fn synthetic_send(&mut self,r:&Request,i:usize,payload:usize,name:&[u8])->Result<Step,i64> {
        // The payload is in the page already, which staging leaves alone.
        let s=self.stage(r)?;
        let h=head(s);
        h[0]=handoff::SYNTHETIC as i64;
        h[2]=r.number as i64;
        h[4]=i as i64;
        h[5]=self.files[i].serial as i64;
        h[6]=payload as i64;
        store(pending(s),name);
        Ok(Step::Snapshot(handoff::SYNTHETIC | (h[15] as u32 as usize)<<12 | s))
    }

    fn drop_contents(&mut self,k:usize) {
        let p=unsafe { &mut (&mut *(&raw mut POOL))[k] };
        for page in p.page..p.page+p.pages { self.mark(page as usize,false); }
        (p.page,p.pages,p.len)=(0,0,0);
    }

    // Replaces snapshot k's contents.
    fn fill_contents(&mut self,k:usize,token:Token,addr:usize,len:usize)->Result<(),i64> {
        if len>LIMIT { return Err(-27) }
        let need=len.div_ceil(PAGE_SIZE) as u32;
        let mut pages=(0,0);
        if need>0 {
            pages=self.take(need).ok_or(ENOMEM)?;
            let result=if pages.1==need { copy(token,addr,cache_bytes(pages.0,len),false) } else { Err(ENOMEM) };
            if let Err(e)=result {
                for page in pages.0..pages.0+pages.1 { self.mark(page as usize,false); }
                return Err(e)
            }
        }
        self.drop_contents(k);
        let p=unsafe { &mut (&mut *(&raw mut POOL))[k] };
        (p.page,p.pages,p.len,p.fresh)=(pages.0,pages.1,len,true);
        Ok(())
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
                let size=24+path.len();
                if used+size>len { return Err(ERANGE) }
                let fields=[mount.id,mount.parent,if mount.kind&255==3 {mount.kind&0xffff} else {mount.kind&255},mount.flags&3,
                    if matches!(mount.kind&255, 0|1|5|7) {self.dev(kind_backend(mount.kind)) as u32} else {0},path.len() as u32];
                let at=addr.checked_add(used).ok_or(EFAULT)?;
                copy_out(r.token,at,fields.map(u32::to_le_bytes).as_flattened())?;
                copy_out(r.token,at.checked_add(24).ok_or(EFAULT)?,path)?;
                used+=size;
            }
            return Ok(used as i64)
        }
        if op==16 {
            // A change to a node: raise what its watchers want to know.
            let mut raw=[0u8;32+256];
            if !(32..raw.len()).contains(&len) { return Err(EINVAL) }
            if !r.token.read(addr,&mut raw[..len]) { return Err(EFAULT) }
            let n=|i:usize|u32::from_le_bytes(raw[16+4*i..20+4*i].try_into().unwrap());
            self.notify(Backend::Proc,word(&raw,0),n(0),word(&raw,1),&raw[32..len],n(1),0,n(3)!=0,n(2)!=0);
            return Ok(0)
        }
        match op {
            #[cfg(not(feature = "internet"))]
            13=>return Ok(0), // No Internet sockets to enumerate.
            #[cfg(not(feature = "internet"))]
            19|24=>return Ok(0), // Topology and rule notifications have no packet consumer.
            #[cfg(not(feature = "internet"))]
            21|25|26=>return Err(EOPNOTSUPP),
            10=>return self.list_unix(r.token,addr,len,key as u32),
            #[cfg(feature = "internet")]
            19=>{ let done=topology::replace(r.token,addr,len); self.inet_rerouted(); return done }
            20=>return Ok(self.net_used(key as u32) as i64),
            #[cfg(feature = "internet")]
            24=>{ inet::set_rules(key!=0); return Ok(0) }
            #[cfg(feature = "internet")]
            25=>{
                let i=self.socket_index(t,key,ipc::INET).ok_or(EBADF)?;
                return self.inet_origin(t,i,r)
            }
            11=>return self.list_ptys(r.token,addr,len),
            #[cfg(feature = "internet")]
            13=>return self.list_inet(r.token,addr,len,key as u32),
            12=>{
                let mut raw=[0u8;12];
                if !r.token.read(addr,&mut raw) { return Err(EFAULT) }
                return self.own_pty(key,core::array::from_fn(|i|u32::from_le_bytes(raw[4*i..4*i+4].try_into().unwrap())))
            }
            _=>(),
        }
        if op==2 {
            let mut bits=[0u8;FDS/8];
            for (fd,&slot) in self.tables[t].slots.iter().enumerate() {
                if slot!=0 { bits[fd/8]|=1<<(fd%8); }
            }
            copy_out(r.token,addr,&bits)?;
            return Ok(0)
        }
        if op==18 {
            // The node behind a descriptor, wherever it is mounted.
            let i=self.tables[t].index(key)?;
            let name=self.opened_name(self.files[i]).filter(|_|i>2).ok_or(EINVAL)?;
            copy_out(r.token,addr,name)?;
            return Ok(name.len() as i64)
        }
        if op==3 || op==4 {
            let path=if op==4 {stored(cwd(self.fx(t)))} else {
                let i=self.tables[t].index(key)?;
                match self.files[i].backend {
                    Backend::Host=>b"/dev/console" as &[u8],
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
        #[cfg(feature = "internet")]
        if op==26 {
            if name!=b"/nat" { return Err(EINVAL) }
            let i=self.inet_pending(s).ok_or(EBADF)?;
            return self.inet_origin(t,i,r)
        }
        if op==0 {
            copy_out(r.token,addr,name)?;
            return Ok(name.len() as i64)
        }
        if op==24 { return Ok(h[10]) }
        if op==9 {
            // The dispatcher's name for the node: /proc/self is the caller's
            // only now, not when a descriptor has gone to another process.
            let mut raw=[0u8;PATH];
            if len>=PATH { return Err(ENAMETOOLONG) }
            if !r.token.read(addr,&mut raw[..len]) { return Err(EFAULT) }
            let named=&raw[..len];
            // The path changes with the name, unless that is in no mount.
            let (base,root)=(h[7] as usize,h[8] as usize);
            let mut path=[0u8;PATH];
            path[..base].copy_from_slice(&stored(slot_base(s)+PATH)[..base]);
            let rest=if root>0 && under(named,&name[..root]) {&named[root..]} else {
                // Not below the mount's root: its name will have to do.
                (h[7],h[8])=(0,0);
                named
            };
            let base=h[7] as usize;
            if base+rest.len()>=PATH { return Err(ENAMETOOLONG) }
            path[base..base+rest.len()].copy_from_slice(rest);
            store(slot_base(s)+PATH,&path[..base+rest.len()]);
            store(pending(s),named);
            return Ok(0)
        }
        if op==14 && h[2]==40 {
            if h[11]==TARGET {
                h[0]=0;
                self.checked=self.slot_tids[s] as _;
                return Ok(1)
            }
            // The node to bind, by its name.
            let mut raw=[0u8;NAME];
            if len>=NAME { return Err(ENAMETOOLONG) }
            if !r.token.read(addr,&mut raw[..len]) { return Err(EFAULT) }
            h[0]=0;
            return self.finish_bind(t,s,&raw[..len])
        }
        let path=stored(slot_base(s)+PATH);
        if op==7 {
            let n=h[6] as usize;
            if !matches!(h[2],29|64|66|68|70|203|206|211|269) || n>len { return Err(EINVAL) }
            copy_out(r.token,addr,area(slot_base(s)+PATH,n))?;
            return Ok(n as i64)
        }
        #[cfg(feature = "internet")]
        if op==21 { return self.inet_answer(r.token,s,addr) }
        if op==22 { return self.netlink_rest(r.token,s,addr,len) }
        if op==17 || op==23 {
            let i=h[4] as usize;
            if i<3 || i>=self.files.len() || !matches!(h[2],64|66|206|211) { return Err(EINVAL) }
            if self.files[i].refs==0 || self.files[i].serial!=h[5] as u32 { return Err(EBADF) }
            return if op==17 { self.netlink_answer(r.token,i,addr,len) } else { self.netlink_answers(r.token,i,addr,len) }
        }
        if op==8 {
            let i=h[4] as usize;
            if i<3 || i>=self.files.len() || !matches!(h[2],61|63..=70) { return Err(EINVAL) }
            let f=self.files[i];
            // Another thread may have closed the descriptor meanwhile.
            if f.refs==0 || f.serial!=h[5] as u32 || f.backend!=Backend::Proc { return Ok(0) }
            let mut advance=[0u8;8];
            if !r.token.read(addr,&mut advance) { return Err(EFAULT) }
            self.fill_contents(f.ino as usize,r.token,addr.checked_add(8).ok_or(EFAULT)?,len)?;
            self.files[i].cursor+=usize::from_le_bytes(advance);
            return Ok(0)
        }
        if op==15 && h[2]==27 {
            let mut raw=[0u8;16];
            if !r.token.read(addr,&mut raw) { return Err(EFAULT) }
            h[0]=0;
            let k=self.instance(t,h[9] as usize)?;
            return self.watch(k,h[3] as u32,Backend::Proc,word(&raw,0),word(&raw,1)!=0)
        }
        if op==5 && h[2]==49 {
            store(cwd(self.fs_of(t,self.slot_tids[s] as usize)),path);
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
            if mode&0o222==0 && flags&3!=0 { return Err(EACCES) }
            if mode&TYPE==REG && flags&3!=0 && h[10]!=0 { return Err(EROFS) }
        }
        if flags&0o40000!=0 && mode&TYPE!=DIR { return Err(ENOTDIR) }
        if flags&O_PATH==0 {
            let terminal=if info[1]==0x500 {self.terminal_of(t)} else {Some(pty::Terminal::Console)};
            let opened=match (info[1],terminal) {
                (0x10b,_)=>Some(self.open_log(t,flags)),
                (0x500,None)=>Some(Err(ENXIO)),
                (0x500,Some(pty::Terminal::Pty(n)))=>Some(self.open_slave(t,n,flags,true)),
                (0x500|0x501,_)=>{
                    self.tables[t].slots[fd]=1|if flags&0o2000000!=0 {CLOEXEC} else {0};
                    Some(Ok(fd as i64))
                }
                (0x502,_)=>Some(self.open_master(t,flags)),
                (dev,_) if dev>>8==136=>Some(self.open_slave(t,dev as usize&255,flags,false)),
                _=>None,
            };
            if let Some(opened)=opened {
                h[0]=0;
                return opened
            }
        }
        let pool=unsafe { &mut *(&raw mut POOL) };
        let k=pool.iter().position(|p|!p.used).ok_or(ENFILE)?;
        self.fill_contents(k,r.token,addr.checked_add(raw.len()).ok_or(EFAULT)?,len)?;
        let p=&mut pool[k];
        set_text(&mut p.name,name)?;
        p.fixed=false;
        p.fresh=false;
        let i=match self.describe(Description{backend:Backend::Proc,ino:k as i64,handle:-1,flags:flags|if h[10]!=0 {VIA_RO} else {0},refs:1,..EMPTY}) {
            Ok(i)=>i,
            Err(e)=>{ self.drop_contents(k); return Err(e) }
        };
        if mode&TYPE==DIR {
            let dir=self.keep_dir(path);
            if dir==0 { self.files[i]=EMPTY; self.drop_contents(k); return Err(ENFILE) }
            self.files[i].dir=dir;
        }
        p.info=info;
        p.used=true;
        store(fd_path(i),path);
        self.tables[t].slots[fd]=i as u16 | if flags&0o2000000!=0 {CLOEXEC} else {0};
        h[0]=0;
        Ok(fd as i64)
    }

    // A service may answer a pending openat with immutable bytes or an
    // empty listing. It never names a client, an fd or a path in the VFS.
    // In particular a listing does not grant a directory for path traversal.
    pub(super) fn reply_file(&mut self, r: &Request) -> Reply {
        let [_, inode, address, len, kind, _] = r.args;
        let peer = r.token.peer().ok_or(EINVAL)?;
        if peer.number != 56 || kind > 1 || kind == 1 && len != 0 || len > LIMIT {
            return Err(EINVAL);
        }
        let t = self.tables.iter().position(|x| x.group == peer.group && peer.group != 0).ok_or(EINVAL)?;
        let fd = self.snapshot(t, peer.args[2], kind == 1, inode, r.token, address, len);
        if !peer.reply(fd.unwrap_or_else(|e| e) as usize) {
            if let Ok(n) = fd { let _ = self.close(t, n as usize); }
            return Err(EINVAL);
        }
        Ok(0)
    }

    fn snapshot(&mut self, t: usize, flags: usize, dir: bool, inode: usize, token: Token, addr: usize, len: usize) -> Reply {
        if flags & 0o300 == 0o300 { return Err(EEXIST) }
        if flags & O_PATH == 0 && flags & 3 == 3 { return Err(EINVAL) }
        if dir && flags & O_PATH == 0 && flags & 3 != 0 { return Err(EISDIR) }
        if !dir && flags & 0o40000 != 0 { return Err(ENOTDIR) }
        let fd = self.tables[t].free(0)?;
        let k = unsafe { &*(&raw const POOL) }.iter().position(|p| !p.used).ok_or(ENFILE)?;
        self.fill_contents(k, token, addr, len)?;
        let i = match self.describe(Description {
            backend: Backend::Proc, ino: k as i64, handle: -1, flags, refs: 1, ..EMPTY
        }) {
            Ok(i) => i,
            Err(e) => { self.drop_contents(k); return Err(e) }
        };
        let p = unsafe { &mut *(&raw mut POOL[k]) };
        let mode = if dir { DIR | 0o555 } else { REG | 0o644 };
        let ino = if inode == 0 { self.files[i].serial as u64 } else { inode as u64 };
        p.info = [0, 0, PAGE, ino, mode as u64, 0, 0, 1, len as u64, 0, 0, 0, p.pages as u64];
        p.used = true;
        p.fixed = true;
        p.name[0] = 0;
        store(fd_path(i), b"");
        self.tables[t].slots[fd] = i as u16 | if flags & 0o2000000 != 0 { CLOEXEC } else { 0 };
        Ok(fd as i64)
    }

    pub(super) fn release_synthetic(&mut self,f:Description) {
        self.drop_contents(f.ino as usize);
        unsafe { POOL[f.ino as usize].used=false; }
    }

    pub(super) fn synthetic_fd(&mut self,t:usize,r:&Request,i:usize)->Result<Step,i64> {
        let f=self.files[i];
        let p=unsafe { &mut *(&raw mut POOL[f.ino as usize]) };
        let data=p.data();
        let [_,addr,count,offset,..]=r.args;
        let device=p.info[1];
        let n=match r.number {
            57=>return self.by_fd(t,r,i),
            23..=25 if p.fixed=>return self.by_fd(t,r,i),
            79|80|291 if p.fixed=>{
                let stat=match r.number {
                    291=>Self::put_statx(&p.info,r.token,r.args[4]),
                    79=>Self::put_stat(&p.info,r.token,count),
                    _=>Self::put_stat(&p.info,r.token,addr),
                };
                return stat.map(Step::Reply)
            }
            79|80|291=>{
                let s=self.stage(r)?;
                head(s)[0]=handoff::STAGE_STAT;
                head(s)[16..29].copy_from_slice(&p.info.map(|x|x as i64));
                return Ok(Step::Proxy(Backend::Host,Some(s)))
            }
            44=>return Ok(Step::Snapshot(handoff::SYNTHETIC|(p.info[0] as usize&255)|if f.flags&VIA_RO!=0 {256} else {0})),
            78 if p.info[4] as i64&TYPE==0o120000=>{
                let res=Resolved{parent:i as i64,..NOWHERE};
                return self.synthetic_path(r,&res,stored(fd_path(i)),false,false)
            }
            50 if f.dir!=0=>return self.fchdir_host(t,r,f),
            50=>return Err(ENOTDIR),
            _ if f.flags&O_PATH!=0=>return Err(EBADF),
            29=>return Err(ENOTTY),
            // What a truncating shell redirection does to a proc file: nothing.
            46 if f.flags&3!=0=>0,
            62=>{
                if device!=0 { return Ok(Step::Reply(0)) }
                let base=match count {0=>0,1=>f.cursor,2=>p.len,_=>return Err(EINVAL)};
                let pos=(base as i64).checked_add(addr as i64).filter(|&v|v>=0).ok_or(EINVAL)?;
                self.files[i].cursor=pos as usize;
                pos
            }
            61 if p.fixed && p.info[4] as i64 & TYPE == DIR=>0,
            61=>{
                if f.dir==0 { return Err(ENOTDIR) }
                if f.cursor==0 && !p.fresh { return self.synthetic_call(r,i,0) }
                p.fresh=false;
                let mut end=f.cursor;
                while end<p.len {
                    if p.len-end<20 { return Err(EIO) }
                    let size=u16::from_le_bytes([data[end+16],data[end+17]]) as usize;
                    if size<20 || size>p.len-end { return Err(EIO) }
                    if end+size-f.cursor>count { break }
                    end+=size;
                }
                if end==f.cursor && end<p.len { return Err(EINVAL) }
                if end<=f.cursor { return Ok(Step::Reply(0)) }
                copy_out(r.token,addr,&data[f.cursor..end])?;
                self.files[i].cursor=end;
                (end-f.cursor) as i64
            }
            63..=70=>{
                let write=r.number%2==0;
                if f.flags&3==if write {0} else {1} { return Err(EBADF) }
                if f.dir!=0 || p.fixed && p.info[4] as i64 & TYPE == DIR { return Err(EISDIR) }
                if p.fixed && write { return Err(EPERM) }
                let positional=r.number>=67;
                if positional && (offset as i64)<0 { return Err(EINVAL) }
                let mut pos=if positional {offset} else {f.cursor};
                let vector=matches!(r.number,65|66|69|70);
                if vector && count>1024 { return Err(EINVAL) }
                if device==0 && write {
                    let iovs=ipc::Iovs::of(&self.plain_call(t,r))?;
                    if iovs.total>PAYLOAD { return Err(EINVAL) }
                    let s=self.slot(r.tid,r.group).ok_or(EAGAIN)?;
                    iovs.gather(r.token,0,area(slot_base(s)+PATH,iovs.total))?;
                    return self.synthetic_call(r,i,iovs.total)
                }
                if device==0 {
                    if pos==0 && !p.fixed && !p.fresh { return self.synthetic_call(r,i,0) }
                    p.fresh=false;
                }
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
                        copy_out(r.token,a,&data[pos..pos+size])?;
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
