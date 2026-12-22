// Shared mappings without the host service. A mapping's pages are the page
// cache's own, so it sees what read and write see, and what other processes
// store. Memory shared through no file is an entry with nothing behind it.
// The supervisor keeps the areas (linux/supervisor/areas.rs) and counts them
// per entry in the window; an entry stays while any is left. It passes on
// the faults of pages an area does not have yet.

use super::*;
use crate::handoff::{self, PageIn};

// Pages mapped at mmap, and the most a fault brings in: an aligned group.
use crate::limits::memory::{LARGE_FILE_PARTS, FAULT_PAGES as GROUP, FIRST_ANONYMOUS_PAGES as FIRST_ANONYMOUS, FIRST_FILE_PAGES as FIRST};
const MAP: usize = 2; // kernel/chain/supervisor.rs
const FILL: usize = 7; // kernel/chain/supervisor.rs
const SHARE: usize = 9; // kernel/chain/supervisor.rs
pub(super) const SHARED_BASE: usize = 0x2_8000_0000; // sharedMemoryBase in the runner
const PC: usize = 32; // In a caller's saved registers (guest/server.rs)

// memfd_create's flags, and what fcntl's F_ADD_SEALS keeps in the flags of
// a description, out of reach of F_GETFL.
const MFD_CLOEXEC: usize = 1;
const MFD_SEALING: usize = 2;
const SEALS: u32 = 48;
pub(super) const SEAL_SEAL: usize = 1;
pub(super) const SEAL_SHRINK: usize = 2;
pub(super) const SEAL_GROW: usize = 4;
pub(super) const SEAL_WRITE: usize = 8;
const SEAL_FUTURE: usize = 16;
pub(super) const SEAL_BITS: usize = 31<<SEALS;

fn object(e:usize)->&'static mut [u32;2] { unsafe { &mut *((GRANT+handoff::OBJECTS+e*8) as *mut [u32;2]) } }

pub(super) fn seals(f:&Description)->usize { (f.flags&SEAL_BITS)>>SEALS }

impl Vfs {
    // Whether areas of the supervisor's still map the entry.
    pub(super) fn mapped(&self,e:usize)->bool { self.alone && object(e)[0]!=0 }
    // Whether a mapping may have stored to the entry.
    pub(super) fn stored_to(&self,e:usize)->bool { if self.alone {object(e)[1]!=0} else {self.entries[e].writable} }
    pub(super) fn forget_object(&self,e:usize) { if self.alone { *object(e)=[0;2]; } }

    // NOTE_OBJECTS: some entries lost their last area.
    pub(super) fn objects_released(&mut self) {
        let flag=(GRANT+handoff::RELEASED) as *mut u32;
        unsafe { if flag.read_volatile()==0 { return } flag.write_volatile(0); }
        for e in 0..ENTRIES { if self.entries[e].used { self.settle(e); } }
    }

    // MAP_SHARED of a file, or read-only MAP_PRIVATE (shared from the page cache).
    pub(super) fn map_shared(&mut self,r:&Request,i:usize,shared:bool)->Result<Step,i64> {
        let [_,len,prot,_,_,offset]=r.args;
        let f=self.files[i];
        let writable=shared && f.flags&3==2 && seals(&f)&(SEAL_WRITE|SEAL_FUTURE)==0;
        if shared && prot&2!=0 && !writable { return Err(if f.flags&3==2 {EPERM} else {EACCES}) }
        let (first,pages)=((offset/PAGE_SIZE) as u64,len.div_ceil(PAGE_SIZE) as u64);
        if first+pages>u32::MAX as u64 { return Err(-75) }
        let held=(self.size(f.backend,f.ino)? as u64).div_ceil(PAGE).saturating_sub(first);
        let count=if !shared && prot&7==0 { 0 } else { pages.min(held).min(FIRST) as u32 };
        let s=self.stage(r)?;
        if writable {
            // Stores go to copies, which write_back compares with the file.
            let e=self.cache(f.backend,f.ino,first as u32,0)?;
            self.recall(e);
        }
        let e=self.cache(f.backend,f.ino,first as u32,count)?;
        let staged=self.stage_object(s,e,first as u32,count,writable)
            .and_then(|_|self.stage_identity(s,0,f.backend,f.ino,stored(fd_path(i))));
        self.staged_object(s,e,staged)
    }

    // MAP_SHARED of no file: memory for this process and those it forks.
    pub(super) fn map_anonymous(&mut self,r:&Request)->Result<Step,i64> {
        let len=r.args[1];
        if len==0 { return Err(-22) }
        let pages=len.div_ceil(PAGE_SIZE) as u64;
        // It must fit, but takes pages as they are touched.
        if pages>self.cache_limit() as u64 { return Err(ENOMEM) }
        let s=self.stage(r)?;
        let e=(0..ENTRIES).find(|&e| !self.entry_used[e]).ok_or(ENOMEM)?;
        self.generation=self.generation.wrapping_add(1);
        self.entries[e]=Entry{used:true,fs:Backend::Memory,ino:self.generation as i64,generation:self.generation,..NO_ENTRY};
        self.entry_used[e]=true;
        self.entry_ino[e]=self.generation as i64;
        if e+1>self.max_entry { self.max_entry=e+1; }
        self.forget_object(e);
        let count=pages.min(FIRST_ANONYMOUS) as u32;
        let staged=self.cache(Backend::Memory,self.generation as i64,0,count).and_then(|_|self.stage_object(s,e,0,count,true));
        self.staged_object(s,e,staged)
    }

    fn stage_object(&mut self,s:usize,e:usize,first:u32,count:u32,writable:bool)->Result<(),i64> {
        head(s)[0]|=STAGE_MAP;
        head(s)[14]=if writable {handoff::MAP_WRITABLE} else {0};
        self.stage_pages(s,e,first,count,count as u64*PAGE)
    }

    fn staged_object(&mut self,s:usize,e:usize,result:Result<(),i64>)->Result<Step,i64> {
        if let Err(x)=result {
            self.entries[e].maps=self.entries[e].maps.saturating_sub(1);
            self.settle(e);
            return Err(x)
        }
        Ok(Step::Proxy(Backend::Host,Some(s)))
    }

    // Maps the page that a fault or a call in shared memory needs, and the
    // ones around it, then has the thread try again: a fault resumes at its
    // instruction, a call at the one before. Mode 1 materializes private
    // copies of a read-only MAP_PRIVATE range before mprotect adds PROT_WRITE.
    pub(super) fn page_in(&mut self,r:Request)->Message {
        let record=unsafe { &mut *((GRANT+handoff::PAGE_INS+(r.handoff&handoff::VALUE)*size_of::<PageIn>()) as *mut PageIn) };
        let [tid,address,e,index,before,after,access,mode]=*record;
        let mut ops=[[0usize;4];GROUP as usize+1];
        let mut n=0;
        let mut done=None;
        // Void when the areas changed meanwhile: it just tries again.
        if tid==r.tid && e<ENTRIES && self.entries[e].used {
            record[0]=0;
            if mode==1 {
                let count=before.min(GROUP as usize);
                ops[0]=[MAP|access<<32,address,count,0];
                n=1;
                let (fs,ino)=(self.entries[e].fs,self.entries[e].ino);
                let pages=if fs==Backend::Memory {u32::MAX as u64} else {(self.size(fs,ino).unwrap_or(0) as u64).div_ceil(PAGE)};
                let held=pages.saturating_sub(index as u64).min(count as u64) as u32;
                if held>0 {
                    if self.cache(fs,ino,index as u32,held).is_err() {
                        object(e)[0]=object(e)[0].saturating_sub(1);
                        self.settle(e);
                        return r.token.reply_and_receive(ENOMEM as usize,&[])
                    }
                    let mut i=index as u32;
                    let end=i+held;
                    while i<end {
                        let page=self.page_of(e,i).unwrap();
                        let mut run=1;
                        while i+run<end && self.page_of(e,i+run)==Some(page+run) { run+=1 }
                        ops[n]=[FILL,address+(i as usize-index)*PAGE_SIZE,run as usize*PAGE_SIZE,page_address(page)];
                        n+=1;
                        i+=run;
                    }
                }
                object(e)[0]=object(e)[0].saturating_sub(1);
                done=Some(e);
            } else {
                let Some((first,count))=self.page_group(e,index as u32,before.min(GROUP as usize) as u32,after.min(GROUP as usize) as u32) else {
                    return r.token.forward_with(handoff::NO_PAGE)
                };
                let mut i=first;
                while i<first+count {
                    let page=self.page_of(e,i).unwrap();
                    let mut run=1;
                    while i+run<first+count && self.page_of(e,i+run)==Some(page+run) { run+=1 }
                    ops[n]=[SHARE|access<<32,address.wrapping_add(i as usize*PAGE_SIZE).wrapping_sub(index*PAGE_SIZE),run as usize,SHARED_BASE+self.cache_offset(page)];
                    n+=1;
                    i+=run;
                }
            }
        }
        let mut state=[0u8;abi::CONTEXT_BYTES];
        if !r.token.context(&mut state) { return r.token.forward_with(handoff::NO_PAGE) }
        if r.number!=FAULTED {
            let pc=word(&state,PC)-4;
            state[8*PC..8*PC+8].copy_from_slice(&pc.to_le_bytes());
            r.token.set_context(&state);
        }
        let Some(e)=done else { return r.token.reply_and_receive(word(&state,0) as usize,&ops[..n]) };
        // The kernel copies the pages at the reply. Only then may they go.
        r.token.reply(word(&state,0) as usize,&ops[..n]);
        self.settle(e);
        abi::receive()
    }

    // The cached pages around one page of an entry, as far as the file and
    // the area go.
    fn page_group(&mut self,e:usize,index:u32,before:u32,after:u32)->Option<(u32,u32)> {
        let (fs,ino)=(self.entries[e].fs,self.entries[e].ino);
        let pages=if fs==Backend::Memory {u32::MAX as u64} else {(self.size(fs,ino).ok()? as u64).div_ceil(PAGE)};
        if index as u64>=pages { return None }
        let first=(index&!(GROUP-1)).max(index-before);
        let end=((index|(GROUP-1)) as u64+1).min(index as u64+after as u64+1).min(pages) as u32;
        // A large file is read in larger parts than it is mapped in, or it
        // would lie in more pieces than an entry has room for.
        if fs!=Backend::Memory {
            let part=(pages.div_ceil(LARGE_FILE_PARTS).next_power_of_two() as u32).max(GROUP);
            if part>GROUP {
                let from=index&!(part-1);
                let _=self.cache(fs,ino,from,(pages-from as u64).min(part as u64) as u32);
            }
        }
        if self.cache(fs,ino,first,end-first).is_ok() { return Some((first,end-first)) }
        self.cache(fs,ino,index,1).ok().map(|_|(index,1))
    }

    // memfd_create: a file without a name, on a tmpfs no path leads to.
    pub(super) fn memfd(&mut self,t:usize,r:&Request)->Reply {
        let [name,flags,..]=r.args;
        // MFD_HUGETLB and its sizes are the only others, besides MFD_NOEXEC_SEAL and MFD_EXEC.
        if flags&!0x1b!=0 { return Err(-22) }
        let mut given=[0u8;250];
        let len=path(r.token,name,&mut given).map_err(|e|if e==ENAMETOOLONG {-22} else {e})?;
        let fd=self.tables[t].free(0)?;
        if self.memory_fs==0 {
            let id=self.new_tmpfs(u64::MAX,0o700,0,0)?;
            // Counts as mounted, so nothing reaps it.
            self.tmp[id].mounts=1;
            self.memory_fs=id as u16;
        }
        let fs=Backend::Tmp(self.memory_fs);
        let root=self.tmp[self.memory_fs as usize].root;
        self.buf.0[0]=b'm';
        let mode=if flags&8!=0 {0o666} else {0o777};
        let ino=self.call(fs,ADD,root,1,REG|mode,0)?;
        let handle=self.call(fs,OPEN,ino,0,0,0);
        self.buf.0[0]=b'm';
        self.call(fs,REMOVE,root,1,0,0)?;
        let handle=handle?;
        let sealed=if flags&(MFD_SEALING|8)==0 {SEAL_SEAL} else {0};
        let idx=match self.describe(Description{backend:fs,ino,handle,flags:2|sealed<<SEALS,refs:1,..EMPTY}) {
            Ok(i)=>i,
            Err(e)=>{ let _=self.call(fs,CLOSE,handle,0,0,0); return Err(e) }
        };
        self.tables[t].slots[fd]=idx as u16|if flags&MFD_CLOEXEC!=0 {CLOEXEC} else {0};
        let mut shown=[0u8;300];
        shown[..8].copy_from_slice(b"/memfd:\0");
        shown[7..7+len].copy_from_slice(&given[..len]);
        shown[7+len..7+len+10].copy_from_slice(b" (deleted)");
        store(fd_path(idx),&shown[..17+len]);
        Ok(fd as i64)
    }

    // fcntl's F_ADD_SEALS and F_GET_SEALS.
    pub(super) fn seal(&mut self,i:usize,command:usize,arg:usize)->Reply {
        let f=self.files[i];
        if self.memory_fs==0 || f.backend!=Backend::Tmp(self.memory_fs) { return Err(-22) }
        if command==1034 { return Ok(seals(&f) as i64) }
        if arg&!31!=0 { return Err(-22) }
        if f.flags&3==0 || seals(&f)&SEAL_SEAL!=0 { return Err(EPERM) }
        if arg&SEAL_WRITE!=0 && self.entry_for(f.backend,f.ino).is_some_and(|e|self.mapped(e) && self.stored_to(e)) { return Err(EBUSY) }
        self.files[i].flags|=arg<<SEALS;
        Ok(0)
    }
}
