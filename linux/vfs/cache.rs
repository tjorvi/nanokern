use super::*;

// The page cache of mapped and executed guest files. Python maps these
// pages for MAP_SHARED and copies them for private mappings and exec.
// Each forwarded mapping or exec holds the entry until Python releases it.
impl Vfs {
    pub(super) fn entry_for(&self,fs:Backend,ino:i64)->Option<usize> {
        self.entries.iter().position(|e| e.used && e.fs==fs && e.ino==ino)
    }

    pub(super) fn page_of(&self,e:usize,index:u32)->Option<u32> {
        let en=&self.entries[e];
        en.ext[..en.n].iter().find(|x| (x.index..x.index+x.count).contains(&index)).map(|x| x.page+index-x.index)
    }

    pub(super) fn taken(&self,p:usize)->bool { self.pages[p/64]>>(p%64)&1!=0 }
    pub(super) fn mark(&mut self,p:usize,on:bool) { if on {self.pages[p/64]|=1<<(p%64)} else {self.pages[p/64]&=!(1<<(p%64))} }

    // The longest free run up to want pages, preferring one that fits.
    pub(super) fn take(&mut self,want:u32)->Option<(u32,u32)> {
        let mut best=(0,0);
        let mut p=0;
        while p<CACHE_PAGES {
            if self.taken(p) { p+=1; continue }
            let start=p;
            while p<CACHE_PAGES && !self.taken(p) && p-start<want as usize { p+=1 }
            if p-start>best.1 { best=(start,p-start); }
            if best.1==want as usize { break }
            while p<CACHE_PAGES && !self.taken(p) { p+=1 }
        }
        if best.1==0 { return None }
        for q in best.0..best.0+best.1 { self.mark(q,true); }
        Some((best.0 as u32,best.1 as u32))
    }

    pub(super) fn cache(&mut self,fs:Backend,ino:i64,first:u32,count:u32)->Result<usize,i64> {
        let result=self.cache_pages(fs,ino,first,count);
        if let Some(e)=self.entry_for(fs,ino) { self.publish(e); }
        result
    }

    pub(super) fn publish(&self,e:usize) {
        let en=&self.entries[e];
        let rec=area(MAP_TABLE+e*MAP_RECORD,MAP_RECORD);
        let n=en.n.min((MAP_RECORD-16)/16);
        for (k,x) in en.ext[..n].iter().enumerate() {
            let at=16+k*16;
            rec[at..at+4].copy_from_slice(&x.index.to_le_bytes());
            rec[at+4..at+8].copy_from_slice(&x.page.to_le_bytes());
            rec[at+8..at+12].copy_from_slice(&x.count.to_le_bytes());
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
        rec[8..16].copy_from_slice(&(n as u64).to_le_bytes());
        rec[..8].copy_from_slice(&(en.generation as u64|(en.used as u64)<<32).to_le_bytes());
    }

    // A write within a lazy shared mapping's reach caches the pages up to
    // the one written, so the mapping sees what the file gained.
    pub(super) fn extend_cache(&mut self,e:usize,from:u64,to:u64) {
        let en=self.entries[e];
        if en.reach==0 || to<=from { return }
        let last=((to-1)/PAGE).min(en.reach as u64-1) as u32;
        let end=en.ext[..en.n].iter().map(|x| x.index+x.count).max().unwrap_or(0);
        let start=((from/PAGE) as u32).min(end);
        if start>last { return }
        let _=self.cache(en.fs,en.ino,start,last+1-start);
    }

    pub(super) fn cache_pages(&mut self,fs:Backend,ino:i64,first:u32,count:u32)->Result<usize,i64> {
        if count as usize>CACHE_PAGES { return Err(ENOMEM) }
        let e=match self.entry_for(fs,ino) {
            Some(e)=>e,
            None=>{
                let e=self.entries.iter().position(|e| !e.used).ok_or(ENOMEM)?;
                let handle=self.call(fs,OPEN,ino,0,0,0)?;
                self.generation=self.generation.wrapping_add(1);
                self.entries[e]=Entry{used:true,fs,ino,handle,generation:self.generation,..NO_ENTRY};
                e
            }
        };
        let mut i=first;
        while i<first+count {
            if self.page_of(e,i).is_some() { i+=1; continue }
            let mut run=1;
            while i+run<first+count && self.page_of(e,i+run).is_none() { run+=1 }
            let Some((page,k))=self.take(run) else { self.settle(e); return Err(ENOMEM) };
            let en=&mut self.entries[e];
            if en.n>0 && { let x=en.ext[en.n-1]; x.index+x.count==i && x.page+x.count==page } {
                en.ext[en.n-1].count+=k;
            } else if en.n<EXTENTS {
                en.ext[en.n]=Extent{index:i,page,count:k};
                en.n+=1;
            } else {
                for q in page..page+k { self.mark(q as usize,false); }
                self.settle(e);
                return Err(ENOMEM)
            }
            if let Err(x)=self.fill(e,i,page,k) { self.settle(e); return Err(x) }
            i+=k;
        }
        Ok(e)
    }

    pub(super) fn fill(&mut self,e:usize,index:u32,page:u32,count:u32)->Result<(),i64> {
        let (fs,handle)=(self.entries[e].fs,self.entries[e].handle);
        let step=(block::MAX/PAGE_SIZE) as u32;
        let mut j=0;
        while j<count {
            let k=step.min(count-j);
            let len=k as usize*PAGE_SIZE;
            let n=self.call(fs,READ,handle,(index+j) as i64*PAGE as i64,len as i64,0)? as usize;
            for q in 0..k as usize {
                let dst=page_bytes(page+j+q as u32);
                let from=(q*PAGE_SIZE).min(n);
                let to=((q+1)*PAGE_SIZE).min(n);
                dst[..to-from].copy_from_slice(&self.buf.0[from..to]);
                dst[to-from..].fill(0);
            }
            j+=k;
        }
        Ok(())
    }

    // Pages past the end of the file read as zero after truncation.
    pub(super) fn truncated(&mut self,fs:Backend,ino:i64,size:u64) {
        let Some(e)=self.entry_for(fs,ino) else { return };
        let en=self.entries[e];
        for x in &en.ext[..en.n] {
            for q in 0..x.count {
                let off=(x.index+q) as u64*PAGE;
                if off+PAGE<=size { continue }
                page_bytes(x.page+q)[size.saturating_sub(off) as usize..].fill(0);
            }
        }
    }

    pub(super) fn write_back(&mut self,e:usize) {
        let en=self.entries[e];
        if !en.writable { return }
        let Ok(size)=self.size(en.fs,en.ino) else { return };
        for x in &en.ext[..en.n] {
            for q in 0..x.count {
                let off=(x.index+q) as i64*PAGE as i64;
                if off>=size { continue }
                let n=((size-off) as usize).min(PAGE_SIZE);
                let page=&page_bytes(x.page+q)[..n];
                if self.call(en.fs,READ,en.handle,off,n as i64,0).is_ok_and(|got| got as usize==n && &self.buf.0[..n]==page) { continue }
                self.buf.0[..n].copy_from_slice(page);
                let _=self.call(en.fs,WRITE,en.handle,off,n as i64,0);
            }
        }
    }

    pub(super) fn flush_maps(&mut self) {
        for e in 0..ENTRIES { if self.entries[e].used { self.write_back(e); } }
    }

    // An entry nothing holds goes away, its pages written back first.
    pub(super) fn settle(&mut self,e:usize) {
        let en=self.entries[e];
        if !en.used || en.maps>0 { return }
        self.write_back(e);
        for x in &en.ext[..en.n] { for q in x.page..x.page+x.count { self.mark(q as usize,false); } }
        let _=self.call(en.fs,CLOSE,en.handle,0,0,0);
        self.entries[e]=NO_ENTRY;
        self.publish(e);
        self.check_detached(en.fs);
    }

    pub(super) fn release_entry(&mut self,key:usize,count:u32) {
        let (e,generation)=(key&0xffff_ffff,(key>>32) as u32);
        if e>=ENTRIES || !self.entries[e].used || self.entries[e].generation!=generation { return }
        self.entries[e].maps=self.entries[e].maps.saturating_sub(count);
        self.settle(e);
    }

    // Stage pages [first, first + count) of an entry for Python.
    pub(super) fn stage_pages(&mut self,s:usize,e:usize,first:u32,count:u32,size:u64)->Result<(),i64> {
        let en=&mut self.entries[e];
        en.maps+=1;
        let h=head(s);
        h[6]=e as i64|(en.generation as i64)<<32;
        h[7]=size as i64;
        let runs=area(slot_base(s)+HEAD,RUNS*16);
        let mut n=0;
        let mut i=first;
        while i<first+count {
            let x=en.ext[..en.n].iter().find(|x| (x.index..x.index+x.count).contains(&i)).unwrap();
            let k=(x.index+x.count-i).min(first+count-i);
            if n==RUNS { return Err(ENOMEM) }
            let offset=(CACHE_OFFSET+(x.page+i-x.index) as usize*PAGE_SIZE) as u64;
            runs[n*16..n*16+8].copy_from_slice(&offset.to_le_bytes());
            runs[n*16+8..n*16+16].copy_from_slice(&(k as u64).to_le_bytes());
            n+=1;
            i+=k;
        }
        h[8]=n as i64;
        Ok(())
    }

    pub(super) fn mmap(&mut self,t:usize,r:&Request)->Result<Step,i64> {
        let [_,len,prot,flags,fd,offset]=r.args;
        if flags&0x20!=0 { return Ok(Step::Proxy(Backend::Host,None)) }
        let Ok(i)=self.tables[t].index(fd) else { return Ok(Step::Proxy(Backend::Host,None)) };
        let f=self.files[i];
        if f.backend.proxy() { return Ok(Step::Proxy(f.backend,None)) }
        if f.flags&O_PATH!=0 { return Err(EBADF) }
        if f.handle<0 { return Err(-19) }
        let shared=matches!(flags&3,1|3);
        let access=f.flags&3;
        if access==1 || shared && prot&2!=0 && access!=2 { return Err(EACCES) }
        if len==0 || offset%PAGE_SIZE!=0 { return Err(-22) }
        let size=self.size(f.backend,f.ino)? as u64;
        let first=(offset/PAGE_SIZE) as u32;
        let pages=len.div_ceil(PAGE_SIZE) as u64;
        let data=if shared && pages<=EAGER { pages*PAGE }
            else if shared { (pages*PAGE).min(size.div_ceil(PAGE)*PAGE).saturating_sub(offset as u64) }
            else { (len as u64).min(size.saturating_sub(offset as u64)) };
        let count=data.div_ceil(PAGE) as u32;
        if count as usize>CACHE_PAGES || first as u64+pages>u32::MAX as u64 { return Err(ENOMEM) }
        let s=self.stage(r)?;
        let e=self.cache(f.backend,f.ino,first,count)?;
        if shared && access==2 { self.entries[e].writable=true; }
        if shared { let en=&mut self.entries[e]; en.reach=en.reach.max(first+pages as u32); }
        head(s)[0]|=STAGE_MAP;
        head(s)[14]=(shared && access==2) as i64;
        if let Err(x)=self.stage_pages(s,e,first,count,data) {
            self.entries[e].maps-=1;
            self.settle(e);
            return Err(x)
        }
        Ok(Step::Proxy(Backend::Host,Some(s)))
    }

    // execveat(fd, "", AT_EMPTY_PATH), as fexecve and runc's self-clone use:
    // the descriptor's file, named by the path it was opened at.
    pub(super) fn exec_fd(&mut self,t:usize,r:&Request,i:usize,f:Description)->Result<Step,i64> {
        let node=self.node(f.backend,f.ino)?;
        let mut out=[0u8;PATH];
        let name=stored(fd_path(i));
        let name:&[u8]=if name.first()==Some(&b'/') {name} else {b"/"};
        out[..name.len()].copy_from_slice(name);
        if matches!(f.backend,Backend::Remote(_)) { self.prepare_source(f.backend,f.ino)?; }
        let res=Resolved{fs:f.backend,view:f.view,node:Some(node),ro:f.flags&VIA_RO!=0,len:name.len(),trusted:name.len(),raw:false,..NOWHERE};
        let len=name.len();
        self.exec(t,r,&res,&out[..len],1,Some(0))
    }

    pub(super) fn exec(&mut self,t:usize,r:&Request,res:&Resolved,name:&[u8],arg:usize,dirfd:Option<usize>)->Result<Step,i64> {
        let node=res.node.ok_or(ENOENT)?;
        // A restart for the program's loader or interpreter keeps the program.
        if self.redirect_lengths==[0,0] { self.next_exe[t]=(res.fs,node.ino,res.ro); }
        if node.dir() || node.mode&TYPE!=REG { return Err(EACCES) }
        if self.node_mode(res.fs,node.ino)?&0o111==0 { return Err(EACCES) }
        let size=self.size(res.fs,node.ino)? as u64;
        let count=size.div_ceil(PAGE) as u32;
        let e=self.cache(res.fs,node.ino,0,count)?;
        let s=match self.stage(r) {
            Ok(s)=>s,
            Err(err)=>{self.entries[e].maps-=1;self.settle(e);return Err(err)}
        };
        self.stage_path(s,0,arg,dirfd,name,res);
        head(s)[0]|=STAGE_EXEC;
        if let Err(x)=self.stage_pages(s,e,0,count,size) {
            self.entries[e].maps-=1;
            self.settle(e);
            return Err(x)
        }
        Ok(Step::Proxy(Backend::Host,Some(s)))
    }
}
