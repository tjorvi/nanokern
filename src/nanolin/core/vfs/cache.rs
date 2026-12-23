use super::*;

const SCRIPT:usize=256; // How much of a script Linux looks at
struct Line([u8;SCRIPT]);

// The page cache of mapped and executed guest files. Python maps these
// pages for MAP_SHARED and copies them for private mappings and exec.
// Each forwarded mapping or exec holds the entry until Python releases it.
impl Vfs {
    pub(super) fn entry_for(&self,fs:Backend,ino:i64)->Option<usize> {
        for e in 0..self.max_entry {
            if self.entry_used[e] && self.entry_ino[e]==ino && self.entries[e].fs==fs {
                return Some(e);
            }
        }
        None
    }

    pub(super) fn page_of(&self,e:usize,index:u32)->Option<u32> {
        let en=&self.entries[e];
        en.ext[..en.n].iter().find(|x| (x.index..x.index+x.count).contains(&index)).map(|x| x.page+index-x.index)
    }

    pub(super) fn cache_limit(&self)->usize { if self.alone {LARGE_PAGES} else {CACHE_PAGES} }
    pub(super) fn cache_offset(&self,page:u32)->usize {
        if page&DIRECT!=0 { return page_address(page)-shared::SHARED_BASE }
        (if self.alone {LARGE_OFFSET} else {CACHE_OFFSET})+page as usize*PAGE_SIZE
    }

    // Only image zero has a read-only program alias. Other volumes use fill().
    fn direct(&self,e:usize,i:u32)->Option<u32> {
        let en=&self.entries[e];
        if !self.alone || en.fs!=Backend::NanoFs(0) || en.copied { return None }
        self.nanofs[0].whole_page(en.ino,i as u64).map(|p| p|DIRECT)
    }

    // To call before a file changes: programs that map its pages in the image
    // lose them, and get copies when they next touch them.
    pub(super) fn unshare(&mut self,fs:Backend,ino:i64) {
        if self.direct==0 || fs!=Backend::NanoFs(0) { return }
        if let Some(e)=self.entry_for(fs,ino) { self.recall(e); }
    }

    pub(super) fn recall(&mut self,e:usize) {
        let en=&mut self.entries[e];
        en.copied=true;
        if en.direct.0==en.direct.1 || en.recalled { return }
        let mut n=0;
        for k in 0..en.n {
            if en.ext[k].page&DIRECT==0 { en.ext[n]=en.ext[k]; n+=1; }
        }
        en.n=n;
        let (first,end)=en.direct;
        abi::recall(PROGRAMS+first as usize*PAGE_SIZE,(end-first) as usize);
        if en.maps>0 {
            // The supervisor has yet to finish an mmap or exec of these
            // pages. Until it has, no other file may get them.
            en.recalled=true;
            self.nanofs[0].hold();
        } else { self.forget_direct(e); }
        self.publish(e);
    }

    fn forget_direct(&mut self,e:usize) {
        let en=&mut self.entries[e];
        if en.direct.0!=en.direct.1 { self.direct-=1; }
        en.direct=(0,0);
        if core::mem::take(&mut en.recalled) { self.nanofs[0].release(); }
    }

    pub(super) fn taken(&self,p:usize)->bool { self.pages[p/64]>>(p%64)&1!=0 }
    pub(super) fn mark(&mut self,p:usize,on:bool) { if on {self.pages[p/64]|=1<<(p%64)} else {self.pages[p/64]&=!(1<<(p%64))} }

    // The longest free run up to want pages, preferring one that fits.
    pub(super) fn take(&mut self,want:u32)->Option<(u32,u32)> {
        let mut best=(0,0);
        let mut p=0;
        let limit=self.cache_limit();
        while p<limit {
            if p%64==0 && self.pages[p/64]==u64::MAX { p+=64; continue }
            if self.taken(p) { p+=1; continue }
            let start=p;
            while p<limit && !self.taken(p) && p-start<want as usize { p+=1 }
            if p-start>best.1 { best=(start,p-start); }
            if best.1==want as usize { break }
            while p<limit && !self.taken(p) { p+=1 }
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
        let en=&self.entries[e];
        if en.reach==0 || to<=from { return }
        let last=((to-1)/PAGE).min(en.reach as u64-1) as u32;
        let end=en.ext[..en.n].iter().map(|x| x.index+x.count).max().unwrap_or(0);
        let start=((from/PAGE) as u32).min(end);
        if start>last { return }
        let (fs,ino)=(en.fs,en.ino);
        let _=self.cache(fs,ino,start,last+1-start);
    }

    pub(super) fn cache_pages(&mut self,fs:Backend,ino:i64,first:u32,count:u32)->Result<usize,i64> {
        if count as usize>self.cache_limit() { return Err(ENOMEM) }
        let e=match self.entry_for(fs,ino) {
            Some(e)=>e,
            None=>{
                let e=(0..ENTRIES).find(|&e| !self.entry_used[e]).ok_or(ENOMEM)?;
                let handle=self.call(fs,OPEN,ino,0,0,0)?;
                self.generation=self.generation.wrapping_add(1);
                self.entries[e]=Entry{used:true,fs,ino,handle,generation:self.generation,..NO_ENTRY};
                self.entry_used[e]=true;
                self.entry_ino[e]=ino;
                if e+1>self.max_entry { self.max_entry=e+1; }
                self.forget_object(e);
                e
            }
        };
        let mut i=first;
        while i<first+count {
            if self.page_of(e,i).is_some() { i+=1; continue }
            let mut run=1;
            while i+run<first+count && self.page_of(e,i+run).is_none() { run+=1 }
            let mut k=1;
            let found=if let Some(page)=self.direct(e,i) {
                while k<run && self.direct(e,i+k)==Some(page+k) { k+=1 }
                Some((page,k))
            } else {
                while k<run && self.direct(e,i+k).is_none() { k+=1 }
                self.take(k)
            };
            let Some((page,k))=found else { self.settle(e); return Err(ENOMEM) };
            // Python's copy of the list (MAP_TABLE) has room for fewer.
            let most=if self.alone {EXTENTS} else {32};
            let en=&mut self.entries[e];
            if let Some(x)=en.ext[..en.n].iter_mut().find(|x| x.index+x.count==i && x.page+x.count==page) {
                x.count+=k;
            } else if en.n<most {
                en.ext[en.n]=Extent{index:i,page,count:k};
                en.n+=1;
            } else {
                if page&DIRECT==0 { for q in page..page+k { self.mark(q as usize,false); } }
                self.settle(e);
                return Err(ENOMEM)
            }
            if page&DIRECT!=0 {
                let (first,en)=(page&!DIRECT,&mut self.entries[e]);
                self.nanofs[0].lend(first,k);
                if en.direct.0==en.direct.1 { en.direct=(first,first+k); self.direct+=1; }
                else { en.direct=(en.direct.0.min(first),en.direct.1.max(first+k)); }
                i+=k;
                continue
            }
            if let Err(x)=self.fill(e,i,page,k) { self.settle(e); return Err(x) }
            i+=k;
        }
        Ok(e)
    }

    pub(super) fn fill(&mut self,e:usize,index:u32,page:u32,count:u32)->Result<(),i64> {
        let (fs,ino,handle)=(self.entries[e].fs,self.entries[e].ino,self.entries[e].handle);
        if fs==Backend::Memory {
            for q in page..page+count { page_bytes(q).fill(0); }
            return Ok(())
        }
        if matches!(fs, Backend::NanoFs(_) | Backend::Tmp(_)) {
            let store=if let Backend::NanoFs(id)=fs { &self.nanofs[id as usize] } else { &self.tmpfs };
            for j in 0..count {
                let dst=page_bytes(page+j);
                let n=store.read_file(ino,(index+j) as u64*PAGE,dst)?;
                if n<PAGE_SIZE { dst[n..].fill(0); }
            }
            return Ok(())
        }
        let step=(BUF_MAX/PAGE_SIZE) as u32;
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
        let en=&self.entries[e];
        for x in &en.ext[..en.n] {
            for q in 0..x.count {
                let off=(x.index+q) as u64*PAGE;
                if off+PAGE<=size { continue }
                page_bytes(x.page+q)[size.saturating_sub(off) as usize..].fill(0);
            }
        }
    }

    pub(super) fn write_back(&mut self,e:usize) {
        let Entry{fs,ino,handle,n:extents,..}=self.entries[e];
        if fs==Backend::Memory || !self.stored_to(e) { return }
        let Ok(size)=self.size(fs,ino) else {
            if fs==Backend::NanoFs(0) && self.nanofs[0].durable { self.nanofs[0].writeback_failed=true; }
            return
        };
        for k in 0..extents {
            let x=self.entries[e].ext[k];
            if x.page&DIRECT!=0 { continue } // Never stored to.
            for q in 0..x.count {
                let off=(x.index+q) as i64*PAGE as i64;
                if off>=size { continue }
                let n=((size-off) as usize).min(PAGE_SIZE);
                let page=&page_bytes(x.page+q)[..n];
                if self.call(fs,READ,handle,off,n as i64,0).is_ok_and(|got| got as usize==n && &self.buf.0[..n]==page) { continue }
                self.buf.0[..n].copy_from_slice(page);
                let result=self.call(fs,WRITE,handle,off,n as i64,0);
                if fs==Backend::NanoFs(0) && self.nanofs[0].durable && result!=Ok(n as i64) {
                    // A later unmap may discard this entry. Never publish a
                    // partial generation after losing a mapped write.
                    self.nanofs[0].writeback_failed=true;
                }
            }
        }
    }

    pub(super) fn flush_maps(&mut self) {
        for e in 0..self.max_entry { if self.entries[e].used { self.write_back(e); } }
    }

    // An entry nothing holds goes away, its pages written back first.
    pub(super) fn settle(&mut self,e:usize) {
        let Entry{used,maps,fs,handle,n,..}=self.entries[e];
        if !used || maps>0 || self.mapped(e) { return }
        self.write_back(e);
        for k in 0..n {
            let x=self.entries[e].ext[k];
            if x.page&DIRECT!=0 { continue }
            for q in x.page..x.page+x.count { self.mark(q as usize,false); }
        }
        self.forget_direct(e);
        if fs!=Backend::Memory { let _=self.call(fs,CLOSE,handle,0,0,0); }
        self.entries[e]=NO_ENTRY;
        self.entry_used[e]=false;
        self.entry_ino[e]=0;
        while self.max_entry>0 && !self.entry_used[self.max_entry-1] { self.max_entry-=1; }
        self.forget_object(e);
        self.publish(e);
        self.check_detached(fs);
    }

    pub(super) fn release_entry(&mut self,key:usize,count:u32) {
        let (e,generation)=(key&0xffff_ffff,(key>>32) as u32);
        if e>=ENTRIES || !self.entries[e].used || self.entries[e].generation!=generation { return }
        self.entries[e].maps=self.entries[e].maps.saturating_sub(count);
        if self.entries[e].recalled {
            let (first,end)=self.entries[e].direct;
            abi::recall(PROGRAMS+first as usize*PAGE_SIZE,(end-first) as usize);
            if self.entries[e].maps==0 { self.forget_direct(e); }
        }
        self.settle(e);
    }

    // Stage pages [first, first + count) of an entry for Python.
    pub(super) fn stage_pages(&mut self,s:usize,e:usize,first:u32,count:u32,size:u64)->Result<(),i64> {
        self.entries[e].maps+=1;
        let h=head(s);
        h[6]=self.key(e);
        h[7]=size as i64;
        h[8]=self.runs(s,e,first,count,0)? as i64;
        Ok(())
    }

    fn key(&self,e:usize)->i64 { e as i64|(self.entries[e].generation as i64)<<32 }

    // Writes the runs of an entry's pages [first, first + count) from run
    // `n` on, and returns the run count after them.
    fn runs(&self,s:usize,e:usize,first:u32,count:u32,mut n:usize)->Result<usize,i64> {
        let en=&self.entries[e];
        let runs=area(slot_base(s)+HEAD,RUNS*16);
        let mut i=first;
        while i<first+count {
            let x=en.ext[..en.n].iter().find(|x| (x.index..x.index+x.count).contains(&i)).unwrap();
            let k=(x.index+x.count-i).min(first+count-i);
            if n==RUNS { return Err(ENOMEM) }
            let offset=self.cache_offset(x.page+i-x.index) as u64;
            runs[n*16..n*16+8].copy_from_slice(&offset.to_le_bytes());
            runs[n*16+8..n*16+16].copy_from_slice(&(k as u64).to_le_bytes());
            n+=1;
            i+=k;
        }
        Ok(n)
    }

    // Same as `runs`, but each run's second word carries the file page index
    // in its low 32 bits and the page count in its high 32 bits, so an ELF
    // executable can stage only its headers, partial pages and writable data.
    fn runs_sparse(&self,s:usize,e:usize,first:u32,count:u32,mut n:usize)->Result<usize,i64> {
        let en=&self.entries[e];
        let runs=area(slot_base(s)+HEAD,RUNS*16);
        let mut i=first;
        while i<first+count {
            let x=en.ext[..en.n].iter().find(|x| (x.index..x.index+x.count).contains(&i)).unwrap();
            let k=(x.index+x.count-i).min(first+count-i);
            if n==RUNS { return Err(ENOMEM) }
            let offset=self.cache_offset(x.page+i-x.index) as u64;
            let span=(i as u64)|((k as u64)<<32);
            runs[n*16..n*16+8].copy_from_slice(&offset.to_le_bytes());
            runs[n*16+8..n*16+16].copy_from_slice(&span.to_le_bytes());
            n+=1;
            i+=k;
        }
        Ok(n)
    }

    // Caches and stages only the pages an ELF loader needs up front: headers,
    // writable or unaligned PT_LOAD segments, and any partial head/tail pages
    // of aligned read-only segments. The aligned read-only interiors are
    // shared directly from the page cache and faulted in on demand.
    fn stage_elf(&mut self,s:usize,fs:Backend,ino:i64,size:u64,mut n:usize)->Result<(usize,usize),i64> {
        let head_pages=(size>0) as u32;
        let e=self.cache(fs,ino,0,head_pages)?;
        self.entries[e].maps+=1;
        let result=(||->Result<usize,i64> {
            if head_pages>0 { n=self.runs_sparse(s,e,0,1,n)?; }
            let mut eh=[0u8;64];
            if size<64 || !self.cached(e,0,&mut eh) || eh[..7]!=[0x7f,b'E',b'L',b'F',2,1,1] {
                return Ok(n)
            }
            let at=|b:&[u8],i:usize,len:usize| b[i..i+len].iter().rev().fold(0u64,|v,&x| v<<8|x as u64);
            let (phoff,phentsize,phnum)=(at(&eh,32,8),at(&eh,54,2),at(&eh,56,2));
            if phentsize!=56 || phnum==0 || phnum>64 { return Ok(n) }
            let ph_end=phoff.saturating_add(56*phnum);
            if ph_end>size { return Ok(n) }
            let ph_first=(phoff/PAGE) as u32;
            let ph_last=ph_end.div_ceil(PAGE) as u32;
            if ph_last>1 {
                let from=ph_first.max(1);
                self.cache(fs,ino,from,ph_last-from)?;
                n=self.runs_sparse(s,e,from,ph_last-from,n)?;
            }
            for i in 0..phnum {
                let mut ph=[0u8;56];
                if !self.cached(e,phoff+56*i,&mut ph) { return Ok(n) }
                let kind=at(&ph,0,4);
                if kind==3 {
                    // PT_INTERP path, read by stage_interpreter in the VFS.
                    let (off,len)=(at(&ph,8,8),at(&ph,32,8));
                    if len>0 && off.checked_add(len).is_some_and(|end| end<=size) {
                        let first=(off/PAGE) as u32;
                        let end=(off+len).div_ceil(PAGE) as u32;
                        self.cache(fs,ino,first,end-first)?;
                    }
                    continue
                }
                if kind!=1 { continue }
                let flags=at(&ph,4,4)&7;
                let (off,va,filesz,memsz)=(at(&ph,8,8),at(&ph,16,8),at(&ph,32,8),at(&ph,40,8));
                if filesz==0 || memsz==0 || off.checked_add(filesz).is_none_or(|end| end>size) { continue }
                if flags&2==0 && va%PAGE==off%PAGE {
                    let head_page=(off/PAGE) as u32;
                    let tail_page=((off+filesz-1)/PAGE) as u32;
                    if va%PAGE!=0 {
                        self.cache(fs,ino,head_page,1)?;
                        n=self.runs_sparse(s,e,head_page,1,n)?;
                    }
                    if (va+filesz)%PAGE!=0 && (va%PAGE==0 || tail_page!=head_page) {
                        self.cache(fs,ino,tail_page,1)?;
                        n=self.runs_sparse(s,e,tail_page,1,n)?;
                    }
                } else {
                    let first=(off/PAGE) as u32;
                    let end=(off+filesz).div_ceil(PAGE) as u32;
                    self.cache(fs,ino,first,end-first)?;
                    n=self.runs_sparse(s,e,first,end-first,n)?;
                }
            }
            Ok(n)
        })();
        match result {
            Ok(n)=>Ok((e,n)),
            Err(x)=>{ self.entries[e].maps-=1; self.settle(e); Err(x) }
        }
    }

    // Names a staged file for the supervisor's records (its mapped_file):
    // the first is an mmap's or an exec's program, the second its loader.
    pub(super) fn stage_identity(&mut self,s:usize,which:usize,fs:Backend,ino:i64,path:&[u8])->Result<(),i64> {
        if !self.alone { return Ok(()) }
        let ino=self.inode_number(fs,ino)?;
        let h=head(s);
        h[16+2*which]=self.dev(fs) as i64;
        h[17+2*which]=ino;
        store(if which==0 {pending(s)} else {slot_base(s)+2*PATH},path);
        Ok(())
    }

    // Bytes of a cached entry's file from `offset`, if its pages are cached.
    fn cached(&self,e:usize,offset:u64,out:&mut [u8])->bool {
        let mut done=0;
        while done<out.len() {
            let at=offset+done as u64;
            let Some(page)=self.page_of(e,(at/PAGE) as u32) else { return false };
            let from=(at%PAGE) as usize;
            let n=(PAGE_SIZE-from).min(out.len()-done);
            out[done..done+n].copy_from_slice(&page_bytes(page)[from..from+n]);
            done+=n;
        }
        true
    }

    // A dynamically linked program's PT_INTERP loader, when it lies on a
    // guest volume: staged after the program in the same slot, its key,
    // size and run count in words 26-28 and its runs after the program's,
    // so a server that loads programs itself needs no second call.
    fn stage_interpreter(&mut self,t:usize,s:usize,e:usize,size:u64) {
        let mut eh=[0u8;64];
        if size<64 || !self.cached(e,0,&mut eh) || eh[..5]!=*b"\x7fELF\x02" { return }
        let at=|b:&[u8],i:usize,n:usize| b[i..i+n].iter().rev().fold(0u64,|v,&x| v<<8|x as u64);
        let (phoff,phentsize,phnum)=(at(&eh,32,8),at(&eh,54,2),at(&eh,56,2));
        if phentsize!=56 { return }
        for i in 0..phnum.min(64) {
            let mut ph=[0u8;56];
            if !self.cached(e,phoff+56*i,&mut ph) { return }
            if at(&ph,0,4)!=3 { continue }
            let (offset,len)=(at(&ph,8,8),at(&ph,32,8) as usize);
            let mut path=[0u8;PATH];
            if !(2..PATH).contains(&len) || offset+len as u64>size || !self.cached(e,offset,&mut path[..len]) { return }
            let len=path[..len].iter().position(|&b| b==0).unwrap_or(len);
            let mut out=[0u8;PATH];
            let Ok(res)=self.resolve(t,AT_FDCWD as usize,&path[..len],true,&mut out) else { return };
            let Some(node)=res.node else { return };
            if res.fs.proxy() || node.mode&TYPE!=REG { return }
            let Ok(bytes)=self.size(res.fs,node.ino) else { return };
            if self.alone {
                let start=head(s)[8] as usize;
                let Ok((i,n))=self.stage_elf(s,res.fs,node.ino,bytes as u64,start) else { return };
                if self.stage_identity(s,1,res.fs,node.ino,&out[..res.len]).is_err() {
                    self.entries[i].maps-=1; self.settle(i); return
                }
                let h=head(s);
                (h[26],h[27],h[28])=(self.key(i),bytes,n as i64-start as i64);
                return
            }
            let count=(bytes as u64).div_ceil(PAGE) as u32;
            let Ok(i)=self.cache(res.fs,node.ino,0,count) else { return };
            self.entries[i].maps+=1;
            if self.stage_identity(s,1,res.fs,node.ino,&out[..res.len]).is_err() { self.entries[i].maps-=1; self.settle(i); return }
            let h=head(s);
            match self.runs(s,i,0,count,h[8] as usize) {
                Ok(n)=>{ h[26]=self.key(i); h[27]=bytes; h[28]=n as i64-h[8]; }
                Err(_)=>{ self.entries[i].maps-=1; self.settle(i); }
            }
            return
        }
    }

    pub(super) fn mmap(&mut self,t:usize,r:&Request)->Result<Step,i64> {
        let [_,len,prot,flags,fd,offset]=r.args;
        if flags&0x20!=0 && self.alone && matches!(flags&3,1|3) { return self.map_anonymous(r) }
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
        if self.alone && (shared || prot&2==0) { return self.map_shared(r,i,shared) }
        let size=self.size(f.backend,f.ino)? as u64;
        let first=(offset/PAGE_SIZE) as u32;
        let pages=len.div_ceil(PAGE_SIZE) as u64;
        let data=if shared && pages<=EAGER { pages*PAGE }
            else if shared { (pages*PAGE).min(size.div_ceil(PAGE)*PAGE).saturating_sub(offset as u64) }
            else { (len as u64).min(size.saturating_sub(offset as u64)) };
        let count=data.div_ceil(PAGE) as u32;
        if count as usize>self.cache_limit() || first as u64+pages>u32::MAX as u64 { return Err(ENOMEM) }
        let s=self.stage(r)?;
        let e=self.cache(f.backend,f.ino,first,count)?;
        if shared && access==2 { self.entries[e].writable=true; }
        if shared { let en=&mut self.entries[e]; en.reach=en.reach.max(first+pages as u32); }
        head(s)[0]|=STAGE_MAP;
        head(s)[14]=(shared && access==2) as i64;
        if let Err(x)=self.stage_pages(s,e,first,count,data).and_then(|_|self.stage_identity(s,0,f.backend,f.ino,stored(fd_path(i)))) {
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
        // What a script's first line puts before its arguments, and the
        // script that runs it when that one is a script too.
        let mut block=[0u8;PATH];
        let (mut used,mut count)=(0,0);
        let mut found=[0u8;PATH];
        let (mut res,mut len)=(*res,name.len().min(PATH));
        found[..len].copy_from_slice(&name[..len]);
        for _ in 0..5 {
            let Some(line)=self.script(t,&res)? else {
                let step=self.exec_file(t,r,&res,&found[..len],arg,dirfd)?;
                if let Step::Proxy(_,Some(s))=step {
                    if count>0 {
                        area(slot_base(s)+PATH,used).copy_from_slice(&block[..used]);
                        (head(s)[29],head(s)[30])=(used as i64,count);
                    }
                }
                return Ok(step)
            };
            let line=line.0.trim_ascii();
            let end=line.iter().position(|b|b" \t".contains(b)).unwrap_or(line.len());
            let (program,option)=(&line[..end],line[end..].trim_ascii());
            // Those of a script's own interpreter go before its path.
            let mut add=[0u8;2*SCRIPT+2];
            let mut n=0;
            for part in [program,option] {
                if part.is_empty() { continue }
                add[n..n+part.len()].copy_from_slice(part);
                n+=part.len()+1;
                count+=1;
            }
            if used+n>PATH { return Err(ENAMETOOLONG) }
            block.copy_within(..used,n);
            block[..n].copy_from_slice(&add[..n]);
            used+=n;
            res=self.resolve(t,AT_FDCWD as usize,program,true,&mut found)?;
            len=res.len;
        }
        Err(-40)
    }

    // The first line of a program that is a script, after its "#!".
    fn script(&mut self,t:usize,res:&Resolved)->Result<Option<Line>,i64> {
        let Some(node)=res.node.filter(|n|n.mode&TYPE==REG && !res.fs.proxy()) else { return Ok(None) };
        if !self.alone { return Ok(None) }
        self.check_mode(t,res.fs,node.ino,1)?;
        let size=self.size(res.fs,node.ino)? as u64;
        if size<3 { return Ok(None) }
        let e=self.cache(res.fs,node.ino,0,1)?;
        let mut line=Line([0;SCRIPT]);
        let n=(size as usize).min(SCRIPT);
        let read=self.cached(e,0,&mut line.0[..n]);
        self.settle(e);
        if !read || line.0[..2]!=*b"#!" { return Ok(None) }
        let end=line.0.iter().position(|&b|b==b'\n'||b==0);
        // A path that the first bytes cut short is not one to run.
        let cut=end.is_none() && !line.0[2..].trim_ascii().iter().any(|b|b" \t".contains(b));
        line.0[..2].fill(b' ');
        line.0[end.unwrap_or(SCRIPT)..].fill(b' ');
        if cut || line.0.trim_ascii().is_empty() { return Err(-8) }
        if self.node_mode(res.fs,node.ino)?&0o111==0 { return Err(EACCES) }
        Ok(Some(line))
    }

    fn exec_file(&mut self,t:usize,r:&Request,res:&Resolved,name:&[u8],arg:usize,dirfd:Option<usize>)->Result<Step,i64> {
        let node=res.node.ok_or(if res.fs.proxy() {EACCES} else {ENOENT})?;
        // A restart for the program's loader or interpreter keeps the program.
        if self.redirect_lengths==[0,0] { self.next_exe[t]=(res.fs,node.ino,res.ro); }
        if node.dir() || node.mode&TYPE!=REG { return Err(EACCES) }
        self.check_mode(t,res.fs,node.ino,1)?;
        if self.node_mode(res.fs,node.ino)?&0o111==0 { return Err(EACCES) }
        let size=self.size(res.fs,node.ino)? as u64;
        if self.alone {
            let s=self.stage(r)?;
            let (e,n)=self.stage_elf(s,res.fs,node.ino,size,0)?;
            self.stage_path(s,0,arg,dirfd,name,res);
            let h=head(s);
            h[0]|=STAGE_EXEC;
            (h[6],h[7],h[8])=(self.key(e),size as i64,n as i64);
            if let Err(x)=self.stage_identity(s,0,res.fs,node.ino,name) {
                self.entries[e].maps-=1;
                self.settle(e);
                return Err(x)
            }
            self.stage_interpreter(t,s,e,size);
            if self.exec_changes(t) { head(s)[0]|=crate::handoff::STAGE_RIGHTS; }
            return Ok(Step::Proxy(Backend::Host,Some(s)))
        }
        let count=size.div_ceil(PAGE) as u32;
        let e=self.cache(res.fs,node.ino,0,count)?;
        let s=match self.stage(r) {
            Ok(s)=>s,
            Err(err)=>{self.settle(e);return Err(err)}
        };
        self.stage_path(s,0,arg,dirfd,name,res);
        head(s)[0]|=STAGE_EXEC;
        if let Err(x)=self.stage_pages(s,e,0,count,size).and_then(|_|self.stage_identity(s,0,res.fs,node.ino,name)) {
            self.entries[e].maps-=1;
            self.settle(e);
            return Err(x)
        }
        self.stage_interpreter(t,s,e,size);
        Ok(Step::Proxy(Backend::Host,Some(s)))
    }
}
