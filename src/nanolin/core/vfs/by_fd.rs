// Calls on a guest descriptor: I/O, directory listing, fd metadata.

use super::*;

impl Vfs {
    pub(super) fn by_fd(&mut self,t:usize,r:&Request,i:usize)->Result<Step,i64> {
        let [a,b,c,d,_,_]=r.args;
        let fd=a as u32 as usize;
        let f=self.files[i];
        let fs=f.backend;
        let result=match r.number {
            23|24|25 if r.number!=25 || b==0 || b==1030=>{
                let new=if r.number==24 {
                    if b>=FDS || b==fd || c & !0o2000000!=0 {return Err(-22)}
                    if !self.alone && matches!(self.tables[t].slots[b]&!CLOEXEC,1|2) {
                        // Python's descriptor at the target closes there.
                        self.files[i].refs+=1;
                        self.tables[t].slots[b]=i as u16|if c!=0{CLOEXEC}else{0};
                        let s=self.stage(r)?;
                        head(s)[0]|=STAGE_DUP;
                        return Ok(Step::Proxy(Backend::Host,Some(s)))
                    }
                    let _=self.close(t,b);
                    b
                }else{self.tables[t].free(if r.number==25{c}else{0})?};
                self.files[i].refs+=1;
                self.tables[t].slots[new]=i as u16|if (r.number==24&&c!=0)||(r.number==25&&b==1030){CLOEXEC}else{0};
                self.publish_socket(t,new,true);
                Ok(new as i64)
            }
            25=>match b {
                1=>Ok((self.tables[t].slots[fd]&CLOEXEC!=0) as i64),
                2=>{self.tables[t].slots[fd]=i as u16 | ((c&1) as u16)*CLOEXEC;Ok(0)}
                3=>Ok((f.flags&!0o2001700&!VIA_RO&!shared::SEAL_BITS) as i64),
                1033|1034=>self.seal(i,b,c),
                4=>{self.files[i].flags=(f.flags&!0o6000)|(c&0o6000);self.share_flags(i);Ok(0)}
                5|6|7|36|37|38=>return self.fcntl_lock(t,r,i),
                _=>Err(-22)
            },
            57=>self.close(t,fd),
            44=>self.statfs(fs,r.token,b,f.view.is_some(),f.flags&VIA_RO!=0),
            50=>{
                if !self.node(fs,f.ino)?.dir() || f.dir==0 { return Err(ENOTDIR) }
                self.check_mode(t,fs,f.ino,1)?;
                store(cwd(self.fx(t)),stored(dir_path(f.dir)));
                Ok(0)
            }
            32=>return self.flock(t,r,i),
            // An O_PATH descriptor still answers fstat, as on Linux.
            80=>self.stat(fs,f.ino,r.token,b),
            _ if f.flags&O_PATH!=0=>Err(EBADF),
            7|16 if f.view.is_some_and(|v|v.lower())=>Err(EOPNOTSUPP),
            7|10|13|16=>self.xattr(t,r,fs,f.ino,f.flags&VIA_RO!=0),
            46 if f.flags&3==0=>Err(-22),
            46=>{
                let held=shared::seals(&f);
                if held!=0 {
                    let size=self.size(fs,f.ino)? as usize;
                    if b<size && held&shared::SEAL_SHRINK!=0 || b>size && held&shared::SEAL_GROW!=0 { return Err(EPERM) }
                }
                let n=self.call(fs,RESIZE,f.ino,b as i64,0,0)?;
                self.truncated(fs,f.ino,b as u64);
                self.fd_event(i,IN_MODIFY);
                Ok(n)
            }
            52|55 if f.view.is_some_and(|v|v.lower())=>Err(EOPNOTSUPP),
            52|55=>{
                self.check_attr(t,fs,f.ino,r)?;
                let n=if r.number==52 {self.call(fs,ATTR,f.ino,0,b as i64,0)} else {self.call(fs,ATTR,f.ino,1,b as u32 as i64,c as u32 as i64)}?;
                self.fd_event(i,IN_ATTRIB);
                Ok(n)
            }
            61 if f.handle<0=>self.list(t,r,i),
            62 if f.handle<0 && b==0 && c==0=>{self.files[i].cursor=0;Ok(0)}
            62=>self.call(fs,SEEK,f.handle,b as i64,c as i64,0),
            63..=70=>{
                let write=r.number%2==0;
                if f.handle<0{return Err(EISDIR)}
                if f.flags&3==if write{0}else{1} {return Err(EBADF)}
                if write && shared::seals(&f)&shared::SEAL_WRITE!=0 { return Err(EPERM) }
                let pos=if r.number>=67 {
                    if (d as i64) < 0 {return Err(-22)}
                    d as i64
                }else if write && f.flags&0o2000!=0 {-2} else {-1};
                if matches!(r.number,63|64|67|68){
                    let n=self.io(f,r.token,b,c,pos,write)?;
                    if n>0 { self.fd_event(i,if write {IN_MODIFY} else {IN_ACCESS}); }
                    if n>0 && write { self.write_through(f)?; }
                    return Ok(Step::Reply(n))
                }
                if c>1024{return Err(-22)}
                let mut done=0;
                for j in 0..c {
                    let mut v=[0;16];
                    if !r.token.read(b.wrapping_add(j*16),&mut v){return if done>0 {Ok(Step::Reply(done))}else{Err(EFAULT)}}
                    let len=word(&v,1) as usize;
                    let off=if pos<0 {pos}else{pos.checked_add(done).ok_or(-22)?};
                    match self.io(f,r.token,word(&v,0) as usize,len,off,write) {
                        Ok(n)=>{done+=n;if n as usize!=len {break}}
                        Err(_) if done>0=>break,
                        Err(e)=>return Err(e),
                    }
                }
                if done>0 { self.fd_event(i,if write {IN_MODIFY} else {IN_ACCESS}); }
                if done>0 && write { self.write_through(f)?; }
                Ok(done)
            }
            82|83=>{
                if let Some(e)=self.entry_for(fs,f.ino) { self.write_back(e); }
                if r.number==82 { self.sync(fs,SYNC_COMMIT,f.ino) } else { self.sync(fs,SYNC_DATA,f.ino) }
            }
            223=>Ok(0),
            29=>Err(ENOTTY),
            _=>Err(EOPNOTSUPP)
        };
        Ok(Step::Reply(result?))
    }

    pub(super) fn io(&mut self,f:Description,token:Token,addr:usize,len:usize,pos:i64,write:bool)->Reply{
        if let Some(e)=self.entry_for(f.backend,f.ino) { return self.cached_io(e,f,token,addr,len,pos,write) }
        let len=len.min(0x7ffff000);
        if matches!(f.backend, Backend::NanoFs(_) | Backend::Tmp(_)) && (f.backend!=Backend::NanoFs(0) || !write || !self.nanofs[0].shared) {
            let now=if write { self.now() } else { 0 };
            let store=if let Backend::NanoFs(id)=f.backend { &mut self.nanofs[id as usize] } else { &mut self.tmpfs };
            return if write {
                store.write_direct(f.handle,pos,now,len,|done,dst| {
                    let p=addr.checked_add(done).ok_or(EFAULT)?;
                    copy(token,p,dst,false)
                })
            } else {
                store.read_direct(f.handle,pos,len,|done,src| {
                    let p=addr.checked_add(done).ok_or(EFAULT)?;
                    copy_out(token,p,src)
                })
            };
        }
        let mut done=0;
        while done<len {
            let size=(len-done).min(BUF_MAX);
            let off=if pos<0 {pos}else{pos.checked_add(done as i64).ok_or(-22)?};
            let part=(||{
                let p=addr.checked_add(done).ok_or(EFAULT)?;
                if write {copy(token,p,&mut self.buf.0[..size],false)?;}
                let n=self.call(f.backend,if write{WRITE}else{READ},f.handle,off,size as i64,0)?;
                if !write && copy(token,p,&mut self.buf.0[..n as usize],true).is_err(){
                    if off<0 {self.call(f.backend,SEEK,f.handle,-n,1,0)?;}
                    return Err(EFAULT)
                }
                Ok(n)
            })();
            match part {
                Ok(n)=>{done+=n as usize;if n as usize!=size{break}}
                Err(_) if done>0=>break,
                Err(e)=>return Err(e),
            }
        }
        Ok(done as i64)
    }

    // Reads and writes of a file with cached pages. The cache holds what
    // mappings see, so reads come from it and writes go through to both.
    pub(super) fn cached_io(&mut self,e:usize,f:Description,token:Token,addr:usize,len:usize,pos:i64,write:bool)->Reply {
        let fs=f.backend;
        if write { self.unshare(fs,f.ino); }
        let start=match pos { -1=>self.call(fs,SEEK,f.handle,0,1,0)?, -2=>self.size(fs,f.ino)?, n=>n } as u64;
        let size=if write {0} else {self.size(fs,f.ino)? as u64};
        let len=len.min(0x7ffff000);
        let (mut off,mut done)=(start,0usize);
        let result=loop {
            if done==len { break Ok(()) }
            let within=(off%PAGE) as usize;
            let piece=(len-done).min(PAGE_SIZE-within);
            let Some(p)=addr.checked_add(done) else { break Err(EFAULT) };
            let cached=self.page_of(e,(off/PAGE) as u32);
            if write {
                if let Err(x)=copy(token,p,&mut self.buf.0[..piece],false) { break Err(x) }
                let n=match self.call(fs,WRITE,f.handle,off as i64,piece as i64,0) { Ok(n)=>n as usize, Err(x)=>break Err(x) };
                if let Some(page)=cached { page_bytes(page)[within..within+n].copy_from_slice(&self.buf.0[..n]); }
                done+=n; off+=n as u64;
                if n<piece { break Ok(()) }
            } else {
                if off>=size { break Ok(()) }
                let piece=piece.min((size-off) as usize);
                match cached {
                    Some(page)=>if let Err(x)=copy_out(token,p,&page_bytes(page)[within..within+piece]) { break Err(x) },
                    None=>{
                        let n=match self.call(fs,READ,f.handle,off as i64,piece as i64,0) { Ok(n)=>n as usize, Err(x)=>break Err(x) };
                        if let Err(x)=copy(token,p,&mut self.buf.0[..n],true) { break Err(x) }
                        if n<piece { done+=n; break Ok(()) }
                    }
                }
                done+=piece; off+=piece as u64;
            }
        };
        if write && done>0 { self.extend_cache(e,start,start+done as u64); }
        if pos<0 && done>0 { self.call(fs,SEEK,f.handle,(start+done as u64) as i64,0,0)?; }
        match result { Err(x) if done==0=>Err(x), _=>Ok(done as i64) }
    }

    // sendfile (71) and copy_file_range (285) between guest regular files.
    pub(super) fn copy_file(&mut self,r:&Request,si:usize,di:usize)->Reply {
        let range=r.number==285;
        let (off_in_ptr,off_out_ptr,len,flags)=if range {
            (r.args[1],r.args[3],r.args[4],r.args[5])
        } else {
            (r.args[2],0,r.args[3],0)
        };
        if range && flags!=0 { return Err(-22) }
        let (src,dst)=(self.files[si],self.files[di]);
        if src.flags&O_PATH!=0 || dst.flags&O_PATH!=0 { return Err(EBADF) }
        if src.flags&3==1 || dst.flags&3==0 { return Err(EBADF) }
        if range && dst.flags&0o2000!=0 { return Err(EBADF) }
        if !matches!(src.backend,Backend::NanoFs(_)|Backend::Tmp(_)|Backend::Directory(_)) || !matches!(dst.backend,Backend::NanoFs(_)|Backend::Tmp(_)|Backend::Directory(_)) {
            return Err(if range {EXDEV} else {-22})
        }
        if src.handle<0 || dst.handle<0 { return Err(-22) }
        if dst.flags&VIA_RO!=0 || !self.writable(dst.backend) { return Err(EROFS) }
        let read_off=|ptr:usize|->Result<Option<i64>,i64> {
            if ptr==0 { return Ok(None) }
            let mut raw=[0u8;8];
            if !r.token.read(ptr,&mut raw) { return Err(EFAULT) }
            let v=i64::from_le_bytes(raw);
            if v<0 { return Err(-22) }
            Ok(Some(v))
        };
        let in_given=read_off(off_in_ptr)?;
        let out_given=read_off(off_out_ptr)?;
        let in_start=match in_given { Some(v)=>v, None=>self.call(src.backend,SEEK,src.handle,0,1,0)? };
        let append=!range && dst.flags&0o2000!=0;
        let out_start=match out_given {
            Some(v)=>v,
            None if append=>self.size(dst.backend,dst.ino)?,
            None=>self.call(dst.backend,SEEK,dst.handle,0,1,0)?,
        };
        let len=len.min(0x7ffff000);
        if len==0 { return Ok(0) }
        if range && src.backend==dst.backend && src.ino==dst.ino {
            let (a,b)=(in_start as u64,out_start as u64);
            let n=len as u64;
            if a<b.saturating_add(n) && b<a.saturating_add(n) { return Err(-22) }
        }
        if let Some(e)=self.entry_for(src.backend,src.ino) { self.write_back(e); }
        let dst_entry=self.entry_for(dst.backend,dst.ino);
        let mut done=0usize;
        while done<len {
            let chunk=(len-done).min(BUF_MAX);
            let in_pos=in_start.checked_add(done as i64).ok_or(-22)?;
            let out_pos=out_start.checked_add(done as i64).ok_or(-22)?;
            let n=match self.call(src.backend,READ,src.handle,in_pos,chunk as i64,0) {
                Ok(0)=>break,
                Ok(n)=>n as usize,
                Err(_) if done>0=>break,
                Err(e)=>return Err(e),
            };
            let w=match self.call(dst.backend,WRITE,dst.handle,out_pos,n as i64,0) {
                Ok(w)=>w as usize,
                Err(_) if done>0=>break,
                Err(e)=>return Err(e),
            };
            if let Some(e)=dst_entry {
                let mut at=0;
                while at<w {
                    let off=out_pos as u64+at as u64;
                    let within=(off%PAGE) as usize;
                    let piece=(w-at).min(PAGE_SIZE-within);
                    if let Some(page)=self.page_of(e,(off/PAGE) as u32) {
                        page_bytes(page)[within..within+piece].copy_from_slice(&self.buf.0[at..at+piece]);
                    }
                    at+=piece;
                }
            }
            done+=w;
            if w<chunk { break }
        }
        if done>0 {
            if let Some(e)=dst_entry { self.extend_cache(e,out_start as u64,out_start as u64+done as u64); }
            if off_in_ptr!=0 {
                if !r.token.write(off_in_ptr,&(in_start+done as i64).to_le_bytes()) { return Err(EFAULT) }
            } else {
                let _=self.call(src.backend,SEEK,src.handle,in_start+done as i64,0,0);
            }
            if off_out_ptr!=0 {
                if !r.token.write(off_out_ptr,&(out_start+done as i64).to_le_bytes()) { return Err(EFAULT) }
            } else {
                let _=self.call(dst.backend,SEEK,dst.handle,out_start+done as i64,0,0);
            }
            self.fd_event(di,IN_MODIFY);
            self.write_through(dst)?;
        }
        Ok(done as i64)
    }

    pub(super) fn list(&mut self,t:usize,r:&Request,i:usize)->Reply {
        let f=self.files[i];
        let limit=r.args[2];
        let mut used=0;
        let mut index=0;
        // Read-only roots need no on-disk placeholders for the guest trees.
        let root=self.tables[t].dispatcher!=0 && f.dir!=0 && stored(dir_path(f.dir))==b"/";
        let mut extra=[false;3];
        if root {
            for m in self.mounts(self.tns[self.fx(t)] as usize) {
                match rec(m).path() { b"/proc"=>extra[0]=true, b"/dev"=>extra[1]=true, b"/sys"=>extra[2]=true, _=>() }
            }
        }
        let mut key=0;
        loop {
            let size=match f.view {
                Some(view)=>self.merged_list(view,key)?,
                None=>self.call(f.backend,LIST,f.ino,key,0,0)?,
            } as usize;
            let mut size=size;
            let tail=size==0;
            if tail {
                for (add,name) in extra.into_iter().zip([b"proc".as_slice(),b"dev",b"sys"]) {
                    if !add {continue}
                    self.buf.0[size..size+8].copy_from_slice(&1u64.to_le_bytes());
                    self.buf.0[size+8]=4;
                    self.buf.0[size+9]=name.len() as u8;
                    self.buf.0[size+10..size+10+name.len()].copy_from_slice(name);
                    size+=10+name.len();
                }
            }
            let mut p=0;
            while p<size {
                let n=self.buf.0[p+9] as usize;
                if root {
                    match &self.buf.0[p+10..p+10+n] {
                        b"proc"=>extra[0]=false,
                        b"dev"=>extra[1]=false,
                        b"sys"=>extra[2]=false,
                        _=>(),
                    }
                }
                if index>=f.cursor {
                    let len=(20+n).next_multiple_of(8);
                    if used+len>limit {
                        if used==0 {return Err(EINVAL)}
                        self.files[i].cursor=index;
                        return Ok(used as i64)
                    }
                    let mut entry=[0u8;280];
                    entry[..8].copy_from_slice(&self.buf.0[p..p+8]);
                    entry[8..16].copy_from_slice(&(index+1).to_le_bytes());
                    entry[16..18].copy_from_slice(&(len as u16).to_le_bytes());
                    entry[18]=self.buf.0[p+8];
                    entry[19..19+n].copy_from_slice(&self.buf.0[p+10..p+10+n]);
                    put(r.token,r.args[1].wrapping_add(used),&entry[..len])?;
                    used+=len;

                }
                p+=10+n;
                index+=1;
                key=n as i64;
            }
            if tail {break}
            self.buf.0.copy_within(size-key as usize..size,0);
        }
        self.files[i].cursor=index;
        Ok(used as i64)
    }
}
