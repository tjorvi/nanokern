// Backend requests for mounted host directories. The syscall chain carries
// the request asynchronously. The receiver gets an operation, a backend or
// open handle, normalized operands and bounded paths or transfer spans.
use super::*;

const STAGE_FS:i64=8192;
pub(super) const MOUNT:u32=5;
pub(super) const FD_FILE:usize=1<<13;
pub(super) const FILE:i64=-2;

// Shared with linux/service/fs/backend.py.
#[repr(i64)]
enum Op {
    Open=1, Stat, Access, Readlink, Mkdir, Remove, Symlink, Link, Rename,
    Read, Write, Seek, Close, Fstat, Resize, Sync, Chmod, Chown, List,
    Statfs, Fstatfs, Fchmod, Fchown, Times, Directory, Mknod, Check,
}

impl Vfs {
    fn fs_request(&mut self,r:&Request,op:Op,key:u64,a:usize,b:usize,c:usize)->Result<usize,i64> {
        let s=self.stage(r)?;
        let h=head(s);
        h[0]=STAGE_FS;
        h[6..11].copy_from_slice(&[op as i64,key as i64,a as i64,b as i64,c as i64]);
        Ok(s)
    }

    pub(super) fn host_path(&mut self,t:usize,r:&Request,res:&Resolved,path0:&[u8],arg:usize,
                           dest:Option<(&Resolved,&[u8])>)->Result<Option<Step>,i64> {
        let Some(m)=res.mount else {return Ok(None)};
        let mount=rec(m);
        let remote=match res.fs {Backend::Remote(id)=>Some(id),_=>None};
        if (remote.is_none() && mount.kind!=MOUNT) || res.len==0
            || res.trusted<mount.len as usize || !under(&path0[..res.len],mount.path()) {
            return Ok(None)
        }
        // The synthetic device tree and proc entries have their own services.
        let name=&path0[..res.len];
        if remote.is_none() && mount.path()==b"/" && (under(name,b"/dev") || under(name,b"/proc") || name==b"/etc/resolv.conf") {
            return Ok(None)
        }
        let [a,b,c,d,e,_]=r.args;
        let perm=|mode|mode&0o7777&!self.tables[t].mask;
        let (op,x,y,z,follow,mutating)=match r.number {
            56=>{
                if c&O_TMPFILE==O_TMPFILE {return Err(EOPNOTSUPP)}
                if c&3==3 && c&O_PATH==0 {return Err(EINVAL)}
                (Op::Open,c,perm(d),0,c&0o100000==0 && c&0o300!=0o300,c&O_PATH==0 && c&0o1103!=0)
            }
            79=>{
                if d&!0x1900!=0 {return Err(EINVAL)}
                (Op::Stat,c,0,0,d&AT_SYMLINK_NOFOLLOW==0,false)
            }
            291=>{
                if c&!0x7900!=0 || c&0x6000==0x6000 || d&0x80000000!=0 {return Err(EINVAL)}
                (Op::Stat,e,1,0,c&AT_SYMLINK_NOFOLLOW==0,false)
            }
            43=>(Op::Statfs,b,0,0,true,false),
            49|51=>(Op::Directory,0,0,0,true,false),
            33=>{
                let kind=c&TYPE as usize;
                if !matches!(kind,0|0o100000|0o10000) {return Err(EPERM)}
                (Op::Mknod,kind,perm(c),0,false,true)
            }
            88=>{
                if d&!AT_SYMLINK_NOFOLLOW!=0 {return Err(EINVAL)}
                (Op::Times,0,0,0,d&AT_SYMLINK_NOFOLLOW==0,true)
            }
            5|6|8|9|11|12|14|15=>{
                let result=match r.number {8|9|14|15=>-61,11|12=>0,_=>EOPNOTSUPP};
                (Op::Check,result as usize,0,0,r.number%3!=0,false)
            }
            48|439=>{
                if c&!7!=0 {return Err(EINVAL)}
                (Op::Access,c,0,0,r.number==48 || d&AT_SYMLINK_NOFOLLOW==0,c&2!=0)
            }
            78 if d!=0=>(Op::Readlink,c,d,0,false,false),
            34=>(Op::Mkdir,perm(c),0,0,false,true),
            35=>{
                if c&!512!=0 {return Err(EINVAL)}
                (Op::Remove,c&512,0,0,false,true)
            }
            36=>(Op::Symlink,0,0,0,false,true),
            37=>(Op::Link,0,0,0,e&0x400!=0,true),
            38|276=>{
                if r.number==276 && e!=0 && remote.is_none() {return Err(EINVAL)}
                (Op::Rename,0,0,0,false,true)
            }
            53|452=>(Op::Chmod,c&0o7777,0,0,r.number==53 || d&AT_SYMLINK_NOFOLLOW==0,true),
            54=>(Op::Chown,c as u32 as usize,d as u32 as usize,0,e&AT_SYMLINK_NOFOLLOW==0,true),
            _=>return Ok(None),
        };
        // A host symlink can lead out of a read-only mount. Apply this
        // restriction only after the backend checked for a redirect.
        let deny=mutating && mount.flags&(MOUNT_RO|BACKEND_RO)!=0;
        let backend=remote.map_or(mount.backend,u64::from);
        let s=self.fs_request(r,op,backend,x,y,z)?;
        let h=head(s);
        if matches!(r.number,49|51) {
            h[0]|=if r.number==49 {STAGE_CHDIR} else {STAGE_CHROOT};
        }
        if r.number==88 {
            let mut raw=[0u8;32];
            if c!=0 && !r.token.read(c,&mut raw) {return Err(EFAULT)}
            for i in [0,2] {
                let ns=if c==0 {0x3fffffff} else {word(&raw,i+1)};
                if !(0..1_000_000_000).contains(&ns) && !matches!(ns,0x3ffffffe|0x3fffffff) {return Err(EINVAL)}
                h[20+i]=word(&raw,i);
                h[21+i]=ns;
            }
        }
        h[11]=mount.len as i64;
        h[12]=follow as i64 | (res.slash as i64)<<1;
        h[13]=r.args[arg] as i64;
        h[14]=mount.flags as i64;
        h[17]=if deny {EROFS} else {0};
        if remote.is_some() {
            if let Some(node)=res.node {
                h[18]=node.ino;
                if res.view.is_some_and(|v|v.lower()) {h[14]|=BACKEND_RO as i64}
            } else {
                h[18]=res.parent;
                h[19]=1;
            }
        }
        store(slot_base(s)+PATH,&path0[..res.len]);
        if let Some((other,path1))=dest {
            if other.mount!=Some(m) {return Err(EXDEV)}
            if other.trusted<mount.len as usize || !under(&path1[..other.len],mount.path()) {return Ok(None)}
            h[16]=r.args[3] as i64;
            if remote.is_some() {h[23]=other.parent}
            store(slot_base(s)+2*PATH,&path1[..other.len]);
        } else if r.number==36 {
            let mut target=[0;PATH];
            let n=path(r.token,a,&mut target)?;
            if n==0 {return Err(ENOENT)}
            store(slot_base(s)+2*PATH,&target[..n]);
        }
        Ok(Some(Step::Proxy(Backend::Host,Some(s))))
    }

    pub(super) fn host_fd(&mut self,r:&Request)->Result<Option<Step>,i64> {
        let [fd,b,c,d,..]=r.args;
        let (op,x,y,z)=match r.number {
            57=>(Op::Close,0,0,0),
            61=>(Op::List,b,c,0),
            62=>(Op::Seek,b,c,0),
            80=>(Op::Fstat,b,0,0),
            79=>(Op::Fstat,c,0,0),
            291=>(Op::Fstat,r.args[4],1,0),
            44=>(Op::Fstatfs,b,0,0),
            52=>(Op::Fchmod,b&0o7777,0,0),
            55=>(Op::Fchown,b,c,0),
            54=>(Op::Fchown,c,d,0),
            46=>(Op::Resize,b,0,0),
            82|83=>(Op::Sync,0,0,0),
            63..=70=>{
                let op=if r.number%2==0 {Op::Write} else {Op::Read};
                let pos=if r.number>=67 {
                    if (d as i64)<0 {return Err(EINVAL)}
                    d
                } else {usize::MAX};
                let vector=matches!(r.number,65|66|69|70);
                let count=if vector {c} else {1};
                if count>1024 {return Err(EINVAL)}
                let s=self.fs_request(r,op,fd as u64,pos,count,0)?;
                let spans=area(slot_base(s)+HEAD,(SLOT_SIZE-HEAD).min(count*16));
                if vector {
                    if count*16>spans.len() {
                        // The maximum Linux vector occupies a full page.
                        head(s)[9]=-(count as i64);
                        head(s)[10]=b as i64;
                    } else if count!=0 && !r.token.read(b,spans) {return Err(EFAULT)}
                } else {
                    spans[..8].copy_from_slice(&b.to_le_bytes());
                    spans[8..].copy_from_slice(&c.to_le_bytes());
                }
                return Ok(Some(Step::Proxy(Backend::Host,Some(s))))
            }
            _=>return Ok(None),
        };
        let s=self.fs_request(r,op,fd as u64,x,y,z)?;
        Ok(Some(Step::Proxy(Backend::Host,Some(s))))
    }
}

// Intermediate operations (such as a lookup in one layer) resume the
// VFS. Keep completed operations for this request to avoid reissuing them.
// The staging page belongs to the calling thread. No VFS lock or mutable
// volume state is held while another endpoint runs.
pub(super) const QUERY:i64=1<<18;
pub(super) const DEFER:i64=-4096;
const RECORD:usize=48;

#[derive(Clone,Copy,Default)]
pub(super) struct Scratch { pub first:u32, pub count:u32, pub node:i64, pub backend:u32 }

#[derive(Clone,Copy,Default)]
pub(super) struct Journal { first:u32, count:u32 }

impl Vfs {
    pub(super) fn start_query(&mut self,r:&Request,slot:Option<usize>) {
        self.query_tid=r.tid;
        self.query_group=r.group;
        self.query_slot=None;
        self.query_cursor=0;
        if let Some(s)=slot {
            let h=head(s);
            if h[0]==QUERY && h[20]==r.number as i64 && h[21..27].iter().zip(r.args).all(|(&x,y)|x as usize==y) {
                self.query_slot=Some(s);
                // A component request can itself follow a redirect, e.g.
                // when mounting on a directory reached through a host link.
                let mut at=slot_base(s)+HEAD;
                for k in 0..2 {
                    let len=h[2+4*k] as usize;
                    if len==0 {continue}
                    self.rlen[k]=len;
                    self.rbase[k]=h[3+4*k] as usize;
                    self.rva[k]=h[4+4*k] as usize;
                    self.rmode[k]=h[5+4*k];
                    self.rbuf[k][..len].copy_from_slice(area(at,len));
                    at+=len;
                }
            } else if h[0]==QUERY {
                h[0]=0;
                self.release_scratch(s);
            }
        }
    }

    pub(super) fn release_scratch(&mut self,s:usize) {
        let log=core::mem::take(&mut self.journals[s]);
        for p in log.first..log.first+log.count {self.mark(p as usize,false)}
        self.release_bulk(s);
    }

    pub(super) fn release_bulk(&mut self,s:usize) {
        let tmp=core::mem::take(&mut self.scratch[s]);
        for p in tmp.first..tmp.first+tmp.count {self.mark(p as usize,false)}
    }

    pub(super) fn finish_query(&mut self) {
        if let Some(s)=self.query_slot.take() {
            if head(s)[0]==QUERY {head(s)[0]=0}
            self.release_scratch(s);
        }
    }

    pub(super) fn defer_query(&mut self,r:Request)->Message {
        let s=self.query_slot.unwrap();
        let h=head(s);
        h[20]=r.number as i64;
        for (i,x) in r.args.into_iter().enumerate() {h[21+i]=x as i64}
        let tag=0x5646usize<<48 | 1<<44 | 1<<47 | s | (h[15] as u32 as usize)<<12;
        r.token.forward_with(tag)
    }

    // The journal contains [backend, operation, object, input length,
    // result, output length], followed by the input and output bytes.
    fn query(&mut self,id:u32,op:i64,key:i64,len:usize)->Reply {
        let s=match self.query_slot {
            Some(s)=>s,
            None=>{
                let s=self.slot(self.query_tid,self.query_group).ok_or(EAGAIN)?;
                self.query_slot=Some(s);
                *head(s)=[0;32];
                head(s)[0]=QUERY;
                let mut at=slot_base(s)+HEAD;
                for k in 0..2 {
                    let len=self.redirect_lengths[k];
                    if len==0 {continue}
                    head(s)[2+4*k..6+4*k].copy_from_slice(&[len as i64,self.rbase[k] as i64,
                        self.rva[k] as i64,self.rmode[k]]);
                    area(at,len).copy_from_slice(&self.rbuf[k][..len]);
                    at+=len;
                }
                head(s)[19]=(at-slot_base(s)-HEAD) as i64;
                head(s)[18]=head(s)[19];
                s
            }
        };
        let h=head(s);
        let log=self.journals[s];
        let mut buf=if log.count==0 {area(slot_base(s)+HEAD,SLOT_SIZE-HEAD)}
            else {area(GRANT+CACHE_OFFSET+log.first as usize*PAGE_SIZE,log.count as usize*PAGE_SIZE)};
        let used=h[18] as usize;
        let begin=h[19] as usize;
        // Restarts normally replay exactly the same sequence. Search the
        // earlier records too when a path walk repeats a lookup.
        let cursor=self.query_cursor.max(begin);
        let mut p=cursor;
        for limit in [used,cursor] {
            while p<limit {
                let row=&buf[p..];
                let n=word(row,3) as usize;
                let size=word(row,5) as usize;
                if word(row,0)==id as i64 && word(row,1)==op && word(row,2)==key && n==len
                    && row[RECORD..RECORD+n]==self.buf.0[..len] {
                    if p>=cursor {self.query_cursor=p+RECORD+n+size}
                    let result=word(row,4);
                    if result<0 {return Err(result)}
                    self.buf.0[..size].copy_from_slice(&row[RECORD+n..RECORD+n+size]);
                    return Ok(result)
                }
                p+=RECORD+n+size;
            }
            p=begin;
        }
        // Spill a long walk into borrowed cache pages. Keep redirects in
        // the slot, and reserve enough space for the largest reply.
        if used+RECORD+len+PATH+88>buf.len() {
            let want=(log.count*2).max(2);
            let (first,count)=self.take(want).ok_or(ENOMEM)?;
            if count<want {
                for p in first..first+count {self.mark(p as usize,false)}
                return Err(ENOMEM)
            }
            let offset=CACHE_OFFSET+first as usize*PAGE_SIZE;
            let next=area(GRANT+offset,count as usize*PAGE_SIZE);
            next[..used].copy_from_slice(&buf[..used]);
            for p in log.first..log.first+log.count {self.mark(p as usize,false)}
            self.journals[s]=Journal{first,count};
            buf=next;
            h[29]=offset as i64;
            h[30]=buf.len() as i64;
        }
        self.seq=self.seq.wrapping_add(1);
        h[15]=self.seq as i64;
        let row=&mut buf[used..];
        for (i,x) in [id as i64,op,key,len as i64].iter().enumerate() {
            row[8*i..8*i+8].copy_from_slice(&x.to_le_bytes());
        }
        row[RECORD..RECORD+len].copy_from_slice(&self.buf.0[..len]);
        Err(DEFER)
    }

    pub(super) fn host_layer(&mut self,res:&Resolved,name:&[u8])->Result<(Backend,i64),i64> {
        let mount=rec(res.mount.ok_or(EOPNOTSUPP)?);
        if !matches!(mount.kind,2|MOUNT) || res.trusted<mount.len as usize {return Err(EOPNOTSUPP)}
        let id=mount.backend as u32;
        let rel=&name[mount.len as usize..];
        self.buf.0[..rel.len()].copy_from_slice(rel);
        let ino=self.query(id,LOOKUP,0,rel.len())?;
        if word(&self.buf.0,1)&TYPE!=DIR {return Err(ENOTDIR)}
        Ok((Backend::Remote(id),ino))
    }

    pub(super) fn host_child(&mut self,id:u32,parent:i64,name:&[u8])->Result<Node,i64> {
        self.buf.0[..name.len()].copy_from_slice(name);
        let ino=self.query(id,LOOKUP,parent,name.len())?;
        Ok(Node{ino,mode:word(&self.buf.0,1)})
    }

    // A host source needed by a local operation is read before the first
    // mutation. The bulk reply borrows pages from the usual VFS cache.
    pub(super) fn prepare_source(&mut self,fs:Backend,ino:i64)->Reply {
        let Backend::Remote(id)=fs else {return Ok(0)};
        self.query(id,INFO,ino,0)?;
        let size=word(&self.buf.0,5);
        if size<0 || size as usize>CACHE_PAGES*PAGE_SIZE {return Err(ENOMEM)}
        if size==0 {return Ok(0)}
        let s=self.query_slot.unwrap();
        let tmp=self.scratch[s];
        if tmp.node!=ino || tmp.backend!=id {
            self.release_bulk(s);
            let want=(size as usize).div_ceil(PAGE_SIZE) as u32;
            let (first,count)=self.take(want).ok_or(ENOMEM)?;
            self.scratch[s]=Scratch{first,count,node:ino,backend:id};
            if count!=want {return Err(ENOMEM)}
            head(s)[27]=(CACHE_OFFSET+first as usize*PAGE_SIZE) as i64;
            head(s)[28]=size;
        }
        self.query(id,READ,ino,0)
    }

    pub(super) fn remote(&mut self,id:u32,op:i64,key:i64,a:i64,b:i64)->Reply {
        match op {
            ADD=>{
                let len=a as usize;
                self.buf.0.copy_within(..len,8);
                self.buf.0[..8].copy_from_slice(&b.to_le_bytes());
                self.query(id,ADD,key,8+len)
            }
            INFO=>self.query(id,INFO,key,0),
            LIST=>self.query(id,LIST,key,a as usize),
            OPEN=>Ok(key),
            CLOSE|USED=>Ok(0),
            READ=>{
                let size=self.prepare_source(Backend::Remote(id),key)?;
                let n=(size-a).clamp(0,b);
                if n>0 {
                    let tmp=self.scratch[self.query_slot.unwrap()];
                    let at=GRANT+CACHE_OFFSET+tmp.first as usize*PAGE_SIZE+a as usize;
                    self.buf.0[..n as usize].copy_from_slice(area(at,n as usize));
                }
                Ok(n)
            }
            _=>Err(EROFS)
        }
    }

    // A populated create for a remote destination. The source may already
    // be in the grant. Otherwise stage it once before issuing the operation.
    pub(super) fn publish_file(&mut self,src:Location,dst:Location,name:&[u8],mode:i64,truncate:bool)
        ->Result<Option<i64>,i64> {
        let Backend::Remote(id)=dst.fs else {return Ok(None)};
        let s=self.query_slot.ok_or(EIO)?;
        self.call(src.fs,INFO,src.ino,0,0,0)?;
        let uid=word(&self.buf.0,2);
        let gid=word(&self.buf.0,3);
        let size=if truncate {0} else {word(&self.buf.0,5)};
        if size<0 || size as usize>CACHE_PAGES*PAGE_SIZE {return Err(ENOMEM)}
        if size>0 && self.scratch[s].count==0 {
            let want=(size as usize).div_ceil(PAGE_SIZE) as u32;
            let (first,count)=self.take(want).ok_or(ENOMEM)?;
            self.scratch[s]=Scratch{first,count,node:src.ino,backend:0};
            if count!=want {return Err(ENOMEM)}
            let offset=CACHE_OFFSET+first as usize*PAGE_SIZE;
            let handle=self.call(src.fs,OPEN,src.ino,0,0,0)?;
            let mut pos=0;
            let result=loop {
                if pos==size {break Ok(())}
                let len=(size-pos).min(block::MAX as i64);
                match self.call(src.fs,READ,handle,pos,len,0) {
                    Ok(n) if n==len=>{
                        area(GRANT+offset+pos as usize,n as usize).copy_from_slice(&self.buf.0[..n as usize]);
                        pos+=n;
                    }
                    Ok(_)=>break Err(EIO),
                    Err(e)=>break Err(e)
                }
            };
            self.call(src.fs,CLOSE,handle,0,0,0)?;
            result?;
            head(s)[27]=offset as i64;
            head(s)[28]=size;
        }
        if size==0 {head(s)[28]=0}
        for (i,v) in [mode,uid,gid].iter().enumerate() {
            self.buf.0[8*i..8*i+8].copy_from_slice(&v.to_le_bytes());
        }
        self.buf.0[24..24+name.len()].copy_from_slice(name);
        self.query(id,WRITE,dst.ino,24+name.len()).map(Some)
    }
}
