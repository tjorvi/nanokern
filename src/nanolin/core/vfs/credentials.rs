// The dispatcher owns ID transitions. Keep the IDs used during a walk
// alongside the descriptor table, so a check and mutation take one turn.
use super::*;

#[derive(Clone,Copy,PartialEq)]
pub(super) struct Credentials {
    pub fs:(u32,u32),
    pub real:(u32,u32),
    pub caps:u64,
    page:u32,
    count:usize,
}

pub(super) const ROOT:Credentials=Credentials{fs:(0,0),real:(0,0),caps:!0,page:0,count:0};

impl Credentials {
    fn groups(self)->&'static mut [u8] {
        cache_bytes(self.page,self.count*4)
    }

    pub(super) fn member(self,primary:u32,gid:u32)->bool {
        primary==gid || self.groups().chunks_exact(4).any(|g|g==gid.to_le_bytes())
    }
}

impl Vfs {
    // Immutable supplementary lists share cache pages across fork.
    pub(super) fn drop_groups(&mut self,t:usize) {
        let old=self.tables[t].creds;
        self.tables[t].creds.count=0;
        if old.count==0 || self.tables.iter().any(|x|x.creds.count!=0 && x.creds.page==old.page) { return }
        for p in 0..(old.count*4).div_ceil(PAGE_SIZE) { self.mark(old.page as usize+p,false); }
    }

    pub(super) fn set_groups(&mut self,r:&Request)->Reply {
        let [group,_,count,addr,..]=r.args;
        let t=self.tables.iter().position(|x|x.group==group && group!=0 &&
            x.dispatcher==r.group && r.group!=0).ok_or(EPERM)?;
        if count>65536 { return Err(-22) }
        let mut next=self.tables[t].creds;
        next.count=count;
        if count!=0 {
            let need=(count*4).div_ceil(PAGE_SIZE) as u32;
            let (page,n)=self.take(need).ok_or(ENOMEM)?;
            next.page=page;
            let result=if n==need { copy(r.token,addr,next.groups(),false) } else { Err(ENOMEM) };
            if let Err(e)=result {
                for p in page..page+n { self.mark(p as usize,false); }
                return Err(e)
            }
        }
        self.drop_groups(t);
        abi::forget();
        self.tables[t].creds=next;
        Ok(0)
    }

    pub(super) fn set_caps(&mut self,r:&Request)->Reply {
        let [group,_,caps,..]=r.args;
        let t=self.tables.iter().position(|x|x.group==group && group!=0 &&
            x.dispatcher==r.group && r.group!=0).ok_or(EPERM)?;
        self.replace_caps(t,caps as u64);
        Ok(0)
    }

    fn replace_caps(&mut self,t:usize,caps:u64) {
        if self.tables[t].creds.caps==caps { return }
        abi::forget();
        self.tables[t].creds.caps=caps;
    }

    // What an exec's new IDs and capabilities depend on: the mode, owner and
    // group of the process's executable, then its security.capability if it
    // has one. The caller also says which capabilities the process has if
    // neither changes them, so that most execs take one call.
    pub(super) fn exe_meta(&mut self,r:&Request)->Reply {
        let [group,_,addr,cap,caps,..]=r.args;
        let t=self.tables.iter().position(|x|x.group==group && group!=0 &&
            x.dispatcher==r.group && r.group!=0).ok_or(EPERM)?;
        let mut out=[0u8;36];
        let whole=cap>=out.len();
        if whole { self.replace_caps(t,caps as u64); }
        let (fs,ino,_)=self.exe[t];
        if ino==0 || fs.proxy() || cap<12 { return Ok(0) }
        let (mode,uid,gid)=self.ownership(fs,ino)?;
        out[0..4].copy_from_slice(&(mode as u32).to_le_bytes());
        out[4..8].copy_from_slice(&uid.to_le_bytes());
        out[8..12].copy_from_slice(&gid.to_le_bytes());
        let mut len=12;
        if whole {
            let name=b"security.capability";
            self.buf.0[..name.len()].copy_from_slice(name);
            match self.call(fs,XATTR_GET,ino,name.len() as i64,24,0) {
                Ok(n)=>{ let n=n as usize; out[12..12+n].copy_from_slice(&self.buf.0[..n]); len+=n; }
                Err(-61|-95)=>{} // None, or none on this file system.
                Err(e)=>return Err(e),
            }
        }
        copy_out(r.token,addr,&out[..len])?;
        Ok(len as i64)
    }

    // Whether the staged program may start with other IDs or capabilities than
    // the process has: a set-ID program, one with capabilities of its own, or
    // any if the process has some without being root. exec_state in Python
    // decides what they are.
    pub(super) fn exec_changes(&mut self,t:usize)->bool {
        let table=&self.tables[t];
        if table.dispatcher==0 { return false }
        if table.creds.fs.0!=0 && table.creds.caps!=0 { return true }
        let (fs,ino,_)=self.next_exe[t];
        if ino==0 || fs.proxy() { return false }
        if self.ownership(fs,ino).is_ok_and(|(mode,..)| mode&0o6000!=0) { return true }
        let name=b"security.capability";
        self.buf.0[..name.len()].copy_from_slice(name);
        self.call(fs,XATTR_GET,ino,name.len() as i64,24,0).is_ok_and(|n| n>0)
    }

    pub(super) fn ownership(&mut self,fs:Backend,ino:i64)->Result<(i64,u32,u32),i64> {
        self.call(fs,INFO,ino,0,0,0)?;
        let get=|i|word(&self.buf.0,i);
        Ok((get(1),get(2) as u32,get(3) as u32))
    }

    pub(super) fn check_mode(&mut self,t:usize,fs:Backend,ino:i64,want:i64)->Result<(),i64> {
        let creds=self.tables[t].creds;
        let (uid,gid)=if self.real_access {creds.real} else {creds.fs};
        if uid==0 || want==0 { return Ok(()) }
        let (mode,user,group)=self.ownership(fs,ino)?;
        let shift=if uid==user {6} else if creds.member(gid,group) {3} else {0};
        if (mode>>shift)&want==want {Ok(())} else {Err(EACCES)}
    }

    pub(super) fn change_dirent(&mut self,t:usize,res:&Resolved,remove:bool)->Result<(),i64> {
        let uid=self.tables[t].creds.fs.0;
        if uid==0 || res.parent==0 { return Ok(()) }
        self.check_mode(t,res.fs,res.parent,3)?;
        if let Some(node)=res.node.filter(|_|remove) {
            let (mode,owner,_)=self.ownership(res.fs,res.parent)?;
            if mode&0o1000!=0 && uid!=owner && uid!=self.ownership(res.fs,node.ino)?.1 { return Err(EPERM) }
        }
        Ok(())
    }

    pub(super) fn check_attr(&mut self,t:usize,fs:Backend,ino:i64,r:&Request)->Result<(),i64> {
        let creds=self.tables[t].creds;
        let (uid,gid)=creds.fs;
        if uid==0 { return Ok(()) }
        let (_,owner,group)=self.ownership(fs,ino)?;
        if uid!=owner {
            if r.number==88 && r.args[2]==0 { return self.check_mode(t,fs,ino,2) }
            return Err(EPERM)
        }
        if matches!(r.number,54|55) {
            let at=if r.number==54 {2} else {1};
            let new_uid=r.args[at] as u32;
            let new_gid=r.args[at+1] as u32;
            if new_uid!=u32::MAX && new_uid!=uid ||
                new_gid!=u32::MAX && new_gid!=group && !creds.member(gid,new_gid) { return Err(EPERM) }
        }
        Ok(())
    }
}
