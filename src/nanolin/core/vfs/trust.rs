//! The VM's public trust tree. /certs is a sealed tmpfs mount. The other
//! names are a sparse fallback layer relative to the caller's root, so a
//! pivot or chroot never needs a bind from the container's old root.
use super::*;

impl Vfs {
    pub(super) fn trust_mount(&self,m:usize)->bool {
        self.trust!=0 && rec(m).path()==b"/certs" && kind_backend(rec(m).kind)==Backend::Tmp(self.trust)
    }

    fn trust_file(&mut self,fs:Backend,dir:i64,name:&[u8],r:&Request,addr:usize,len:usize)->Reply {
        if len>RAM_BYTES {return Err(ENOMEM)}
        let now=self.now();
        let ino=self.tmpfs.add_absent(dir,name,(REG|0o444) as u32,0,&[],now,(0,0))?;
        let handle=self.call(fs,OPEN,ino,2,0,0)?;
        let done=self.tmpfs.write_direct(handle,0,now,len,|off,dst|
            copy(r.token,addr.checked_add(off).ok_or(EFAULT)?,dst,false));
        let closed=self.call(fs,CLOSE,handle,0,0,0);
        if done?!=len as i64 {return Err(-28)}
        closed?;
        Ok(ino)
    }

    // mount data is two native iovecs: optional public PEM and resolv.conf.
    pub(super) fn install_trust(&mut self,r:&Request)->Reply {
        if self.trust!=0 || self.mounts(0).any(|m|under(rec(m).path(),b"/certs")) {return Err(EBUSY)}
        let mut data=[0;size_of::<[usize;4]>()];
        copy(r.token,r.args[4],&mut data,false)?;
        let arg=|i|word(&data,i) as usize;
        let id=self.new_tmpfs(RAM_BYTES as u64,0o555,0,0)?;
        self.reap=true; // Also reclaims a tree whose construction fails.
        let fs=Backend::Tmp(id as u16);
        let root=self.tmp[id].root;
        let now=self.now();
        let dir=|s:&mut Self,p,name:&[u8]|s.tmpfs.add_absent(p,name,(DIR|0o555) as u32,0,&[],now,(0,0));
        let link=|s:&mut Self,p,name:&[u8],ino|s.tmpfs.add_absent(p,name,0,ino,&[],now,(0,0));
        let certs=dir(self,root,b"certs")?;
        let etc=dir(self,root,b"etc")?;
        let dns=self.trust_file(fs,certs,b"resolv.conf",r,arg(2),arg(3))?;
        link(self,etc,b"resolv.conf",dns)?;
        if arg(1)!=0 {
            let ca=self.trust_file(fs,certs,b"ca.pem",r,arg(0),arg(1))?;
            let ssl=dir(self,etc,b"ssl")?;
            let store=dir(self,ssl,b"certs")?;
            // OpenSSL's subject hash for the per-VM issuer.
            for name in [b"ca-certificates.crt".as_slice(),b"ca-bundle.crt",b"bd13c675.0"] {
                link(self,certs,name,ca)?;
                link(self,store,name,ca)?;
            }
            link(self,store,b"nanogate.crt",ca)?;
            link(self,ssl,b"cert.pem",ca)?;
            link(self,ssl,b"ca-bundle.pem",ca)?;
            let pki=dir(self,etc,b"pki")?;
            let trust=dir(self,pki,b"ca-trust")?;
            let extracted=dir(self,trust,b"extracted")?;
            let pem=dir(self,extracted,b"pem")?;
            link(self,pem,b"tls-ca-bundle.pem",ca)?;
            let var=dir(self,root,b"var")?;
            let lib=dir(self,var,b"lib")?;
            let suse=dir(self,lib,b"ca-certificates")?;
            link(self,suse,b"ca-bundle.pem",ca)?;
        }
        self.tmp[id].writable=false;
        self.changing(0);
        let result=self.add_mount(0,b"/certs",1|(id as u32)<<8,certs as u64,MOUNT_RO|BACKEND_RO);
        self.changing(0);
        result?;
        abi::forget();
        self.trust=id as u16;
        Ok(0)
    }

    pub(super) fn trust_path(&self,t:usize,path:&[u8])->Option<(usize,Location)> {
        if self.trust==0 {return None}
        let root=stored(root_path(self.fx(t)));
        let rel=if root==b"/" {path} else {path.strip_prefix(root)?};
        if !matches!(rel,b""|b"/"|b"/etc"|b"/var"|b"/var/lib")
            && !under(rel,b"/etc/ssl") && !under(rel,b"/etc/pki") && !under(rel,b"/certs")
            && !under(rel,b"/var/lib/ca-certificates") && rel!=b"/etc/resolv.conf" {return None}
        let ns=self.tns[self.fx(t)] as usize;
        let source=self.mount_of(ns,b"/certs").filter(|&m|self.trust_mount(m))?;
        let mut ino=self.tmp[self.trust as usize].root;
        for name in rel.split(|&b|b==b'/').filter(|s|!s.is_empty()) {
            ino=self.tmpfs.lookup_mode(ino,name).ok()?.0;
        }
        Some((source,Location{fs:Backend::Tmp(self.trust),ino}))
    }
}
