// Overlay is a mount-table view. Each layer names a directory through
// the ordinary VFS backend interface. Slot zero is the optional upper.
use super::*;

pub(super) const STACKS:usize=64;
const LAYERS:usize=9;

#[derive(Clone,Copy)]
pub(super) struct View {
    roots:[Location;LAYERS],
    work:i64,
}
impl View {
    fn top(self)->Location { self.roots.into_iter().find(|l|l.ino!=0).unwrap() }
    pub(super) fn backend(self)->Backend {self.top().fs}
    pub(super) fn lower(self)->bool {self.roots[0].ino==0}
    pub(super) fn upper_file(self,ino:i64)->Self {
        let mut roots=[EMPTY_ROOT;LAYERS];
        roots[0]=Location{fs:self.backend(),ino};
        Self{roots,work:self.work}
    }
    pub(super) fn contains(self,fs:Backend)->bool {
        self.roots.iter().any(|l|l.ino!=0 && l.fs==fs)
    }
}

pub(super) fn index(kind:u32)->Option<usize> {
    (kind&255==4).then_some((kind>>8) as usize)
}

impl Vfs {
    pub(super) fn view(&self,m:usize)->Option<View> {
        index(rec(m).kind).map(|i|self.stacks[i])
    }

    pub(super) fn register_view(&mut self,view:View)->Result<u32,i64> {
        let i=(0..STACKS).find(|&i|self.stack_refs[i]==0).ok_or(ENOMEM)?;
        self.stacks[i]=view;
        Ok(4|(i as u32)<<8)
    }

    pub(super) fn mount_overlay(&mut self,t:usize,r:&Request,target:&[u8])->Result<Option<i64>,i64> {
        if target.len()>MOUNT_PATH {return Err(ENAMETOOLONG)}
        if r.args[4]==0 {return Err(EINVAL)}
        let mut data=[0;PATH];
        let n=path(r.token,r.args[4],&mut data)?;
        let (mut lower,mut upper,mut work)=(&[][..],None,None);
        let mut ro=r.args[3]&MS_RDONLY!=0;
        for item in data[..n].split(|&b|b==b',') {
            if let Some(v)=item.strip_prefix(b"lowerdir=") {lower=v}
            if let Some(v)=item.strip_prefix(b"upperdir=") {upper=Some(v)}
            if let Some(v)=item.strip_prefix(b"workdir=") {work=Some(v)}
            if item==b"ro" {ro=true}
        }
        if lower.is_empty() || work.is_some()!=upper.is_some() {return Err(EINVAL)}
        let mut view=View{roots:[EMPTY_ROOT;LAYERS],work:0};
        let mut backend_ro=upper.is_none();
        if let (Some(upper),Some(work))=(upper,work) {
            let Some((fs,ino,upper_ro))=self.layer_root(t,upper)? else {return Ok(None)};
            let (work_fs,work_ino,work_ro)=self.layer_root(t,work)?.ok_or(EXDEV)?;
            if fs!=work_fs {return Err(EXDEV)}
            if ino==work_ino {return Err(EINVAL)}
            backend_ro=upper_ro || work_ro;
            if backend_ro && !ro {return Err(EROFS)}
            view.roots[0]=Location{fs,ino};
            view.work=work_ino;
        }
        for (i,name) in lower.split(|&b|b==b':').enumerate() {
            let Some((fs,ino,_))=self.layer_root(t,name)? else {
                return if upper.is_none() {Ok(None)} else {Err(EOPNOTSUPP)}
            };
            *view.roots.get_mut(i+1).ok_or(EOPNOTSUPP)?=Location{fs,ino};
        }
        if view.work!=0 {
            let fs=view.backend();
            view.work=match self.lookup_name(fs,view.work,b"work") {
                Err(ENOENT) if !ro=>self.overlay_add(fs,view.work,b"work",DIR)?,
                Err(ENOENT)=>0,
                Err(e)=>return Err(e),
                Ok(n) if !n.dir()=>return Err(ENOTDIR),
                Ok(n)=>n.ino,
            };
        }
        let kind=self.register_view(view)?;
        let flags=if view.work==0 || backend_ro {MOUNT_RO|BACKEND_RO} else if ro {MOUNT_RO} else {0};
        let ns=self.tns[self.fx(t)] as usize;
        self.changing(ns);
        self.drop_under(ns,target,true);
        let result=self.add_mount(ns,target,kind,view.top().ino as u64,flags);
        self.changing(ns);
        result.map(|_|Some(0))
    }

    fn overlay_add(&mut self,fs:Backend,p:i64,name:&[u8],mode:i64)->Reply {
        self.buf.0[..name.len()].copy_from_slice(name);
        self.call(fs,ADD,p,name.len() as i64,mode,0)
    }

    // Store whiteouts as ordinary empty files in work/<upper parent inode>.
    // They survive remount and never occupy user-visible upper names.
    fn markers(&mut self,view:View,create:bool)->Reply {
        if view.work==0 || view.lower() {return Ok(0)}
        let Location{fs,ino}=view.roots[0];
        let ino=self.inode_number(fs,ino)?;
        let mut key=[0;16];
        for (i,c) in key.iter_mut().rev().enumerate() {
            *c=b"0123456789abcdef"[((ino>>(4*i))&15) as usize];
        }
        match self.lookup_name(fs,view.work,&key) {
            Ok(n) if n.dir()=>Ok(n.ino),
            Ok(_)=>Err(ENOTDIR),
            Err(ENOENT) if create=>self.overlay_add(fs,view.work,&key,DIR),
            Err(ENOENT)=>Ok(0),
            Err(e)=>Err(e),
        }
    }

    pub(super) fn layer_child(&mut self,parents:View,name:&[u8])->Result<(Node,View),i64>{
        let mut next=View{roots:[EMPTY_ROOT;LAYERS],work:parents.work};
        let mut first=None;
        for (i,p) in parents.roots.into_iter().enumerate() {
            if p.ino==0 {continue}
            match self.lookup_name(p.fs,p.ino,name) {
                Ok(node)=>{
                    if first.is_some() && !node.dir() {break}
                    first.get_or_insert(node);
                    next.roots[i]=Location{fs:p.fs,ino:node.ino};
                    if !node.dir() {break}
                }
                Err(ENOENT)=>(),
                Err(e)=>return Err(e)
            }
            if i==0 {
                let markers=self.markers(parents,false)?;
                if markers!=0 {
                    match self.lookup_name(p.fs,markers,name) {
                        Ok(_)=>break, Err(ENOENT)=>(), Err(e)=>return Err(e)
                    }
                }
            }
        }
        Ok((first.ok_or(ENOENT)?,next))
    }

    pub(super) fn overlay_walk(&mut self,m:usize,name:&[u8],parents:bool)->Result<(Node,View),i64>{
        let mut view=self.view(m).ok_or(EINVAL)?;
        let mut node=self.node(view.backend(),view.top().ino)?;
        let offset=rec(m).len as usize;
        for part in name.get(offset..).ok_or(EINVAL)?.split(|&b|b==b'/').filter(|s|!s.is_empty()) {
            if !node.dir(){return Err(ENOTDIR)}
            let Location{fs,ino}=view.roots[0];
            (node,view)=self.layer_child(view,part)?;
            if parents && node.dir() && view.lower() {
                if ino==0 {return Err(EROFS)}
                view.roots[0]=Location{fs,ino:self.overlay_add(fs,ino,part,node.mode)?};
            }
        }
        Ok((node,view))
    }

    fn copy_up(&mut self,src:Location,upper:Location,name:&[u8],node:Node,truncate:bool)->Reply {
        if node.mode&TYPE!=REG {return Err(EOPNOTSUPP)}
        if !truncate {self.prepare_source(src.fs,node.ino)?;}
        else {self.call(src.fs,INFO,node.ino,0,0,0)?;}
        if let Some(e)=self.entry_for(src.fs,node.ino) {self.write_back(e)}
        if let Some(ino)=self.publish_file(src,upper,name,node.mode,truncate)? {return Ok(ino)}
        let fs=upper.fs;
        let ino=self.overlay_add(fs,upper.ino,name,node.mode)?;
        let result=(||{
            self.call(src.fs,INFO,node.ino,0,0,0)?;
            self.call(fs,ATTR,ino,1,word(&self.buf.0,2),word(&self.buf.0,3))?;
            if truncate {return Ok(ino)}
            let from=self.call(src.fs,OPEN,node.ino,0,0,0)?;
            let done=(||{
                let dst=self.call(fs,OPEN,ino,0,0,0)?;
                let mut pos=0;
                let copied=loop {
                    let n=match self.call(src.fs,READ,from,pos,block::MAX as i64,0) {
                        Ok(0)=>break Ok(ino), Ok(n)=>n, Err(e)=>break Err(e),
                    };
                    match self.call(fs,WRITE,dst,pos,n,0) {
                        Ok(w) if w==n=>pos+=w, Ok(_)=>break Err(EIO), Err(e)=>break Err(e),
                    }
                };
                self.call(fs,CLOSE,dst,0,0,0)?;
                copied
            })();
            self.call(src.fs,CLOSE,from,0,0,0)?;
            done
        })();
        if result.is_err() {
            self.buf.0[..name.len()].copy_from_slice(name);
            self.call(fs,REMOVE,upper.ino,name.len() as i64,0,0)?;
        }
        result
    }

    pub(super) fn overlay_change(&mut self,m:usize,res:&mut Resolved,name:&[u8],r:&Request)->Result<Option<i64>,i64>{
        if name.len()==rec(m).len as usize {return Err(EBUSY)}
        if res.node.is_some() && (matches!(r.number,33|34|36) || r.number==56 && (r.args[2]&0o300==0o300)) {return Err(EEXIST)}
        let base=last_name(name);
        let (_,parents)=self.overlay_walk(m,&name[..name.len()-base.len()],true)?;
        let upper=parents.roots[0];
        if upper.ino==0 {return Err(EROFS)}
        res.fs=upper.fs;
        res.parent=upper.ino;
        let Some(node)=res.node else {return Ok(None)};
        let view=res.view.ok_or(EIO)?;
        if r.number==35 {
            if node.dir()!=(r.args[2]&512!=0) {return Err(if node.dir(){EISDIR}else{ENOTDIR})}
            if node.dir() && self.merged_list(view,0)?!=0 {return Err(-39)}
            let markers=self.markers(parents,true)?;
            if markers==0 {return Err(EROFS)}
            match self.overlay_add(upper.fs,markers,base,REG) {
                Ok(_)|Err(EEXIST)=>(),Err(e)=>return Err(e),
            }
            // An upper entry still goes through normal unlink and inotify.
            if view.lower() {return Ok(Some(0))}
        } else if view.lower() {
            let ino=if node.dir() {
                if r.number==56 {return Err(EISDIR)}
                self.overlay_add(upper.fs,upper.ino,base,node.mode)?
            } else {
                self.copy_up(view.top(),upper,base,node,r.number==56 && r.args[2]&0o1000!=0)?
            };
            res.view=Some(parents.upper_file(ino));
            res.node=Some(Node{ino,..node});
        }
        Ok(None)
    }

    // Merge sorted LIST pages. A marker stream sits between the upper
    // and the lowers, suppressing matching names without emitting an entry.
    pub(super) fn merged_list(&mut self,view:View,key:i64)->Reply {
        let mut after=[0;255];
        let mut len=key as usize;
        after[..len].copy_from_slice(&self.buf.0[..len]);
        let mut roots=[EMPTY_ROOT;LAYERS+1];
        roots[0]=view.roots[0];
        roots[1]=Location{fs:roots[0].fs,ino:self.markers(view,false)?};
        roots[2..].copy_from_slice(&view.roots[1..]);
        let mut pages=[[0u8;1024];LAYERS+1];
        let mut pos=[0;LAYERS+1];
        let mut end=[0;LAYERS+1];
        let mut out=[0;4096];
        let mut used=0;
        while used+265<=out.len() {
            let cursor=after;
            let start=len;
            let mut best=None;
            for (i,root) in roots.iter_mut().enumerate() {
                if root.ino==0 {continue}
                if pos[i]==end[i] {
                    self.buf.0[..start].copy_from_slice(&cursor[..start]);
                    let n=self.call(root.fs,LIST,root.ino,start as i64,1024,0)? as usize;
                    if n==0 {root.ino=0;continue}
                    pages[i][..n].copy_from_slice(&self.buf.0[..n]);
                    pos[i]=0; end[i]=n;
                }
                let entry=&pages[i][pos[i]..];
                let name=&entry[10..10+entry[9] as usize];
                if best.is_none_or(|_:usize|name<&after[..len]) {
                    best=Some(i);
                    len=name.len();
                    after[..len].copy_from_slice(name);
                }
            }
            let Some(i)=best else {break};
            if i!=1 {
                out[used..used+10+len].copy_from_slice(&pages[i][pos[i]..pos[i]+10+len]);
                used+=10+len;
            }
            for j in 0..roots.len() {
                if pos[j]==end[j] {continue}
                let entry=&pages[j][pos[j]..];
                if entry[9] as usize==len && entry[10..10+len]==after[..len] {pos[j]+=10+len}
            }
        }
        self.buf.0[..used].copy_from_slice(&out[..used]);
        Ok(used as i64)
    }
}
