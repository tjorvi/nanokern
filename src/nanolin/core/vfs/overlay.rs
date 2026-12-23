// Mounts and open directories share immutable runs of layers. Keep the first
// location inline so a regular file never needs an allocation. A copied view
// costs the same whether it names one directory or a thousand.
use super::*;

pub(super) const STACKS:usize=MOUNTS;
use crate::limits::files::OVERLAY_LAYERS as CAPACITY;

#[derive(Clone,Copy)]
struct Layer {
    root:Location,
    work:i64,
}

#[derive(Clone,Copy)]
pub(super) struct View {
    first:Layer,
    start:usize,
    len:usize,
    lower:bool,
}
impl View {
    pub(super) fn single(root:Location)->Self {
        Self{first:Layer{root,work:0},start:0,len:0,lower:true}
    }
    fn top(self)->Location { self.first.root }
    pub(super) fn backend(self)->Backend {self.top().fs}
    pub(super) fn lower(self)->bool {self.lower}
    fn upper(self)->Location {if self.lower {EMPTY_ROOT} else {self.top()}}
    pub(super) fn upper_file(self,ino:i64)->Self {
        Self{first:Layer{root:Location{fs:self.backend(),ino},..self.first},start:0,len:0,lower:false}
    }
    pub(super) fn contains(self,pool:&Layers,fs:Backend)->bool {
        self.backend()==fs || pool.items[self.start..self.start+self.len].iter().any(|l|l.root.fs==fs)
    }
}

pub(super) struct Layers {
    items:[Layer;CAPACITY],
    building:[Layer;CAPACITY],
    used:usize,
    checkpoint:usize,
    moved:[usize;CAPACITY],
}

impl Layers {
    fn at(&self,v:View,i:usize)->Layer {
        if i==0 {v.first} else {self.items[v.start+i-1]}
    }
    // Only builders append. A path walk may allocate its own intermediate
    // runs while resolving mount options, so link complete views afterwards.
    fn append(&mut self,v:&mut View,l:Layer)->Result<(),i64> {
        if self.used==CAPACITY {return Err(ENOMEM)}
        if v.len==0 {v.start=self.used}
        debug_assert_eq!(v.start+v.len,self.used);
        self.items[self.used]=l;
        self.used+=1;
        v.len+=1;
        Ok(())
    }
    fn mark(&mut self,v:View) {
        self.moved[v.start..v.start+v.len].fill(1);
    }
    fn relocate(&self,v:&mut View) {
        if v.len!=0 {v.start=self.moved[v.start]}
    }
}

pub(super) fn index(kind:u32)->Option<usize> {
    (kind&255==4).then_some((kind>>8) as usize)
}

impl Vfs {
    // No temporary path walks survive a dispatch, including a deferred
    // backend query. Mounts and descriptions are the only persistent roots.
    pub(super) fn collect_layers(&mut self) {
        let p=&mut self.layers;
        if p.used==p.checkpoint || p.used-p.checkpoint<4096 && p.used<CAPACITY/2 {return}
        p.moved[..p.used].fill(0);
        for (i,&n) in self.stack_refs.iter().enumerate() {
            if n!=0 {p.mark(self.stacks[i])}
        }
        for f in &self.files {
            if f.refs!=0 {if let Some(v)=f.view {p.mark(v)}}
        }
        let mut dst=0;
        for i in 0..p.used {
            if p.moved[i]!=0 {
                p.items[dst]=p.items[i];
                p.moved[i]=dst;
                dst+=1;
            }
        }
        for (i,&n) in self.stack_refs.iter().enumerate() {
            if n!=0 {p.relocate(&mut self.stacks[i])}
        }
        for f in &mut self.files {
            if f.refs!=0 {if let Some(v)=&mut f.view {p.relocate(v)}}
        }
        p.used=dst;
        p.checkpoint=dst;
    }

    pub(super) fn view(&self,m:usize)->Option<View> {
        index(rec(m).kind).map(|i|self.stacks[i])
    }

    // Add a fallback to an open directory without modifying a shared run.
    pub(super) fn with_fallback(&mut self,base:View,extra:Location)->Result<View,i64> {
        let mut out=View{len:0,..base};
        for i in 1..=base.len {
            let layer=self.layers.at(base,i);
            self.layers.append(&mut out,layer)?;
        }
        self.layers.append(&mut out,Layer{root:extra,work:0})?;
        Ok(out)
    }

    pub(super) fn register_view(&mut self,view:View)->Result<u32,i64> {
        let i=(0..STACKS).find(|&i|self.stack_refs[i]==0).ok_or(ENOMEM)?;
        self.stacks[i]=view;
        Ok(4|(i as u32)<<8)
    }

    // Startup mounts arrive as a run of backend-local directory handles.
    // A work handle of -1 selects the host directory's inline .wh. names.
    pub(super) fn initial_layer(&mut self,view:&mut Option<View>,handle:u64,markers:bool)->Result<(),i64> {
        let root=Location{fs:Backend::Remote(handle as u32),ino:(handle>>32) as i64};
        let layer=Layer{root,work:if markers {-1} else {0}};
        if let Some(v)=view {self.layers.append(v,layer)?}
        else {*view=Some(View{first:layer,lower:false,..View::single(root)})}
        Ok(())
    }

    pub(super) fn initial_overlay(&mut self,mut view:View,flags:u32)->Result<(u32,u64),i64> {
        view.lower=flags&BACKEND_RO!=0;
        Ok((self.register_view(view)?,view.top().ino as u64))
    }

    // A read-only export below an empty layer on a tmpfs of its own, at startup.
    pub(super) fn mount_layered(&mut self,target:&[u8],lower:Location)->Result<usize,i64> {
        let size=match lower.fs {
            Backend::Tmp(id)=>self.tmp[id as usize].pages as u64*PAGE,
            _=>u64::MAX,
        };
        let id=self.new_tmpfs(size,0o700,0,0)?;
        let (fs,root)=(Backend::Tmp(id as u16),self.tmp[id].root);
        let mode=self.node(lower.fs,lower.ino)?.mode;
        let upper=self.overlay_add(fs,root,b"upper",mode)?;
        let work=self.overlay_add(fs,root,b"work",DIR|0o700)?;
        let mut view=View{first:Layer{root:Location{fs,ino:upper},work},lower:false,..View::single(EMPTY_ROOT)};
        self.layers.append(&mut view,Layer{root:lower,work:0})?;
        let kind=self.register_view(view)?;
        self.add_mount(0,target,kind,upper as u64,0)
    }

    // Directories for a mount below that one, in the upper layer where the
    // image has none.
    pub(super) fn layered_mount_point(&mut self,path:&[u8])->Result<(),i64> {
        let m=self.mount_of(0,b"/").ok_or(EINVAL)?;
        for end in (1..=path.len()).filter(|&i|i==path.len() || path[i]==b'/') {
            match self.overlay_walk(m,&path[..end],false) {
                Ok((node,_)) if node.dir()=>continue,
                Ok(_)=>return Err(ENOTDIR),
                Err(ENOENT)=>(),
                Err(e)=>return Err(e),
            }
            let cut=path[..end].iter().rposition(|&b|b==b'/').unwrap_or(0);
            let (_,parent)=self.overlay_walk(m,&path[..cut.max(1)],true)?;
            let Location{fs,ino}=parent.upper();
            self.overlay_add(fs,ino,&path[cut+1..end],DIR|0o755)?;
        }
        Ok(())
    }

    pub(super) fn mount_overlay(&mut self,t:usize,r:&Request,target:&[u8])->Reply {
        if target.len()>MOUNT_PATH {return Err(ENAMETOOLONG)}
        if r.args[4]==0 {return Err(EINVAL)}
        // The option string is a page. PATH_MAX applies to each path in it.
        let mut data=[0;PAGE_SIZE];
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
        let mut view=None;
        let mut backend_ro=upper.is_none();
        if let (Some(upper),Some(work))=(upper,work) {
            let (mut v,upper_ro)=self.layer_root(t,upper)?;
            let (w,work_ro)=self.layer_root(t,work)?;
            // A directory present only in a writable top layer is a
            // concrete directory. A merged or lower-only view is not.
            let concrete=|v:View|v.len==0 && (!v.lower || v.first.work==0);
            if !concrete(v) || !concrete(w) {return Err(EOPNOTSUPP)}
            if v.backend()!=w.backend() {return Err(EXDEV)}
            if v.top().ino==w.top().ino {return Err(EINVAL)}
            backend_ro=upper_ro || work_ro;
            if backend_ro && !ro {return Err(EROFS)}
            v.lower=false;
            v.first.work=w.top().ino;
            view=Some(v);
        }
        let mut count=0;
        for name in lower.split(|&b|b==b':') {
            if name.is_empty() {return Err(EINVAL)}
            let (v,_)=self.layer_root(t,name)?;
            for i in 0..=v.len {
                let layer=self.layers.at(v,i);
                if view.is_none() {
                    view=Some(View{first:layer,..View::single(layer.root)});
                } else {
                    *self.layers.building.get_mut(count).ok_or(ENOMEM)?=layer;
                    count+=1;
                }
            }
        }
        let mut view=view.ok_or(EINVAL)?;
        for i in 0..count {self.layers.append(&mut view,self.layers.building[i])?}
        if !view.lower {
            let fs=view.backend();
            let work=view.first.work;
            view.first.work=match self.lookup_name(fs,work,b"work") {
                Err(ENOENT) if !ro=>self.overlay_add(fs,work,b"work",DIR|0o700)?,
                Err(ENOENT)=>0,
                Err(e)=>return Err(e),
                Ok(n) if !n.dir()=>return Err(ENOTDIR),
                Ok(n)=>n.ino,
            };
        }
        let kind=self.register_view(view)?;
        let flags=if view.first.work==0 || backend_ro {MOUNT_RO|BACKEND_RO} else if ro {MOUNT_RO} else {0};
        let ns=self.tns[self.fx(t)] as usize;
        self.changing(ns);
        self.drop_under(ns,target,true);
        let result=self.add_mount(ns,target,kind,view.top().ino as u64,flags);
        self.changing(ns);
        result.map(|_|0)
    }

    fn overlay_add(&mut self,fs:Backend,p:i64,name:&[u8],mode:i64)->Reply {
        self.buf.0[..name.len()].copy_from_slice(name);
        self.call(fs,ADD,p,name.len() as i64,mode,0)
    }

    // Store whiteouts as ordinary empty files in work/<upper parent inode>.
    // They survive remount and never occupy user-visible upper names.
    fn markers(&mut self,view:Layer,create:bool)->Reply {
        if view.work==0 {return Ok(0)}
        let Location{fs,ino}=view.root;
        if view.work==-1 {return Ok(-ino)}
        let ino=self.inode_number(fs,ino)?;
        let mut key=[0;16];
        for (i,c) in key.iter_mut().rev().enumerate() {
            *c=b"0123456789abcdef"[((ino>>(4*i))&15) as usize];
        }
        match self.lookup_name(fs,view.work,&key) {
            Ok(n) if n.dir()=>Ok(n.ino),
            Ok(_)=>Err(ENOTDIR),
            Err(ENOENT) if create=>self.overlay_add(fs,view.work,&key,DIR|0o700),
            Err(ENOENT)=>Ok(0),
            Err(e)=>Err(e),
        }
    }

    fn opaque(&mut self,layer:Layer)->Result<bool,i64> {
        if layer.work!=-1 {return Ok(false)}
        match self.lookup_name(layer.root.fs,-layer.root.ino,b".wh..opq") {
            Ok(_)=>Ok(true),Err(ENOENT)=>Ok(false),Err(e)=>Err(e)
        }
    }

    pub(super) fn layer_child(&mut self,parents:View,name:&[u8])->Result<(Node,View),i64>{
        let mut found:Option<(Node,View)>=None;
        for i in 0..=parents.len {
            let layer=self.layers.at(parents,i);
            let p=layer.root;
            if layer.work==-1 && name.starts_with(b".wh.") {return Err(ENOENT)}
            match self.lookup_name(p.fs,p.ino,name) {
                Ok(node)=>{
                    if found.is_some() && !node.dir() {break}
                    let child=Layer{root:Location{fs:p.fs,ino:node.ino},..layer};
                    if let Some((_,v))=&mut found {
                        self.layers.append(v,child)?;
                    } else {
                        found=Some((node,View{first:child,lower:i!=0 || parents.lower,start:0,len:0}));
                    }
                    if !node.dir() {break}
                }
                Err(ENOENT)=>(),
                Err(e)=>return Err(e)
            }
            if self.opaque(layer)? {break}
            let markers=self.markers(layer,false)?;
            if markers!=0 {
                match self.lookup_name(p.fs,markers,name) {
                    Ok(_)=>break, Err(ENOENT)=>(), Err(e)=>return Err(e)
                }
            }
        }
        found.ok_or(ENOENT)
    }

    pub(super) fn overlay_walk(&mut self,m:usize,name:&[u8],parents:bool)->Result<(Node,View),i64>{
        let mut view=self.view(m).ok_or(EINVAL)?;
        let mut node=self.node(view.backend(),view.top().ino)?;
        let offset=rec(m).len as usize;
        for part in name.get(offset..).ok_or(EINVAL)?.split(|&b|b==b'/').filter(|s|!s.is_empty()) {
            if !node.dir(){return Err(ENOTDIR)}
            let upper=view.first;
            let Location{fs,ino}=view.upper();
            (node,view)=self.layer_child(view,part)?;
            if parents && node.dir() && view.lower() {
                if ino==0 {return Err(EROFS)}
                let root=Location{fs,ino:self.directory_up(view.top(),Location{fs,ino},part)?};
                let mut merged=View::single(root);
                merged.lower=false;
                merged.first.work=upper.work;
                for i in 0..=view.len {
                    let l=self.layers.at(view,i);
                    self.layers.append(&mut merged,l)?;
                }
                view=merged;
            }
        }
        Ok((node,view))
    }

    // Host exports retain the creating Mac user's ownership. Never translate
    // a lower layer's guest UID/GID into a chown on the host.
    fn copy_owner(&mut self,fs:Backend,ino:i64,uid:i64,gid:i64)->Result<(),i64> {
        if !matches!(fs,Backend::Directory(_)) {
            self.call(fs,ATTR,ino,1,uid,gid)?;
        }
        Ok(())
    }

    fn directory_up(&mut self,src:Location,upper:Location,name:&[u8])->Reply {
        self.call(src.fs,INFO,src.ino,0,0,0)?;
        let [mode,uid,gid]=[1,2,3].map(|i|word(&self.buf.0,i));
        let ino=self.overlay_add(upper.fs,upper.ino,name,mode)?;
        self.copy_owner(upper.fs,ino,uid,gid)?;
        Ok(ino)
    }

    fn copy_up(&mut self,src:Location,upper:Location,name:&[u8],node:Node,truncate:bool)->Reply {
        if node.mode&TYPE!=REG {return Err(EOPNOTSUPP)}
        if !truncate {self.prepare_source(src.fs,node.ino)?;}
        else {self.call(src.fs,INFO,node.ino,0,0,0)?;}
        if let Some(e)=self.entry_for(src.fs,node.ino) {self.write_back(e)}
        // A looked up node's mode can be its type alone.
        let mode=self.node_mode(src.fs,node.ino)?;
        if let Some(ino)=self.publish_file(src,upper,name,mode,truncate)? {return Ok(ino)}
        let fs=upper.fs;
        let ino=self.overlay_add(fs,upper.ino,name,mode)?;
        let result=(||{
            self.call(src.fs,INFO,node.ino,0,0,0)?;
            self.copy_owner(fs,ino,word(&self.buf.0,2),word(&self.buf.0,3))?;
            if truncate {return Ok(ino)}
            let from=self.call(src.fs,OPEN,node.ino,0,0,0)?;
            let done=(||{
                let dst=self.call(fs,OPEN,ino,0,0,0)?;
                let mut pos=0;
                let copied=loop {
                    let n=match self.call(src.fs,READ,from,pos,BUF_MAX as i64,0) {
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

    // Both operands must name the same writable upper. A moved lower
    // file is copied up first, so its marker is invisible until rename.
    pub(super) fn overlay_pair(&mut self,m:usize,r:&Request,old:&mut Resolved,from:&[u8],
                               dest:&mut Resolved,to:&[u8])->Result<(),i64> {
        let node=old.node.ok_or(ENOENT)?;
        if old.ro || dest.ro {return Err(EROFS)}
        if r.number==276 && r.args[4]&!1!=0 {return Err(EINVAL)}
        if r.number==37 && node.dir() {return Err(EPERM)}
        if node.dir() && old.view.is_some_and(|v|v.lower || v.len!=0) {return Err(EXDEV)}
        if let Some(dst)=dest.node {
            if r.number==37 || r.number==276 && r.args[4]!=0 {return Err(EEXIST)}
            if dst.dir()!=node.dir() {return Err(if dst.dir(){EISDIR}else{ENOTDIR})}
            if dst.dir() && from!=to && self.merged_list(dest.view.ok_or(EIO)?,0)?!=0 {return Err(-39)}
        }
        if to.len()==rec(m).len as usize {return Err(EBUSY)}
        self.overlay_change(m,old,from,r)?;
        let leaf=last_name(to);
        let (_,parent)=self.overlay_walk(m,&to[..to.len()-leaf.len()],true)?;
        if parent.first.work==-1 && leaf.starts_with(b".wh.") {return Err(EPERM)}
        dest.fs=parent.backend();
        dest.parent=parent.upper().ino;
        if dest.view.is_some_and(|v|v.lower) {dest.node=None}
        if r.number!=37 && from!=to {
            let base=last_name(from);
            let (_,source)=self.overlay_walk(m,&from[..from.len()-base.len()],false)?;
            self.whiteout(source,base)?;
        }
        Ok(())
    }

    fn whiteout(&mut self,parents:View,base:&[u8])->Result<(),i64> {
        let markers=self.markers(parents.first,true)?;
        if markers==0 {return Err(EROFS)}
        match self.overlay_add(parents.backend(),markers,base,REG) {
            Ok(_)|Err(EEXIST)=>Ok(()),Err(e)=>Err(e),
        }
    }

    pub(super) fn overlay_change(&mut self,m:usize,res:&mut Resolved,name:&[u8],r:&Request)->Result<Option<i64>,i64>{
        if r.number==56 && r.args[2]&O_TMPFILE==O_TMPFILE {
            if !res.node.is_some_and(|n|n.dir()) { return Err(if res.node.is_some() {ENOTDIR} else {ENOENT}) }
            let (_,dir)=self.overlay_walk(m,name,true)?;
            let upper=dir.upper();
            if upper.ino==0 { return Err(EROFS) }
            res.fs=upper.fs;
            res.node=Some(Node{ino:upper.ino,mode:DIR});
            res.view=Some(dir);
            return Ok(None)
        }
        if res.node.is_some() && (matches!(r.number,33|34|36) || r.number==56 && (r.args[2]&0o300==0o300)) {return Err(EEXIST)}
        if name.len()==rec(m).len as usize {return Err(EBUSY)}
        let base=last_name(name);
        let (_,parents)=self.overlay_walk(m,&name[..name.len()-base.len()],true)?;
        let upper=parents.upper();
        if upper.ino==0 {return Err(EROFS)}
        if parents.first.work==-1 && base.starts_with(b".wh.") {return Err(EPERM)}
        res.fs=upper.fs;
        res.parent=upper.ino;
        let Some(node)=res.node else {return Ok(None)};
        let view=res.view.ok_or(EIO)?;
        if r.number==35 {
            if node.dir()!=(r.args[2]&512!=0) {return Err(if node.dir(){EISDIR}else{ENOTDIR})}
            if node.dir() && self.merged_list(view,0)?!=0 {return Err(-39)}
            self.whiteout(parents,base)?;
            // An upper entry still goes through normal unlink and inotify.
            if view.lower() {return Ok(Some(0))}
        } else if view.lower() {
            let ino=if node.dir() {
                if r.number==56 {return Err(EISDIR)}
                self.directory_up(view.top(),upper,base)?
            } else {
                self.copy_up(view.top(),upper,base,node,r.number==56 && r.args[2]&0o1000!=0)?
            };
            res.view=Some(parents.upper_file(ino));
            res.node=Some(Node{ino,..node});
        }
        Ok(None)
    }

    // Fold sorted LIST pages in precedence order. Tombstones participate
    // in deduplication until the last layer has been merged. Stop at the
    // shortest known prefix so the next call can resume by name alone.
    pub(super) fn merged_list(&mut self,view:View,key:i64)->Reply {
        let mut after=[0;255];
        let mut len=key as usize;
        after[..len].copy_from_slice(&self.buf.0[..len]);
        loop {
            let mut page=Listing::empty();
            for i in 0..=view.len {
                let layer=self.layers.at(view,i);
                let Location{fs,ino}=layer.root;
                for hidden in [false,true] {
                    let dir=if hidden {self.markers(layer,false)?} else {ino};
                    if dir==0 {continue}
                    self.buf.0[..len].copy_from_slice(&after[..len]);
                    let n=self.call(fs,LIST,dir,len as i64,1024,0)? as usize;
                    if n!=0 {page.merge(&self.buf.0[..n],hidden)}
                }
                if self.opaque(layer)? {break}
            }
            if page.size==0 {return Ok(0)}
            let mut used=0;
            let mut rows=&page.data[..page.size];
            while !rows.is_empty() {
                let row=take_entry(&mut rows);
                len=row.len()-10;
                after[..len].copy_from_slice(&row[10..]);
                if row[8]!=255 {
                    self.buf.0[used..used+row.len()].copy_from_slice(row);
                    used+=row.len();
                }
            }
            if used!=0 || !page.more {return Ok(used as i64)}
        }
    }
}

fn take_entry<'a>(rows:&mut &'a [u8])->&'a [u8] {
    let (row,tail)=rows.split_at(10+rows[9] as usize);
    *rows=tail;
    row
}

struct Listing {
    data:[u8;4096],
    size:usize,
    more:bool,
}
impl Listing {
    fn empty()->Self {Self{data:[0;4096],size:0,more:false}}

    fn merge(&mut self,mut new:&[u8],hidden:bool) {
        let mut old=&self.data[..self.size];
        // A short page is exhaustive if even a maximum-length name fits.
        let partial=new.len()+265>1024;
        let mut out=Self::empty();
        while !old.is_empty() || !new.is_empty() {
            if old.is_empty() && self.more || new.is_empty() && partial {
                out.more=true;
                break
            }
            let name=|r:&[u8]|10+r[9] as usize;
            let from_old=new.is_empty() || !old.is_empty() && old[10..name(old)]<=new[10..name(new)];
            let row=if from_old {
                let row=take_entry(&mut old);
                if !new.is_empty() && row[10..]==new[10..name(new)] {take_entry(&mut new);}
                row
            } else {take_entry(&mut new)};
            if out.size+row.len()>out.data.len() {
                out.more=true;
                break
            }
            out.data[out.size..out.size+row.len()].copy_from_slice(row);
            if hidden && !from_old {out.data[out.size+8]=255}
            out.size+=row.len();
        }
        out.more|=self.more || partial;
        *self=out;
    }
}
