// AF_UNIX sockets without the host service. A socket is a description of
// kind SOCKET naming a record in a fixed table. Its bytes travel in ipc.rs's
// channels: a connected stream or seqpacket pair has two, crossed over, and
// a datagram socket has one that everyone who sends to it writes to.
//
// A name is either abstract, and lives in the table, or a path, whose
// socket inode the record remembers. Inode numbers are never used again, so
// a socket is found by its inode through renames and bind mounts.
//
// Descriptors and credentials travel beside a channel as notes on stretches
// of its bytes. A note holds references to descriptions, which a receiver's
// descriptors take over.

use super::*;
use super::ipc::*;

use crate::limits::ipc::{UNIX_BACKLOG as SOMAXCONN, UNIX_CONTROLS as NOTES, UNIX_SOCKETS as SOCKETS};
const MOST_FILES: usize = 253; // SCM_MAX_FD

const EPIPE: i64 = -32;
const EINVAL: i64 = -22;
const ESPIPE: i64 = -29;
const EPROTOTYPE: i64 = -91;
const ENOPROTOOPT: i64 = -92;
const ENODATA: i64 = -61;
const EPROTONOSUPPORT: i64 = -93;
const ESOCKTNOSUPPORT: i64 = -94;
const EAFNOSUPPORT: i64 = -97;
const ECONNRESET: i64 = -104;
const EISCONN: i64 = -106;
const ENOTCONN: i64 = -107;
const ETOOMANYREFS: i64 = -109;

const MSG_OOB: usize = 1;
const MSG_PEEK: usize = 2;
const MSG_CTRUNC: u32 = 8;
const MSG_TRUNC: usize = 0x20;
const MSG_DONTWAIT: usize = 0x40;
const MSG_WAITALL: usize = 0x100;
const MSG_CMSG_CLOEXEC: usize = 0x4000_0000;
const O_NONBLOCK: usize = 0o4000;
const O_CLOEXEC: usize = 0o2000000;
const RDHUP: u32 = 0x2000;

const STREAM: u8 = 1;
const DATAGRAM: u8 = 2;

// sun_path as Linux reports it: a path with its NUL, or an abstract name,
// which starts with one. Empty for a socket without a name.
const NAME: usize = 109;
#[derive(Clone,Copy,PartialEq)]
struct Name { len:usize, bytes:[u8;NAME] }
const UNNAMED: Name = Name{len:0,bytes:[0;NAME]};

impl Name {
    fn get(&self)->&[u8] { &self.bytes[..self.len] }
    fn abstract_(&self)->bool { self.bytes[0]==0 }

    // An address the caller passed. None for AF_UNSPEC.
    fn read(token:Token,address:usize,len:usize)->Result<Option<Name>,i64> {
        let len=len as u32 as usize;
        if !(2..=110).contains(&len) { return Err(EINVAL) }
        let mut raw=[0u8;110];
        if !token.read(address,&mut raw[..len]) { return Err(EFAULT) }
        match u16::from_le_bytes([raw[0],raw[1]]) { 0=>return Ok(None), 1=>(), _=>return Err(EINVAL) }
        let mut name=Name{len:len-2,..UNNAMED};
        name.bytes[..len-2].copy_from_slice(&raw[2..len]);
        if name.len>0 && !name.abstract_() {
            name.len=name.get().iter().position(|&b|b==0).unwrap_or(name.len)+1;
            name.bytes[name.len-1..].fill(0);
        }
        Ok(Some(name))
    }

    // Writes the address as far as the caller has room: its whole length.
    fn write(&self,token:Token,address:usize,room:usize)->Result<u32,i64> {
        let mut raw=[0u8;2+NAME];
        raw[0]=1;
        raw[2..].copy_from_slice(&self.bytes);
        let n=(2+self.len).min(room);
        if n>0 { put(token,address,&raw[..n])?; }
        Ok(2+self.len as u32)
    }

    // The same where the length is a word the caller set to its room.
    fn give(&self,token:Token,address:usize,length:usize)->Reply {
        if address==0 { return Ok(0) }
        let mut raw=[0u8;4];
        if !token.read(length,&mut raw) { return Err(EFAULT) }
        let room=i32::from_le_bytes(raw);
        if room<0 { return Err(EINVAL) }
        let size=self.write(token,address,room as usize)?;
        put(token,length,&size.to_le_bytes())
    }
}

#[derive(Clone,Copy,PartialEq)]
enum Phase { Open, Listening, Connected }

type Creds = [u32;3]; // Process, user and group
const NOBODY: Creds = [0,65534,65534];

#[derive(Clone,Copy)]
struct Socket {
    used:bool,
    kind:u8,               // SOCK_STREAM, SOCK_DGRAM or SOCK_SEQPACKET
    phase:Phase,
    rx:Option<usize>, tx:Option<usize>,
    name:Name,
    bound:bool,            // bind gave it the name; accepted ones only show it
    node:Option<(Backend,i64)>,
    peer:Option<usize>,
    peer_name:Name,
    parent:Option<usize>,  // The listener whose accept queue this is in
    order:u32,
    backlog:usize,
    creds:Creds, peer_creds:Creds,
    shut_rd:bool, shut_wr:bool,
    pass:bool,             // SO_PASSCRED
    error:i64,
    generation:u32,
    net:NetworkContext,    // Where its abstract name is known
    timeouts:[i64;2],      // Receive and send, in microseconds; zero for none
}
const UNUSED: Socket = Socket{used:false,kind:0,phase:Phase::Open,rx:None,tx:None,name:UNNAMED,bound:false,node:None,
    peer:None,peer_name:UNNAMED,parent:None,order:0,backlog:0,creds:[0;3],peer_creds:[0;3],shut_rd:false,shut_wr:false,
    pass:false,error:0,generation:0,net:NetworkContext::INITIAL,timeouts:[0;2]};

// What a message carries beside its bytes.
pub(super) struct Control { creds:Option<Creds>, n:usize, files:[u16;MOST_FILES] }
impl Control {
    pub(super) const fn none()->Control { Control{creds:None,n:0,files:[0;MOST_FILES]} }
    fn empty(&self)->bool { self.creds.is_none() && self.n==0 }
}

// Control data of bytes `at` to `end` of a channel, counted from when the
// channel was made. DEAD ones belong to a channel that is gone, and wait
// for their descriptions to be released.
#[repr(u8)]
#[derive(Clone,Copy,PartialEq)]
enum Holder { Free, Dead, Channel(usize) }
struct Note { on:Holder, at:u64, end:u64, control:Control }

struct Table {
    list:[Socket;SOCKETS],
    notes:[Note;NOTES],
    order:u32,
    inflight:usize,  // Descriptions that notes refer to
    busy:bool,       // Releasing some, or looking for ones nobody can reach
}
// All zero, which every field can be: no socket is used and no note held.
static mut TABLE: core::mem::MaybeUninit<Table> = core::mem::MaybeUninit::zeroed();

pub(super) fn net_at(i:usize)->NetworkContext { unix().list[i].net }
pub(super) fn net_used(net:NetworkContext)->bool { unix().list.iter().any(|s|s.used && s.net==net) }

fn unix()->&'static mut Table { unsafe { (&mut *(&raw mut TABLE)).assume_init_mut() } }

impl Table {
    fn add(&mut self,s:Socket)->Result<usize,i64> {
        let i=self.list.iter().position(|s|!s.used).ok_or(ENFILE)?;
        self.order=self.order.wrapping_add(1);
        let generation=self.list[i].generation.wrapping_add(1);
        self.list[i]=Socket{used:true,order:self.order,generation,..s};
        Ok(i)
    }

    fn children(&self,l:usize)->impl Iterator<Item=usize> {
        (0..SOCKETS).filter(move |&i|self.list[i].used && self.list[i].parent==Some(l))
    }

    // The next connection accept would return.
    fn ready(&self,l:usize)->Option<usize> {
        self.children(l).min_by_key(|&i|self.list[i].order.wrapping_sub(self.order).wrapping_sub(1))
    }

    // The notes on channel c that bytes after `from` still have.
    fn first(&self,c:usize,from:u64,files:bool)->Option<usize> {
        (0..NOTES).filter(|&k|{
            let n=&self.notes[k];
            n.on==Holder::Channel(c) && n.end>from && (!files || n.control.n>0)
        }).min_by_key(|&k|self.notes[k].at)
    }

    fn bump(&mut self,i:usize) { self.list[i].generation=self.list[i].generation.wrapping_add(1); }
}

impl Vfs {
    fn creds(&self,t:usize)->Creds {
        let (uid,gid)=self.tables[t].creds.fs;
        [self.tables[t].group as u32,uid,gid]
    }

    fn unix_kind(&self,kind:usize,protocol:usize)->Result<u8,i64> {
        if kind&!(0xf|O_NONBLOCK|O_CLOEXEC)!=0 { return Err(EINVAL) }
        if !matches!(kind&0xf,1|2|5) { return Err(ESOCKTNOSUPPORT) }
        if protocol>1 { return Err(EPROTONOSUPPORT) }
        Ok((kind&0xf) as u8)
    }

    // A datagram socket's channel has no end of file, so it counts itself
    // as a writer.
    fn unix_add(&mut self,t:usize,context:NetworkContext,kind:u8)->Result<usize,i64> {
        let i=unix().add(Socket{kind,creds:self.creds(t),net:context,..UNUSED})?;
        if kind==DATAGRAM {
            match self.channel(true) {
                Ok(c)=>{
                    self.open_channel(c,1);
                    unix().list[i].rx=Some(c);
                }
                Err(e)=>{ unix().list[i].used=false; return Err(e) }
            }
        }
        Ok(i)
    }

    fn open_channel(&mut self,c:usize,ends:u8) {
        let ch=&mut self.ipc.channels[c];
        (ch.readers,ch.writers,ch.ends)=(1,1,ends);
    }

    // Joins two sockets with a channel each way.
    fn unix_join(&mut self,a:usize,b:usize)->Result<(),i64> {
        let message=unix().list[a].kind!=STREAM;
        let x=self.channel(message)?;
        let y=self.channel(message).inspect_err(|_|self.ipc.channels[x].used=false)?;
        for c in [x,y] { self.open_channel(c,2); }
        for (i,other,rx,tx) in [(a,b,x,y),(b,a,y,x)] {
            let (name,creds)=(unix().list[other].name,unix().list[other].creds);
            let s=&mut unix().list[i];
            (s.rx,s.tx,s.peer,s.peer_name,s.peer_creds,s.phase)=(Some(rx),Some(tx),Some(other),name,creds,Phase::Connected);
            unix().bump(i);
        }
        Ok(())
    }

    pub(super) fn unix_socket(&mut self,t:usize,r:&Request,context:NetworkContext)->Reply {
        let [_,kind,protocol,..]=r.args;
        let i=self.unix_kind(kind,protocol).and_then(|k|self.unix_add(t,context,k))?;
        self.install(t,encode(SOCKET,Some(i),None),2|kind&O_NONBLOCK,kind&O_CLOEXEC!=0,b"")
            .inspect_err(|_|self.unix_release(i))
    }

    pub(super) fn socketpair(&mut self,t:usize,r:&Request,context:NetworkContext)->Reply {
        let [domain,kind,protocol,address,..]=r.args;
        if domain!=1 { return Err(EAFNOSUPPORT) }
        let k=self.unix_kind(kind,protocol)?;
        let a=self.unix_add(t,context,k)?;
        let b=self.unix_add(t,context,k).inspect_err(|_|self.unix_release(a))?;
        let joined=if k==DATAGRAM {
            for (i,other) in [(a,b),(b,a)] {
                let creds=unix().list[other].creds;
                let s=&mut unix().list[i];
                (s.peer,s.peer_creds,s.phase)=(Some(other),creds,Phase::Connected);
            }
            Ok(())
        } else { self.unix_join(a,b) };
        let ends=[a,b].map(|i|(encode(SOCKET,Some(i),None),2|kind&O_NONBLOCK));
        joined.and_then(|_|self.pair(t,r.token,address,ends,kind&O_CLOEXEC!=0).map(|_|0)).inspect_err(|_|{
            for i in [a,b] { self.unix_release(i); }
        })
    }

    // The socket's last descriptor closed, or its listener did before anyone
    // accepted it.
    pub(super) fn unix_release(&mut self,i:usize) {
        let s=unix().list[i];
        if !s.used { return }
        unix().list[i].used=false;
        while let Some(child)=unix().ready(i) {
            if let Some(p)=unix().list[child].peer { unix().list[p].error=ECONNRESET; }
            self.unix_release(child);
        }
        if let Some(c)=s.rx {
            // The peer hears of bytes nobody read.
            if s.kind!=DATAGRAM && self.ipc.channels[c].len>0 {
                if let Some(p)=s.peer { unix().list[p].error=ECONNRESET; }
            }
            self.discard(c);
            if !s.shut_rd { self.ipc.channels[c].readers-=1; }
            if s.kind==DATAGRAM { self.ipc.channels[c].writers-=1; }
            self.ipc.channels[c].ends-=1;
            self.touch(c);
        }
        if let Some(c)=s.tx {
            if !s.shut_wr { self.ipc.channels[c].writers-=1; }
            self.ipc.channels[c].ends-=1;
            self.touch(c);
        }
        for k in 0..SOCKETS {
            let o=&mut unix().list[k];
            if !o.used || o.peer!=Some(i) { continue }
            o.peer=None;
            // The next send on a connected datagram socket says so.
            if o.kind==DATAGRAM { o.phase=Phase::Open; o.error=ECONNREFUSED; }
            unix().bump(k);
        }
        self.ipc.changed=true;
    }

    pub(super) fn unix_generation(&self,i:usize)->u32 {
        let s=&unix().list[i];
        let g=|c:Option<usize>|c.map_or(0,|c|self.ipc.channels[c].generation);
        let out=if s.kind==DATAGRAM { s.peer.and_then(|p|unix().list[p].rx) } else { s.tx };
        s.generation.wrapping_mul(0x9e37_79b1).wrapping_add(g(s.rx)).wrapping_add(g(out).rotate_left(16))
    }

    pub(super) fn unix_ready(&self,i:usize)->u32 {
        let s=&unix().list[i];
        let mut r=0;
        if s.shut_rd { r|=IN|RDNORM|RDHUP; }
        if s.phase==Phase::Listening { return r|if unix().ready(i).is_some() {IN|RDNORM} else {0} }
        if s.kind==DATAGRAM {
            if self.ipc.channels[s.rx.unwrap()].len>0 { r|=IN|RDNORM; }
            let full=s.peer.and_then(|p|unix().list[p].rx).is_some_and(|c|self.ipc.room(c)<ATOMIC);
            return r|if full {0} else {OUT|WRNORM}|if s.shut_rd && s.shut_wr {HUP} else {0}
        }
        if s.error!=0 { r|=ERR; }
        let (Some(rx),Some(tx))=(s.rx,s.tx) else { return r|OUT|WRNORM|HUP };
        let (rx,ended)=(&self.ipc.channels[rx],self.ipc.channels[rx].writers==0);
        if rx.len>0 || ended { r|=IN|RDNORM; }
        if ended { r|=RDHUP; }
        let closed=s.shut_wr || self.ipc.channels[tx].readers==0;
        if closed || self.ipc.room(tx)>=ATOMIC { r|=OUT|WRNORM; }
        if closed && (ended || s.shut_rd) { r|=HUP; }
        r
    }

    // How long a call may wait, from SO_RCVTIMEO and SO_SNDTIMEO.
    pub(super) fn unix_timeout(&self,i:usize,n:usize)->i128 {
        let which=match n { 63|65|202|207|212|242=>0, 64|66|203|206|211=>1, _=>return -1 };
        match unix().list[i].timeouts[which] { 0=>-1, us=>us as i128*1000 }
    }

    // The sockets /proc/net/unix lists, for the dispatcher, 144 bytes each:
    // inode, type, references, state, flags and the name with its length.
    pub(super) fn list_unix(&self,token:Token,address:usize,room:usize,net:NetworkContext)->Reply {
        let mut used=0;
        for f in self.files.iter().filter(|f|f.refs>0 && f.backend==Backend::Ipc && decode(f.ino).0==SOCKET) {
            let s=&unix().list[decode(f.ino).1.unwrap()];
            if s.net!=net { continue }
            if used+144>room { return Err(ERANGE) }
            let mut out=[0u8;144];
            out[..8].copy_from_slice(&inode(f.ino).to_le_bytes());
            let state=if s.phase==Phase::Connected {3} else {1};
            let flags=if s.phase==Phase::Listening {0x10000} else {0};
            for (k,v) in [s.kind as u32,f.refs as u32,state,flags,s.name.len as u32].into_iter().enumerate() {
                out[8+4*k..12+4*k].copy_from_slice(&v.to_le_bytes());
            }
            out[28..28+NAME].copy_from_slice(&s.name.bytes);
            put(token,address+used,&out)?;
            used+=144;
        }
        Ok(used as i64)
    }

    pub(super) fn unix_bind(&mut self,t:usize,r:&Request,i:usize)->Reply {
        let name=Name::read(r.token,r.args[1],r.args[2])?.ok_or(EINVAL)?;
        let named=unix().list[i].bound;
        if name.len==0 { if !named { self.autobind(i)?; } return Ok(0) }
        if named { return Err(EINVAL) }
        let mut node=None;
        if name.abstract_() {
            if self.find_abstract(&name,i).is_some() { return Err(EADDRINUSE) }
        } else {
            let mut out=[0u8;PATH];
            let mut res=self.resolve(t,AT_FDCWD as usize,&name.get()[..name.len-1],false,&mut out)?;
            if res.node.is_some() { return Err(EADDRINUSE) }
            if res.fs==Backend::Proc { return Err(EACCES) }
            if res.fs.proxy() { return Err(ENOENT) }
            if let Some(m)=res.mount.filter(|&m|self.view(m).is_some()) {
                if res.ro { return Err(EROFS) }
                let len=res.len;
                self.overlay_change(m,&mut res,&out[..len],r)?;
            }
            node=Some((res.fs,self.socket_node(t,&res,&out[..res.len],true)?));
        }
        let s=&mut unix().list[i];
        (s.name,s.node,s.bound)=(name,node,true);
        Ok(0)
    }

    // An abstract name of five hexadecimal digits that nobody has.
    fn autobind(&mut self,i:usize)->Result<(),i64> {
        let start=counter() as usize;
        for k in 0..=SOCKETS {
            let mut name=Name{len:6,..UNNAMED};
            for d in 0..5 { name.bytes[1+d]=b"0123456789abcdef"[(start+k)>>(4*(4-d))&15]; }
            if self.find_abstract(&name,i).is_some() { continue }
            let s=&mut unix().list[i];
            (s.name,s.bound)=(name,true);
            return Ok(())
        }
        Err(EADDRINUSE)
    }

    // The socket with an abstract name that socket i would find.
    fn find_abstract(&self,name:&Name,i:usize)->Option<usize> {
        let (kind,net)=(unix().list[i].kind,unix().list[i].net);
        unix().list.iter().position(|s|s.used && s.bound && s.kind==kind && s.net==net && s.name==*name)
    }

    // The socket a name leads the caller to. A waiting call looks again each
    // time it is tried, from its own working directory and root.
    fn unix_find(&mut self,c:&Call,name:&Name,from:usize)->Result<usize,i64> {
        let kind=unix().list[from].kind;
        if name.len==0 { return Err(EINVAL) }
        if name.abstract_() { return self.find_abstract(name,from).ok_or(ECONNREFUSED) }
        let caller=(c.t,self.fs_of(c.t,c.tid));
        let saved=core::mem::replace(&mut self.caller,caller);
        let mut out=[0u8;PATH];
        let found=self.resolve(c.t,AT_FDCWD as usize,&name.get()[..name.len-1],true,&mut out);
        self.caller=saved;
        let res=found?;
        if res.fs.proxy() || res.fs==Backend::Ipc { return Err(if res.fs==Backend::Host {ENOENT} else {ECONNREFUSED}) }
        let node=(res.fs,self.socket_node(c.t,&res,&out[..res.len],false)?);
        let i=unix().list.iter().position(|s|s.used && s.node==Some(node)).ok_or(ECONNREFUSED)?;
        if unix().list[i].kind==kind { Ok(i) } else { Err(EPROTOTYPE) }
    }

    // A call on socket i, description `file`. Err(BLOCK) means it must wait.
    pub(super) fn unix_fd(&mut self,c:&Call,file:usize,i:usize)->Reply {
        let [_,b,cc,d,e,g]=c.args;
        let token=c.token;
        let nonblock=self.files[file].flags&O_NONBLOCK!=0;
        let wait=|message:usize|!nonblock && message&MSG_DONTWAIT==0;
        let s=unix().list[i];
        match c.number {
            201=>{
                if s.kind==DATAGRAM { return Err(EOPNOTSUPP) }
                if s.phase==Phase::Connected || !s.bound { return Err(EINVAL) }
                let creds=self.creds(c.t);
                let s=&mut unix().list[i];
                s.phase=Phase::Listening;
                s.backlog=(b as u32 as usize).min(SOMAXCONN);
                s.creds=creds;
                unix().bump(i);
                self.ipc.changed=true; // Room for attempts that wait
                Ok(0)
            }
            202|242=>{
                if s.kind==DATAGRAM { return Err(EOPNOTSUPP) }
                let how=if c.number==242 {d} else {0};
                if s.phase!=Phase::Listening || how&!(O_NONBLOCK|O_CLOEXEC)!=0 { return Err(EINVAL) }
                let Some(child)=unix().ready(i) else {
                    return Err(if s.shut_rd {EINVAL} else if wait(0) {BLOCK} else {EAGAIN})
                };
                unix().list[child].peer_name.give(token,b,cc)?;
                let fd=self.install(c.t,encode(SOCKET,Some(child),None),2|how&O_NONBLOCK,how&O_CLOEXEC!=0,b"")?;
                unix().list[child].parent=None;
                unix().bump(i);
                self.ipc.changed=true;
                Ok(fd)
            }
            203=>self.unix_connect(c,i,wait(0)),
            204=>s.name.give(token,b,cc),
            205=>{
                if s.phase!=Phase::Connected { return Err(ENOTCONN) }
                let live=s.peer.filter(|_|s.kind==DATAGRAM).map(|p|unix().list[p].name);
                live.unwrap_or(s.peer_name).give(token,b,cc)
            }
            63|65|207|212=>{
                let (iovs,flags,header)=match c.number {
                    63|65=>(Iovs::of(c)?,0,0),
                    207=>(Iovs::one(b,cc),d,0),
                    _=>(Iovs::message(token,b)?.0,cc,b),
                };
                let from=if c.number==207 {(e,g)} else {(0,0)};
                self.unix_receive(c,i,&iovs,flags,from,header,wait(flags))
            }
            64|66|206|211=>{
                let (iovs,flags,name,control)=match c.number {
                    64|66=>(Iovs::of(c)?,0,(0,0),(0,0)),
                    206=>(Iovs::one(b,cc),d,(e,g),(0,0)),
                    _=>{
                        let (v,h)=Iovs::message(token,b)?;
                        (v,cc,(word(&h,0) as usize,word(&h,1) as usize),(word(&h,4) as usize,word(&h,5) as usize))
                    }
                };
                self.unix_send(c,i,&iovs,flags,name,control,wait(flags))
            }
            208=>self.unix_set(token,i,c.args),
            209=>self.unix_get(c,i,c.args),
            210=>{
                if b>2 { return Err(EINVAL) }
                let s=&mut unix().list[i];
                if b!=1 && !core::mem::replace(&mut s.shut_rd,true) {
                    if let Some(ch)=s.rx { self.ipc.channels[ch].readers-=1; self.touch(ch); }
                }
                if b!=0 && !core::mem::replace(&mut s.shut_wr,true) {
                    if let Some(ch)=s.tx { self.ipc.channels[ch].writers-=1; self.touch(ch); }
                }
                unix().bump(i);
                self.ipc.changed=true;
                Ok(0)
            }
            62|67..=70|223=>Err(ESPIPE),
            29=>match b {
                0x541b if s.phase==Phase::Listening=>Err(EINVAL),
                0x541b=>put(token,cc,&s.rx.map_or(0,|ch|self.ipc.queued(ch)).to_le_bytes()),
                0x5411=>put(token,cc,&s.tx.map_or(0,|ch|self.ipc.channels[ch].len).to_le_bytes()),
                0x5421=>self.set_nonblock(file,token,cc),
                _=>Err(ENOTTY),
            },
            50|61=>Err(ENOTDIR),
            _=>Err(EINVAL),
        }
    }

    fn unix_connect(&mut self,c:&Call,i:usize,wait:bool)->Reply {
        let name=Name::read(c.token,c.args[1],c.args[2])?;
        let s=unix().list[i];
        if s.kind==DATAGRAM {
            let peer=match name {
                None=>None,
                Some(name)=>{
                    if s.pass && !s.bound { self.autobind(i)?; }
                    let to=self.unix_find(c,&name,i)?;
                    if unix().list[to].peer.is_some_and(|p|p!=i) { return Err(EPERM) }
                    Some(to)
                }
            };
            let creds=peer.map_or([0;3],|p|unix().list[p].creds);
            let s=&mut unix().list[i];
            (s.peer,s.peer_creds,s.error)=(peer,creds,0);
            s.phase=if peer.is_some() {Phase::Connected} else {Phase::Open};
            unix().bump(i);
            self.ipc.changed=true;
            return Ok(0)
        }
        let name=name.ok_or(EINVAL)?;
        match s.phase { Phase::Connected=>return Err(EISCONN), Phase::Listening=>return Err(EINVAL), Phase::Open=>() }
        let l=self.unix_find(c,&name,i)?;
        let listener=unix().list[l];
        if listener.phase!=Phase::Listening || listener.shut_rd { return Err(ECONNREFUSED) }
        if unix().children(l).count()>listener.backlog { return Err(if wait {BLOCK} else {EAGAIN}) }
        if s.pass && !s.bound { self.autobind(i)?; }
        unix().list[i].creds=self.creds(c.t);
        let child=unix().add(Socket{parent:Some(l),name:listener.name,creds:listener.creds,kind:s.kind,pass:listener.pass,net:listener.net,..UNUSED})?;
        if let Err(e)=self.unix_join(i,child) {
            unix().list[child].used=false;
            return Err(e)
        }
        unix().bump(l);
        self.ipc.changed=true;
        Ok(0)
    }

    // Reads sendmsg's control data. The files are only looked up here.
    fn read_control(&self,c:&Call,address:usize,len:usize)->Result<Control,i64> {
        let mut control=Control::none();
        if len==0 { return Ok(control) }
        let mut raw=[0u8;4096];
        if len>raw.len() { return Err(-105) } // ENOBUFS
        if !c.token.read(address,&mut raw[..len]) { return Err(EFAULT) }
        let mut at=0;
        while at+16<=len {
            let size=word(&raw[at..],0) as usize;
            if size<16 || size>len-at { return Err(EINVAL) }
            let int=|k:usize|u32::from_le_bytes(raw[k..k+4].try_into().unwrap());
            let data=at+16;
            match (int(at+8),int(at+12)) {
                (1,1)=>for k in 0..(size-16)/4 {
                    if control.n==MOST_FILES { return Err(EINVAL) }
                    control.files[control.n]=self.tables[c.t].index(int(data+4*k) as usize)? as u16;
                    control.n+=1;
                },
                (1,2)=>{
                    if size!=28 { return Err(EINVAL) }
                    let mut creds=[0,1,2].map(|k|int(data+4*k));
                    creds[0]=self.pid_from(c.t,creds[0]);
                    let mine=self.tables[c.t].creds;
                    let own=|id:u32,a:u32,b:u32|id==a || id==b;
                    if mine.fs.0!=0 && !(creds[0] as usize==self.tables[c.t].group
                        && own(creds[1],mine.fs.0,mine.real.0) && own(creds[2],mine.fs.1,mine.real.1)) { return Err(EPERM) }
                    control.creds=Some(creds);
                }
                (1,_)=>return Err(EINVAL),
                _=>(),
            }
            at+=size.next_multiple_of(8);
        }
        Ok(control)
    }

    fn unix_send(&mut self,c:&Call,i:usize,iovs:&Iovs,flags:usize,(name,size):(usize,usize),(control,len):(usize,usize),wait:bool)->Reply {
        if flags&MSG_OOB!=0 { return Err(EOPNOTSUPP) }
        let begun=self.ipc.progress;
        let mut control=match self.read_control(c,control,len) {
            Ok(control)=>control,
            Err(_) if begun>0=>return Ok(begun as i64),
            Err(e)=>return Err(e),
        };
        if begun>0 { control.n=0; } // They went with the first bytes.
        let s=unix().list[i];
        let (to,channel)=if s.kind==DATAGRAM {
            let to=if name!=0 {
                let name=Name::read(c.token,name,size)?.ok_or(EINVAL)?;
                self.unix_find(c,&name,i)?
            } else {
                let e=core::mem::take(&mut unix().list[i].error);
                if e!=0 { return Err(e) }
                s.peer.ok_or(ENOTCONN)?
            };
            let other=unix().list[to];
            if other.peer.is_some_and(|p|p!=i) { return Err(EPERM) }
            if s.shut_wr || other.shut_rd { return Err(EPIPE) }
            if s.pass && !s.bound { self.autobind(i)?; }
            (Some(to),other.rx.unwrap())
        } else {
            if name!=0 && s.kind==STREAM { return Err(if s.phase==Phase::Connected {EISCONN} else {EOPNOTSUPP}) }
            let Some(tx)=s.tx else { return Err(ENOTCONN) };
            if s.error!=0 && begun==0 {
                unix().list[i].error=0;
                return Err(s.error)
            }
            if s.shut_wr { return Err(EPIPE) }
            (s.peer,tx)
        };
        if control.creds.is_none() && (s.pass || to.is_some_and(|p|unix().list[p].pass)) { control.creds=Some(self.creds(c.t)); }
        if !control.empty() && !unix().notes.iter().any(|n|n.on==Holder::Free) { return Err(ETOOMANYREFS) }
        let name=unix().list[i].name;
        // A connected socket's peer has its name already.
        let name=if s.kind==DATAGRAM {name.get()} else {&[]};
        self.send_all(c.token,channel,iovs,wait,name,&mut control)
    }

    // Notes what came with the bytes that channel c gained from `at` on.
    // The files go with them only once.
    pub(super) fn attach(&mut self,c:usize,at:u64,control:&mut Control) {
        let ch=&self.ipc.channels[c];
        let end=ch.taken+ch.len as u64;
        if control.empty() || at==end { return }
        let table=unix();
        if control.n==0 {
            // More from the same sender.
            if let Some(n)=table.notes.iter_mut().find(|n|n.on==Holder::Channel(c) && n.end==at && n.control.n==0 && n.control.creds==control.creds) {
                n.end=end;
                return
            }
        }
        // send_all may come here twice for one call, once the files are gone.
        let Some(note)=table.notes.iter_mut().find(|n|n.on==Holder::Free) else { return };
        for &f in control.files[..control.n].iter().filter(|&&f|f>2) { self.files[f as usize].refs+=1; }
        table.inflight+=control.n;
        (note.on,note.at,note.end)=(Holder::Channel(c),at,end);
        self.ipc.channels[c].notes+=1;
        (note.control.creds,note.control.n)=(control.creds,control.n);
        note.control.files[..control.n].copy_from_slice(&control.files[..control.n]);
        control.n=0;
    }

    // Takes the files off note k: the caller has their references now.
    fn detach(&mut self,k:usize)->Control {
        let table=unix();
        let note=&mut table.notes[k];
        let taken=Control{creds:note.control.creds,n:note.control.n,files:note.control.files};
        table.inflight-=note.control.n;
        note.control.n=0;
        taken
    }

    // Channel c's bytes are gone, and with them what came beside them.
    pub(super) fn drop_notes(&mut self,c:usize) {
        if core::mem::take(&mut self.ipc.channels[c].notes)==0 { return }
        for n in unix().notes.iter_mut().filter(|n|n.on==Holder::Channel(c)) { n.on=Holder::Dead; }
        self.reap_notes();
    }

    // A description released here may be a socket with notes of its own, so
    // only the outermost call goes through them.
    fn reap_notes(&mut self) {
        if core::mem::replace(&mut unix().busy,true) { return }
        while let Some(k)=unix().notes.iter().position(|n|n.on==Holder::Dead) {
            let control=self.detach(k);
            unix().notes[k].on=Holder::Free;
            for &f in &control.files[..control.n] { let _=self.drop_file(f as usize); }
        }
        unix().busy=false;
    }

    // Sockets can be in messages that only they themselves could receive.
    // Once description i, left with no descriptor, may be such a one, finds
    // what is still reachable and drops the messages of the rest.
    pub(super) fn collect_sockets(&mut self,i:usize) {
        if unix().inflight==0 || unix().busy || self.files[i].backend!=Backend::Ipc || decode(self.files[i].ino).0!=SOCKET { return }
        // Too large for the stack, and the server does one thing at a time.
        static mut MARKS:([u16;DESCRIPTIONS],[bool;DESCRIPTIONS],[u16;DESCRIPTIONS])=([0;DESCRIPTIONS],[false;DESCRIPTIONS],[0;DESCRIPTIONS]);
        let (sent,live,list)=unsafe { &mut *(&raw mut MARKS) };
        sent.fill(0);
        live.fill(false);
        for n in unix().notes.iter() { for &f in &n.control.files[..n.control.n] { sent[f as usize]+=1; } }
        if (sent[i] as usize)<self.files[i].refs { return }
        let socket=|f:&Description|decode(f.ino).1.filter(|_|f.refs>0 && f.backend==Backend::Ipc && decode(f.ino).0==SOCKET);
        let mut n=0;
        for k in 3..DESCRIPTIONS {
            if self.files[k].refs>sent[k] as usize { live[k]=true; list[n]=k as u16; n+=1; }
        }
        while n>0 {
            n-=1;
            let Some(s)=socket(&self.files[list[n] as usize]) else { continue };
            for note in unix().notes.iter() {
                let Holder::Channel(c)=note.on else { continue };
                let reader=|s:&Socket|s.rx==Some(c);
                if !reader(&unix().list[s]) && !unix().children(s).any(|k|reader(&unix().list[k])) { continue }
                for &f in &note.control.files[..note.control.n] {
                    if !core::mem::replace(&mut live[f as usize],true) { list[n]=f; n+=1; }
                }
            }
        }
        for k in 3..DESCRIPTIONS {
            if live[k] { continue }
            let Some(s)=socket(&self.files[k]) else { continue };
            for o in (0..SOCKETS).filter(|&o|o==s || unix().list[o].used && unix().list[o].parent==Some(s)) {
                let Some(c)=unix().list[o].rx else { continue };
                for note in unix().notes.iter_mut().filter(|n|n.on==Holder::Channel(c)) { note.on=Holder::Dead; }
                self.ipc.channels[c].notes=0;
            }
        }
        self.reap_notes();
    }

    fn unix_receive(&mut self,c:&Call,i:usize,iovs:&Iovs,flags:usize,(from,length):(usize,usize),header:usize,wait:bool)->Reply {
        if flags&MSG_OOB!=0 { return Err(EOPNOTSUPP) }
        let token=c.token;
        let s=unix().list[i];
        let Some(ch)=s.rx else { return Err(if s.kind==STREAM {EINVAL} else {ENOTCONN}) };
        let (message,peek)=(s.kind!=STREAM,flags&MSG_PEEK!=0);
        let mut done=self.ipc.progress;
        if !message && iovs.total==0 { return Ok(0) }
        let mut name=s.peer_name;
        let mut control=Control::none();
        let mut size;
        loop {
            let held=self.ipc.channels[ch];
            if held.len==0 {
                size=done;
                let ended=held.writers==0 || s.shut_rd;
                let e=if s.kind==DATAGRAM {0} else {unix().list[i].error};
                if done==0 && e!=0 {
                    unix().list[i].error=0;
                    return Err(e)
                }
                if ended { name=UNNAMED; break }
                if !wait { if done>0 { break } return Err(EAGAIN) }
                self.ipc.progress=done;
                return Err(BLOCK)
            }
            if message { name=UNNAMED; name.len=self.ipc.sender(ch,&mut name.bytes); }
            // Bytes from different senders stay apart when the reader asks
            // who they are, and nothing after some files comes with them.
            let mut note=if held.notes>0 { unix().first(ch,held.taken,!s.pass) } else { None };
            let mut most=usize::MAX;
            if let Some(k)=note {
                let n=&unix().notes[k];
                if s.pass && n.at>held.taken { most=(n.at-held.taken) as usize; note=None; }
                else { most=(n.end-held.taken) as usize; }
            }
            let (n,whole)=self.receive(token,ch,iovs,done,most,peek)?;
            done+=n;
            size=if message {whole} else {done};
            // Where this read got to.
            let reached=held.taken+if message {1} else {n as u64};
            if let Some(k)=note.filter(|&k|unix().notes[k].at<reached) {
                if peek {
                    let n=&unix().notes[k].control;
                    control=Control{creds:n.creds,n:n.n,files:n.files};
                    for &f in control.files[..control.n].iter().filter(|&&f|f>2) { self.files[f as usize].refs+=1; }
                } else { control=self.detach(k); }
            }
            if held.notes>0 {
                let channel=&mut self.ipc.channels[ch];
                for n in unix().notes.iter_mut().filter(|n|n.on==Holder::Channel(ch) && n.end<=channel.taken) {
                    n.on=Holder::Free;
                    channel.notes-=1;
                }
            }
            if message || peek || flags&MSG_WAITALL==0 || done==iovs.total || control.n>0 || s.pass { break }
        }
        let delivered=self.unix_deliver(c,i,&name,&mut control,flags,(from,length),header,message && size>done);
        // Whatever found no place in the caller is closed.
        for &f in &control.files[..control.n] { let _=self.drop_file(f as usize); }
        delivered?;
        Ok(if message && flags&MSG_TRUNC!=0 {size} else {done} as i64)
    }

    // Writes what goes with received bytes: the sender's name, its
    // credentials if asked for, and descriptors for the files. Leaves in
    // `control` the files that did not fit.
    fn unix_deliver(&mut self,c:&Call,i:usize,name:&Name,control:&mut Control,flags:usize,(from,length):(usize,usize),header:usize,cut:bool)->Reply {
        let token=c.token;
        if from!=0 {
            // Linux gives an unnamed sender no address at all.
            if name.len>0 { name.give(token,from,length)?; } else { put(token,length,&0u32.to_le_bytes())?; }
        }
        if header==0 { return Ok(0) }
        let mut h=[0u8;56];
        if !token.read(header,&mut h) { return Err(EFAULT) }
        if word(&h,0)!=0 {
            let n=if name.len>0 { name.write(token,word(&h,0) as usize,word(&h,1) as u32 as usize)? } else {0};
            put(token,header+8,&n.to_le_bytes())?;
        }
        let (address,room)=(word(&h,4) as usize,if word(&h,4)==0 {0} else {word(&h,5) as usize});
        let mut out=if cut {MSG_TRUNC as u32} else {0}|(flags&MSG_CMSG_CLOEXEC) as u32;
        let mut used=0;
        let start=|size:usize,kind:u32|{
            let mut raw=[0u8;32];
            raw[..8].copy_from_slice(&size.to_le_bytes());
            raw[8]=1; // SOL_SOCKET
            raw[12..16].copy_from_slice(&kind.to_le_bytes());
            raw
        };
        if unix().list[i].pass {
            if room<16 { out|=MSG_CTRUNC; } else {
                let size=room.min(28);
                if size<28 { out|=MSG_CTRUNC; }
                let mut raw=start(size,2);
                let mut creds=control.creds.unwrap_or(NOBODY);
                creds[0]=self.pid_for(c.t,creds[0]);
                raw[16..28].copy_from_slice(creds.map(u32::to_le_bytes).as_flattened());
                put(token,address,&raw[..size])?;
                used=room.min(32);
            }
        }
        if control.n>0 {
            let space=(room-used).saturating_sub(16)/4;
            let (n,mut k)=(control.n,0);
            let cloexec=if flags&MSG_CMSG_CLOEXEC!=0 {CLOEXEC} else {0};
            while k<n.min(space) {
                // An unbound receiver cannot import internet via SCM_RIGHTS.
                if !self.may_receive(c.t,control.files[k] as usize) {break}
                let Ok(fd)=self.tables[c.t].free(0) else { break };
                if let Err(e)=put(token,address+used+16+4*k,&(fd as u32).to_le_bytes()) {
                    control.files.copy_within(k..n,0);
                    control.n=n-k;
                    return Err(e)
                }
                self.tables[c.t].slots[fd]=control.files[k]|cloexec;
                self.publish_route(c.t,fd,true);
                k+=1;
            }
            control.files.copy_within(k..n,0);
            control.n=n-k;
            if k<n { out|=MSG_CTRUNC; }
            if k>0 {
                let size=16+4*k;
                put(token,address+used,&start(size,1)[..16])?;
                used=room.min(used+size.next_multiple_of(8));
            }
        }
        put(token,header+40,&used.to_le_bytes())?;
        put(token,header+48,&out.to_le_bytes())
    }

    fn unix_set(&mut self,token:Token,i:usize,args:[usize;6])->Reply {
        let [_,level,name,value,size,_]=args;
        if level!=1 { return Err(EOPNOTSUPP) }
        let mut raw=[0u8;16];
        if (size as i32)<4 { return Err(EINVAL) }
        let n=size.min(16);
        if !token.read(value,&mut raw[..n]) { return Err(EFAULT) }
        let s=&mut unix().list[i];
        match name {
            16=>s.pass=raw[..4]!=[0;4],
            20|21|66|67=>{
                if n<16 { return Err(EINVAL) }
                let (seconds,us)=(word(&raw,0),word(&raw,1));
                if !(0..1_000_000).contains(&us) { return Err(-33) } // EDOM
                s.timeouts[if matches!(name,20|66) {0} else {1}]=if seconds<0 {0} else {seconds.saturating_mul(1_000_000).saturating_add(us)};
            }
            // Reuse, sizes, priorities and the like, which change nothing.
            1|2|5..=13|15|18|29|32|33|35|36|46|63|64=>(),
            _=>return Err(ENOPROTOOPT),
        }
        Ok(0)
    }

    fn unix_get(&mut self,c:&Call,i:usize,args:[usize;6])->Reply {
        let token=c.token;
        let [_,level,name,value,size,_]=args;
        if level!=1 { return Err(EOPNOTSUPP) }
        let mut raw=[0u8;4];
        if !token.read(size,&mut raw) { return Err(EFAULT) }
        let room=i32::from_le_bytes(raw);
        if room<0 { return Err(EINVAL) }
        let s=&mut unix().list[i];
        let mut out=[0u8;16];
        let mut n=4;
        let v:i32=match name {
            3=>s.kind as i32,
            4=>-core::mem::take(&mut s.error) as i32,
            7|8=>CAPACITY as i32,
            13=>{ n=8; 0 }
            16=>s.pass as i32,
            17=>{
                n=12;
                // Nobody in particular, before there is a peer.
                let mut creds=if s.phase==Phase::Connected {s.peer_creds} else {[0,!0,!0]};
                creds[0]=self.pid_for(c.t,creds[0]);
                out[..12].copy_from_slice(creds.map(u32::to_le_bytes).as_flattened());
                creds[0] as i32
            }
            20|21|66|67=>{
                n=16;
                let us=s.timeouts[if matches!(name,20|66) {0} else {1}];
                out[8..].copy_from_slice(&(us%1_000_000).to_le_bytes());
                out[..8].copy_from_slice(&(us/1_000_000).to_le_bytes());
                i32::from_le_bytes(out[..4].try_into().unwrap())
            }
            30=>(s.phase==Phase::Listening) as i32,
            39=>1,
            77=>{
                if room<4 { return Err(EINVAL) }
                if s.phase!=Phase::Connected || s.peer_creds[0]==0 { return Err(ENODATA) }
                let gid=s.peer_creds[0] as usize;
                self.pidfd_for(c.t,gid)? as i32
            }
            1|2|5|6|9|10|12|15|29|35|36|38|46=>0,
            _=>return Err(ENOPROTOOPT),
        };
        out[..4].copy_from_slice(&v.to_le_bytes());
        let n=n.min(room as usize);
        if n>0 { put(token,value,&out[..n])?; }
        put(token,size,&(n as u32).to_le_bytes())
    }
}
