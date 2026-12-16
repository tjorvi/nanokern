// Network namespaces, and the netlink sockets that describe them. A
// namespace is a number that sockets carry, zero for the first: inet.rs and
// unix.rs only let sockets with the same one meet. The dispatcher makes up
// the numbers and has the interfaces, addresses and routes. All the VFS
// knows of those is where the loopback is up.
//
// A netlink socket is a channel of messages. What a program sends goes to
// the dispatcher, which puts its answers in the channel before the call
// returns, so receiving and waiting need nothing more.

use super::*;
use super::ipc::*;
use super::synthetic::PAYLOAD;
use crate::limits::net::LOOPBACKS;
use crate::limits::processes::THREADS;

const EINVAL: i64 = -22;
const EPROTONOSUPPORT: i64 = -93;
const ESOCKTNOSUPPORT: i64 = -94;
const ENOPROTOOPT: i64 = -92;
const ENOBUFS: i64 = -105;
const EMSGSIZE: i64 = -90;
const ESPIPE: i64 = -29;
const MSG_PEEK: usize = 2;
const MSG_TRUNC: usize = 0x20;
const MSG_DONTWAIT: usize = 0x40;
// A namespace that clone made is this plus the child's PID. The dispatcher
// names it alike.
pub(super) const NETS_OF: u32 = 0xd000_0000;
const O_NONBLOCK: usize = 0o4000;
const O_CLOEXEC: usize = 0o2000000;
const ADDRESS: usize = 12; // sockaddr_nl
const BEFORE: usize = 16;  // What the dispatcher is told before the message

pub(super) struct Networks {
    // Threads in another namespace than their process: thread, process and
    // namespace. The rest are where their descriptor table says.
    threads:[[u32;3];THREADS], n:usize,
    up:[u32;LOOPBACKS], // Namespaces but the first whose loopback is up
}

// The port in an address. Only the kernel's, zero, answers here.
fn netlink_port(token:Token,address:usize,size:usize)->Result<u32,i64> {
    let mut raw=[0u8;ADDRESS];
    if size<ADDRESS { return Err(EINVAL) }
    if !token.read(address,&mut raw) { return Err(EFAULT) }
    if raw[..2]!=[16,0] { return Err(EINVAL) }
    Ok(u32::from_le_bytes(raw[4..8].try_into().unwrap()))
}

impl Vfs {
    pub(super) fn net_of(&self,t:usize,tid:usize)->u32 {
        self.nets.threads[..self.nets.n].iter().find(|x|x[0]==tid as u32).map_or(self.tables[t].net,|x|x[2])
    }

    // Threads of a process, or the one, go back to where their process is.
    pub(super) fn forget_nets(&mut self,group:usize,tid:Option<usize>) {
        let mut k=0;
        while k<self.nets.n {
            let x=self.nets.threads[k];
            if x[1]==group as u32 && tid.is_none_or(|tid|x[0]==tid as u32) {
                self.nets.n-=1;
                self.nets.threads[k]=self.nets.threads[self.nets.n];
            } else { k+=1; }
        }
    }

    // A thread moves, and its process with it if it has no others.
    pub(super) fn set_net(&mut self,t:usize,tid:usize,net:u32,alone:bool)->Reply {
        self.forget_nets(self.tables[t].group,Some(tid));
        if alone { self.tables[t].net=net; }
        else {
            if self.nets.n==THREADS { return Err(EAGAIN) }
            self.nets.threads[self.nets.n]=[tid as u32,self.tables[t].group as u32,net];
            self.nets.n+=1;
        }
        Ok(0)
    }

    pub(super) fn net_up(&self,net:u32)->bool { net==0 || self.nets.up.contains(&net) }

    pub(super) fn set_net_up(&mut self,net:u32,up:bool)->Reply {
        if net==0 || self.net_up(net)==up { return Ok(0) }
        if !up {
            for x in &mut self.nets.up { if *x==net { *x=0; } }
            return Ok(0)
        }
        if !self.nets.up.contains(&0) {
            // Nobody says when a namespace is gone.
            for k in 0..LOOPBACKS { if !self.net_used(self.nets.up[k]) { self.nets.up[k]=0; } }
        }
        let k=self.nets.up.iter().position(|&x|x==0).ok_or(ENOBUFS)?;
        self.nets.up[k]=net;
        Ok(0)
    }

    // Whether a process, a socket or a descriptor or mount of it is left.
    fn net_used(&self,net:u32)->bool {
        self.tables.iter().any(|t|t.group!=0 && t.net==net)
            || self.nets.threads[..self.nets.n].iter().any(|x|x[2]==net)
            || inet::net_used(net) || unix::net_used(net)
            || self.files.iter().any(|f|f.refs>0 && f.backend==Backend::Ipc && decode(f.ino).0==NETLINK && f.cursor>>32==net as usize)
            || synthetic::named(|name|name.strip_prefix(b"/proc/.ns/net/")
                .is_some_and(|n|n.iter().fold(0u64,|v,&d|v.wrapping_mul(10).wrapping_add(d.wrapping_sub(b'0') as u64))==net as u64))
    }

    // The description keeps the port in the low half of its cursor and the
    // namespace in the high half.
    pub(super) fn netlink_socket(&mut self,t:usize,r:&Request)->Reply {
        let [_,kind,protocol,..]=r.args;
        if kind&!(0xf|O_NONBLOCK|O_CLOEXEC)!=0 { return Err(EINVAL) }
        if !matches!(kind&0xf,2|3) { return Err(ESOCKTNOSUPPORT) }
        if protocol!=0 { return Err(EPROTONOSUPPORT) } // NETLINK_ROUTE
        let net=self.net_of(t,r.tid);
        let c=self.channel(true)?;
        let ch=&mut self.ipc.channels[c];
        (ch.readers,ch.writers,ch.ends)=(1,1,1);
        let made=self.install(t,encode(NETLINK,Some(c),None),2|kind&O_NONBLOCK,kind&O_CLOEXEC!=0,b"");
        match made {
            Ok(fd)=>{
                let i=self.tables[t].index(fd as usize)?;
                self.files[i].cursor=(net as usize)<<32;
            }
            Err(_)=>self.netlink_release(c),
        }
        made
    }

    pub(super) fn netlink_release(&mut self,c:usize) {
        let ch=&mut self.ipc.channels[c];
        (ch.readers,ch.writers,ch.ends)=(0,0,0);
        self.touch(c);
    }

    // A port is the process's number, or one nobody has if that is taken.
    fn netlink_bind(&mut self,t:usize,i:usize,port:u32)->Reply {
        let net=self.files[i].cursor>>32;
        let taken=|port:u32|self.files.iter().any(|f|f.refs>0 && f.backend==Backend::Ipc
            && decode(f.ino).0==NETLINK && f.cursor==net<<32|port as usize);
        let port=if port!=0 {
            if taken(port) { return Err(EADDRINUSE) }
            port
        } else {
            let own=self.pid_for(t,self.tables[t].group as u32);
            if own!=0 && !taken(own) { own } else { (0..=u32::MAX-4096).rev().find(|&p|!taken(p)).ok_or(EADDRINUSE)? }
        };
        self.files[i].cursor=net<<32|port as usize;
        Ok(0)
    }

    // Hands a message to the dispatcher.
    pub(super) fn netlink_send(&mut self,t:usize,r:&Request,i:usize)->Result<Step,i64> {
        let call=self.plain_call(t,r);
        let (iovs,name,size)=match r.number {
            64|66=>(Iovs::of(&call)?,0,0),
            206=>(Iovs::one(r.args[1],r.args[2]),r.args[4],r.args[5] as u32 as usize),
            _=>{
                let (iovs,h)=Iovs::message(r.token,r.args[1])?;
                (iovs,word(&h,0) as usize,word(&h,1) as u32 as usize)
            }
        };
        if name!=0 && netlink_port(r.token,name,size)?!=0 { return Err(ECONNREFUSED) }
        if iovs.total>PAYLOAD-BEFORE { return Err(EMSGSIZE) }
        if self.files[i].cursor as u32==0 { self.netlink_bind(t,i,0)?; }
        let s=self.slot(r.tid,r.group).ok_or(EAGAIN)?;
        let out=area(slot_base(s)+PATH,BEFORE+iovs.total);
        iovs.gather(r.token,0,&mut out[BEFORE..])?;
        out[..8].copy_from_slice(&self.files[i].cursor.to_le_bytes());
        out[8..BEFORE].fill(0);
        self.synthetic_send(r,i,BEFORE+iovs.total,b"/netlink")
    }

    // One of the dispatcher's answers.
    pub(super) fn netlink_answer(&mut self,token:Token,i:usize,address:usize,len:usize)->Reply {
        let (kind,c,_)=decode(self.files[i].ino);
        let Some(c)=c.filter(|_|kind==NETLINK && self.files[i].backend==Backend::Ipc) else { return Err(EINVAL) };
        match self.send(token,c,&Iovs::one(address,len),0,&[]) {
            Err(BLOCK)=>Err(ENOBUFS),
            other=>other.map(|n|n as i64),
        }
    }

    pub(super) fn netlink_ready(&self,c:usize)->u32 {
        OUT|WRNORM|if self.ipc.channels[c].len>0 {IN|RDNORM} else {0}
    }

    pub(super) fn netlink_fd(&mut self,c:&Call,i:usize,ch:usize)->Reply {
        let [_,b,cc,d,e,g]=c.args;
        let token=c.token;
        let f=self.files[i];
        let address=|port:u32|{
            let mut raw=[0u8;ADDRESS];
            raw[0]=16;
            raw[4..8].copy_from_slice(&port.to_le_bytes());
            raw
        };
        let give=|port:u32,at:usize,length:usize|{
            let mut raw=[0u8;4];
            if !token.read(length,&mut raw) { return Err(EFAULT) }
            let room=i32::from_le_bytes(raw);
            if room<0 { return Err(EINVAL) }
            put(token,at,&address(port)[..ADDRESS.min(room as usize)])?;
            put(token,length,&(ADDRESS as u32).to_le_bytes())
        };
        match c.number {
            200|203=>{
                let (port,own)=(netlink_port(token,b,cc)?,f.cursor as u32);
                if c.number==203 { return if port!=0 { Err(ECONNREFUSED) } else if own==0 { self.netlink_bind(c.t,i,0) } else { Ok(0) } }
                if own!=0 { return if port==0 || port==own { Ok(0) } else { Err(EINVAL) } }
                self.netlink_bind(c.t,i,port)
            }
            204=>give(f.cursor as u32,b,cc),
            205=>give(0,b,cc),
            63|65|207|212=>{
                let (iovs,flags)=match c.number {
                    63|65=>(Iovs::of(c)?,0),
                    207=>(Iovs::one(b,cc),d),
                    _=>(Iovs::message(token,b)?.0,cc),
                };
                if self.ipc.channels[ch].len==0 {
                    return Err(if f.flags&O_NONBLOCK==0 && flags&MSG_DONTWAIT==0 {BLOCK} else {EAGAIN})
                }
                let (n,size)=self.receive(token,ch,&iovs,0,usize::MAX,flags&MSG_PEEK!=0)?;
                if c.number==207 && e!=0 { give(0,e,g)?; }
                if c.number==212 {
                    let mut raw=[0u8;16];
                    if !token.read(b,&mut raw) { return Err(EFAULT) }
                    let (name,room)=(word(&raw,0) as usize,word(&raw,1) as u32 as usize);
                    if name!=0 {
                        put(token,name,&address(0)[..ADDRESS.min(room)])?;
                        put(token,b+8,&(ADDRESS as u32).to_le_bytes())?;
                    }
                    put(token,b+40,&0u64.to_le_bytes())?; // msg_controllen
                    put(token,b+48,&if size>n {MSG_TRUNC as u32} else {0}.to_le_bytes())?;
                }
                Ok(if flags&MSG_TRUNC!=0 {size} else {n} as i64)
            }
            // Sizes, groups and what answers carry. Nothing changes here by
            // itself, so there is never news for a group.
            208=>if matches!(b,1|270) { Ok(0) } else { Err(ENOPROTOOPT) },
            209=>{
                let v:u32=match (b,cc) { (1,3)=>3, (1,39)=>16, (1,7|8)=>65536, (1,4|38)=>0, _=>return Err(ENOPROTOOPT) };
                let mut raw=[0u8;4];
                if !token.read(e,&mut raw) { return Err(EFAULT) }
                let n=(u32::from_le_bytes(raw) as usize).min(4);
                put(token,d,&v.to_le_bytes()[..n])?;
                put(token,e,&(n as u32).to_le_bytes())
            }
            210|201|202|242|269=>Err(EOPNOTSUPP),
            29=>match b {
                0x541b=>put(token,cc,&self.ipc.queued(ch).to_le_bytes()),
                0x5421=>self.set_nonblock(i,token,cc),
                _=>Err(-25),
            },
            62|67..=70|223=>Err(ESPIPE),
            50|61=>Err(ENOTDIR),
            _=>Err(EINVAL),
        }
    }
}
