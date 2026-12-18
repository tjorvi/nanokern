// Network namespaces, and the netlink sockets that describe them. A
// namespace is a number that sockets carry, zero for the first: inet.rs and
// unix.rs only let sockets with the same one meet. The dispatcher makes up
// the numbers and has the interfaces, addresses and routes. What the VFS
// needs of those is in topology.rs.
//
// A netlink socket, of the route or the netfilter kind, is a channel of
// messages. What a program sends goes to the dispatcher, which puts its
// answers in the channel before the call returns, so receiving and waiting
// need nothing more.

use super::*;
use super::ipc::*;
use super::synthetic::PAYLOAD;
use crate::limits::processes::THREADS;
use crate::limits::net::{ANSWERS, NETFILTER_BYTES};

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
const NETFILTER: usize = 12;

// Answers that wait for room in a channel, each after its length.
#[derive(Clone,Copy)]
struct Waiting { channel:usize, page:u32, pages:u32, at:usize, len:usize }
static mut WAITING: [Option<Waiting>;ANSWERS] = [None;ANSWERS];
fn waiting()->&'static mut [Option<Waiting>;ANSWERS] { unsafe { &mut *(&raw mut WAITING) } }

pub(super) struct Networks {
    // Threads in another namespace than their process: thread, process and
    // namespace. The rest are where their descriptor table says.
    threads:[[u32;3];THREADS], n:usize,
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

    // Whether a process, a socket or a descriptor or mount of it is left.
    pub(super) fn net_used(&self,net:u32)->bool {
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
        if protocol!=0 && protocol!=NETFILTER { return Err(EPROTONOSUPPORT) }
        let net=self.net_of(t,r.tid);
        let c=self.channel(true)?;
        let ch=&mut self.ipc.channels[c];
        (ch.readers,ch.writers,ch.ends)=(1,1,1);
        let made=self.install(t,encode(NETLINK,Some(c),(protocol==NETFILTER).then_some(c)),2|kind&O_NONBLOCK,kind&O_CLOEXEC!=0,b"");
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
        self.drop_waiting(c);
        let ch=&mut self.ipc.channels[c];
        (ch.readers,ch.writers,ch.ends)=(0,0,0);
        self.touch(c);
    }

    // A port is the process's number, or one nobody has if that is taken.
    fn netlink_bind(&mut self,t:usize,i:usize,port:u32)->Reply {
        let net=self.files[i].cursor>>32;
        let netfilter=decode(self.files[i].ino).2.is_some();
        let taken=|port:u32|self.files.iter().any(|f|f.refs>0 && f.backend==Backend::Ipc
            && decode(f.ino).0==NETLINK && decode(f.ino).2.is_some()==netfilter && f.cursor==net<<32|port as usize);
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
        let netfilter=decode(self.files[i].ino).2.is_some();
        if iovs.total>if netfilter {NETFILTER_BYTES} else {PAYLOAD-BEFORE} { return Err(EMSGSIZE) }
        if self.files[i].cursor as u32==0 { self.netlink_bind(t,i,0)?; }
        let s=self.slot(r.tid,r.group).ok_or(EAGAIN)?;
        // A long message goes by pages, which the dispatcher asks for next.
        let long=if iovs.total>PAYLOAD-BEFORE {iovs.total} else {0};
        let out=area(slot_base(s)+PATH,BEFORE+iovs.total-long);
        if long>0 {
            self.release_bulk(s);
            let need=long.div_ceil(PAGE_SIZE) as u32;
            let (first,count)=self.take(need).ok_or(ENOBUFS)?;
            self.scratch[s]=hostfs::Scratch{first,count,node:0,backend:0};
            if count<need { self.release_bulk(s); return Err(ENOBUFS) }
            if let Err(e)=iovs.gather(r.token,0,cache_bytes(first,long)) { self.release_bulk(s); return Err(e) }
        } else { iovs.gather(r.token,0,&mut out[BEFORE..])?; }
        out[..8].copy_from_slice(&self.files[i].cursor.to_le_bytes());
        out[8..12].copy_from_slice(&if netfilter {NETFILTER as u32} else {0}.to_le_bytes());
        out[12..BEFORE].copy_from_slice(&(long as u32).to_le_bytes());
        self.synthetic_send(r,i,out.len(),b"/netlink")
    }

    // The long message a slot has, which only goes once.
    pub(super) fn netlink_rest(&mut self,token:Token,s:usize,address:usize,len:usize)->Reply {
        let pages=self.scratch[s];
        if len>pages.count as usize*PAGE_SIZE { return Err(EINVAL) }
        let done=copy_out(token,address,cache_bytes(pages.first,len));
        self.release_bulk(s);
        done.map(|_|len as i64)
    }

    // Hands on an ioctl about interfaces, with the socket's namespace.
    pub(super) fn interface_ioctl(&mut self,r:&Request,i:usize,net:u32)->Result<Step,i64> {
        let s=self.slot(r.tid,r.group).ok_or(EAGAIN)?;
        area(slot_base(s)+PATH,4).copy_from_slice(&net.to_le_bytes());
        self.synthetic_send(r,i,4,b"/netlink")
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

    // Answers the channel has no room for, each after its length.
    pub(super) fn netlink_answers(&mut self,token:Token,i:usize,address:usize,len:usize)->Reply {
        let (kind,c,_)=decode(self.files[i].ino);
        let Some(channel)=c.filter(|_|kind==NETLINK && self.files[i].backend==Backend::Ipc) else { return Err(EINVAL) };
        if waiting().iter().flatten().any(|w|w.channel==channel) { return Err(ENOBUFS) }
        let k=waiting().iter().position(Option::is_none).ok_or(ENOBUFS)?;
        let need=len.div_ceil(PAGE_SIZE) as u32;
        let (page,pages)=self.take(need).ok_or(ENOBUFS)?;
        waiting()[k]=Some(Waiting{channel,page,pages,at:0,len});
        if pages<need { self.drop_waiting(channel); return Err(ENOBUFS) }
        if let Err(e)=copy(token,address,cache_bytes(page,len),false) { self.drop_waiting(channel); return Err(e) }
        self.netlink_refill(channel);
        Ok(0)
    }

    fn netlink_refill(&mut self,c:usize) {
        let Some(k)=waiting().iter().position(|w|w.is_some_and(|w|w.channel==c)) else { return };
        let mut w=waiting()[k].unwrap();
        let all=cache_bytes(w.page,w.len);
        while let Some(head)=all.get(w.at..w.at+4) {
            let n=u32::from_le_bytes(head.try_into().unwrap()) as usize;
            let Some(one)=all.get(w.at+4..(w.at+4).saturating_add(n)) else { w.at=w.len; break };
            if !self.push(c,one) { break }
            w.at+=4+n;
        }
        waiting()[k]=Some(w);
        if w.at>=w.len { self.drop_waiting(c); }
    }

    fn drop_waiting(&mut self,c:usize) {
        for w in waiting().iter_mut().filter(|w|w.is_some_and(|w|w.channel==c)) {
            let w=w.take().unwrap();
            for page in w.page..w.page+w.pages { self.mark(page as usize,false); }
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
                if flags&MSG_PEEK==0 { self.netlink_refill(ch); }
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
