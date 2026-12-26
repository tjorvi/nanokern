// AF_INET and AF_INET6 stream and datagram sockets without the host
// service: Linux's side of them, over the stack in net.rs. A socket here is
// a description of kind INET naming a record in a fixed table, and calls
// that must wait do so in ipc.rs's list with the pipes and pseudoterminals.
// Nothing leaves the guest so far, so every peer is in this table too. The
// stack knows nothing of network namespaces: everything that looks for a
// socket here goes by its namespace first, packets on the link are marked
// with the one they come from, and topology.rs says where they arrive.
// nftables rules are the dispatcher's. While there are any, a connection or
// the first datagram between two addresses waits for its word (inet_ask),
// and what that changes of the addresses is a flow here, which every packet
// between them then goes by.
//
// A call that touches a socket marks it, and pump drives the marked ones and
// whatever their packets reach.
//
// smoltcp's sockets are single connections. A listener is a record with no
// socket of its own: each attempt to connect to it makes a child record,
// which accept gives a descriptor. A connection whose descriptor is closed
// stays as an orphan until the rest of its bytes are through.

use super::*;
use super::ipc::*;
use super::net::{self, BUFFER, SOCKETS, Stack};
use super::topology::{self, loopback};
use crate::limits::net::FLOWS;
use smoltcp::socket::tcp::State as Tcp;
use smoltcp::wire::{IpAddress, IpEndpoint, IpListenEndpoint};

const EPIPE: i64 = -32;
const EINVAL: i64 = -22;
const ENODEV: i64 = -19;
const ESPIPE: i64 = -29;
const EDESTADDRREQ: i64 = -89;
const EMSGSIZE: i64 = -90;
const ENOPROTOOPT: i64 = -92;
const EPROTONOSUPPORT: i64 = -93;
const ESOCKTNOSUPPORT: i64 = -94;
const EAFNOSUPPORT: i64 = -97;
const EADDRNOTAVAIL: i64 = -99;
const ENETUNREACH: i64 = -101;
const ECONNRESET: i64 = -104;
const ENOBUFS: i64 = -105;
const EISCONN: i64 = -106;
const ENOTCONN: i64 = -107;
const ETIMEDOUT: i64 = -110;
const EHOSTUNREACH: i64 = -113;
const EALREADY: i64 = -114;
const EINPROGRESS: i64 = -115;

const MSG_PEEK: usize = 2;
const MSG_TRUNC: usize = 0x20;
const MSG_CTRUNC: u32 = 8;
const MSG_DONTWAIT: usize = 0x40;
const MSG_WAITALL: usize = 0x100;
const O_NONBLOCK: usize = 0o4000;
const O_CLOEXEC: usize = 0o2000000;
const RDHUP: u32 = 0x2000;
const DATAGRAM: usize = BUFFER;
use crate::limits::net::BACKLOG as SOMAXCONN;
// What Linux picks local ports from.
const EPHEMERAL: core::ops::Range<u16> = 32768..61000;

// What a read leaves in a socket's `seen`, so that the same amount arriving
// again is news. The reading itself is none to other sockets.
const TAKEN: u64 = !0;

#[derive(Clone,Copy,PartialEq)]
enum Phase {
    Open,       // Neither connected nor listening
    Listening,
    Queued,     // Connecting, once the listener's backlog has room
    Connecting,
    Connected,
}

#[derive(Clone,Copy)]
struct Socket {
    used:bool, udp:bool, six:bool, only6:bool,
    phase:Phase,
    made:bool,                 // Has a socket in the stack
    address:Option<IpAddress>, // None for any
    port:u16,
    bound:Option<(Option<IpAddress>,u16)>, // What bind asked for, which a failed connect returns to
    peer:Option<IpEndpoint>,
    parent:Option<usize>,      // The listener whose accept queue this is in
    order:u32,
    backlog:usize,
    told:bool,                 // connect has returned success
    fin:bool, reset:bool,      // How the peer ended its side
    orphan:bool,
    ending:bool,               // Its FIN waits for the bytes before it
    shut_rd:bool, shut_wr:bool,
    error:i64,
    generation:u32, seen:u64,
    reuse:bool, share:bool, nodelay:bool, keep:bool, broadcast:bool,
    tells:[bool;2],            // IP_PKTINFO and IPV6_RECVPKTINFO
    linger:Option<u32>,
    timeouts:[i64;2],          // Receive and send, in microseconds; zero for none
    uid:u32, net:u32,
    icmp:bool, icmp_rx:Option<u16>,
    answer:Option<Flow>,       // What the rules say of what the socket does next
}

const UNUSED: Socket = Socket{used:false,udp:false,six:false,only6:false,phase:Phase::Open,made:false,
    address:None,port:0,bound:None,peer:None,parent:None,order:0,backlog:0,told:false,fin:false,reset:false,
    orphan:false,ending:false,shut_rd:false,shut_wr:false,error:0,generation:0,seen:0,reuse:false,share:false,
    nodelay:false,keep:false,broadcast:false,tells:[false;2],linger:None,timeouts:[0;2],uid:0,net:0,
    icmp:false,icmp_rx:None,answer:None};

// Packets from one address to another in a namespace, and where they arrive
// with which addresses. Those back go the other way. `error` is for an
// answer only: the rules let nothing through.
#[derive(Clone,Copy)]
struct Flow {
    net:u32, at:u32,
    udp:bool, plain:bool,      // Nothing changes
    owner:Option<usize>,       // The connecting socket, whose flow ends with it
    order:u32, error:i64,
    from:IpEndpoint, to:IpEndpoint,
    seen_from:IpEndpoint, seen_to:IpEndpoint,
}
const NOWHERE_YET: IpEndpoint = IpEndpoint{addr:IpAddress::Ipv4(core::net::Ipv4Addr::UNSPECIFIED),port:0};
const NO_FLOW: Flow = Flow{net:0,at:0,udp:false,plain:false,owner:None,order:0,error:0,
    from:NOWHERE_YET,to:NOWHERE_YET,seen_from:NOWHERE_YET,seen_to:NOWHERE_YET};
struct Flows { list:[Flow;FLOWS], n:usize, order:u32, rules:bool, question:[u8;QUESTION] }
static mut FLOW: Flows = Flows{list:[NO_FLOW;FLOWS],n:0,order:0,rules:false,question:[0;QUESTION]};
fn flows()->&'static mut Flows { unsafe { &mut *(&raw mut FLOW) } }
// What the dispatcher gets and gives: net and UDP, then an address, its port
// and two zero bytes for each end; and an error or whether anything changes,
// and net, then the same as the other end sees it.
const QUESTION: usize = 48;

impl Flows {
    fn all(&self)->&[Flow] { &self.list[..self.n] }

    fn drop(&mut self,gone:impl Fn(&Flow)->bool) {
        let mut k=0;
        while k<self.n {
            if gone(&self.list[k]) { self.n-=1; self.list[k]=self.list[self.n]; } else { k+=1; }
        }
    }

    fn add(&mut self,f:Flow) {
        self.drop(|g|g.net==f.net && g.udp==f.udp && g.from==f.from && g.to==f.to);
        self.order=self.order.wrapping_add(1);
        let k=if self.n<FLOWS { self.n+=1; self.n-1 } else {
            // Connections cannot fill it.
            (0..FLOWS).filter(|&k|self.list[k].owner.is_none())
                .min_by_key(|&k|self.list[k].order.wrapping_sub(self.order).wrapping_sub(1)).unwrap()
        };
        self.list[k]=Flow{order:self.order,..f};
    }
}

// The dispatcher has rules, or has none left, or others.
pub(super) fn set_rules(any:bool) {
    flows().rules=any;
    flows().drop(|f|f.plain);
}

// Where a packet arrives, and between which addresses.
fn passage(net:u32,udp:bool,from:IpEndpoint,to:IpEndpoint)->Result<(u32,IpEndpoint,IpEndpoint),i64> {
    for f in flows().all().iter().filter(|f|f.udp==udp && !f.plain) {
        if f.net==net && f.from==from && f.to==to {
            return topology::travel(net,f.seen_to.addr).map(|_|(f.at,f.seen_from,f.seen_to))
        }
        if f.at==net && f.seen_to==from && f.seen_from==to {
            return topology::travel(net,f.seen_from.addr).map(|_|(f.net,f.to,f.from))
        }
    }
    topology::travel(net,to.addr).map(|at|(at,from,to))
}

fn put_end(out:&mut [u8],end:IpEndpoint) {
    out[..16].copy_from_slice(&topology::octets(end.addr));
    out[16..18].copy_from_slice(&end.port.to_le_bytes());
}

fn get_end(raw:&[u8])->IpEndpoint {
    IpEndpoint::new(topology::address(raw[..16].try_into().unwrap()),u16::from_le_bytes([raw[16],raw[17]]))
}

struct Inet {
    stack:Stack, list:[Socket;SOCKETS], order:u32, port:u16, marks:Marks, changed:bool,
    room:bool, // Since pump last looked, a queued connection may have got room
}

// Sockets to look at, each once.
struct Marks { set:[bool;SOCKETS], list:[u16;SOCKETS], n:usize }

impl Marks {
    const NONE: Marks = Marks{set:[false;SOCKETS],list:[0;SOCKETS],n:0};

    fn add(&mut self,i:usize) {
        if !core::mem::replace(&mut self.set[i],true) { self.list[self.n]=i as u16; self.n+=1; }
    }

    fn take(&mut self)->Option<usize> {
        self.n=self.n.checked_sub(1)?;
        let i=self.list[self.n] as usize;
        self.set[i]=false;
        Some(i)
    }
}

// Made with the first socket.
static mut NET: Option<Inet> = None;

fn inet()->&'static mut Inet {
    unsafe { (*(&raw mut NET)).get_or_insert_with(||Inet{
        stack:Stack::new(),list:[UNUSED;SOCKETS],order:0,port:EPHEMERAL.start+(counter()%20000) as u16,marks:Marks::NONE,changed:false,room:false}) }
}

pub(super) fn net_at(i:usize)->u32 { inet().list[i].net }
pub(super) fn net_used(net:u32)->bool { unsafe { &*(&raw const NET) }.as_ref().is_some_and(|n|n.list.iter().any(|s|s.used && s.net==net)) }

fn four(a:IpAddress)->bool { matches!(a,IpAddress::Ipv4(_)) }

impl Socket {
    // Whether a packet to this address, at the right port, is for it.
    fn covers(&self,to:IpAddress)->bool {
        match self.address {
            Some(a)=>a==to,
            None if four(to)=>!self.six || !self.only6,
            None=>self.six,
        }
    }

    fn overlaps(&self,six:bool,only6:bool,address:Option<IpAddress>)->bool {
        match address {
            Some(a)=>self.covers(a),
            None=>match self.address {
                Some(a)=>if four(a) { !six || !only6 } else { six },
                None=>if six==self.six { true } else { !self.only6 && !only6 },
            }
        }
    }

    fn local(&self)->IpListenEndpoint { IpListenEndpoint{addr:self.address,port:self.port} }
}

impl Inet {
    fn vacant(&mut self)->Option<usize> {
        if let Some(i)=self.list.iter().position(|s|!s.used) { return Some(i) }
        // Failing that, the oldest connection that only waits for its peer
        // to close too. Linux gives those a minute.
        let i=(0..SOCKETS).filter(|&i|self.list[i].orphan && self.state(i)==Tcp::FinWait2)
            .min_by_key(|&i|self.age(i))?;
        self.free(i);
        Some(i)
    }

    fn age(&self,i:usize)->u32 { self.list[i].order.wrapping_sub(self.order).wrapping_sub(1) }

    fn add(&mut self,s:Socket)->Option<usize> {
        let i=self.vacant()?;
        self.order=self.order.wrapping_add(1);
        let generation=self.list[i].generation.wrapping_add(1);
        self.list[i]=Socket{used:true,order:self.order,generation,..s};
        Some(i)
    }

    fn free(&mut self,i:usize) {
        if core::mem::take(&mut self.list[i].made) { self.stack.remove(i); }
        self.list[i].used=false;
        self.room=true;
        if !self.list[i].udp { flows().drop(|f|f.owner==Some(i)); }
        if let Some(l)=self.list[i].parent { self.marks.add(l); }
    }

    fn state(&self,i:usize)->Tcp {
        if self.list[i].made { self.stack.tcp(i).state() } else { Tcp::Closed }
    }

    // The listener for a destination: one bound to the address itself
    // before one bound to any.
    fn listener(&self,net:u32,to:IpEndpoint)->Option<usize> {
        (0..SOCKETS).filter(|&i|{
            let s=&self.list[i];
            s.used && s.net==net && s.phase==Phase::Listening && s.port==to.port && s.covers(to.addr)
        }).max_by_key(|&i|(self.list[i].address.is_some(),!self.full(i)))
    }

    fn children(&self,l:usize)->impl Iterator<Item=usize> {
        (0..SOCKETS).filter(move |&i|self.list[i].used && self.list[i].parent==Some(l))
    }

    fn full(&self,l:usize)->bool { self.children(l).count()>self.list[l].backlog }

    // The next connection accept would return.
    fn ready(&self,l:usize)->Option<usize> {
        self.children(l).filter(|&i|!matches!(self.state(i),Tcp::Listen|Tcp::SynReceived))
            .min_by_key(|&i|self.age(i))
    }

    fn conflict(&self,i:usize,address:Option<IpAddress>,port:u16,listen:bool)->bool {
        let s=self.list[i];
        self.list.iter().enumerate().any(|(k,o)|{
            k!=i && o.used && o.net==s.net && o.udp==s.udp && o.port==port && !o.orphan
                && o.overlaps(s.six,s.only6,address)
                && !(o.share && s.share)
                && !if listen { o.phase!=Phase::Listening } else { o.reuse && s.reuse && o.phase!=Phase::Listening }
        })
    }

    fn pick_port(&mut self,i:usize)->Result<u16,i64> {
        let (udp,net)=(self.list[i].udp,self.list[i].net);
        for _ in EPHEMERAL {
            self.port=if self.port+1>=EPHEMERAL.end {EPHEMERAL.start} else {self.port+1};
            if !self.list.iter().any(|s|s.used && s.net==net && s.udp==udp && s.port==self.port)
                && !flows().all().iter().any(|f|!f.plain && f.udp==udp && f.seen_from.port==self.port) { return Ok(self.port) }
        }
        Err(EADDRINUSE)
    }

    fn bind(&mut self,i:usize,address:Option<IpAddress>,port:u16)->Result<(),i64> {
        let port=if port==0 { self.pick_port(i)? } else { port };
        if self.conflict(i,address,port,false) { return Err(EADDRINUSE) }
        let s=&mut self.list[i];
        s.address=address;
        s.port=port;
        if s.udp {
            s.made=true;
            self.stack.add_udp(i);
            let _=self.stack.udp_mut(i).bind(s.local());
        }
        Ok(())
    }

    // The listener a connecting socket will reach, if there is a way there.
    fn target(&self,i:usize)->Result<Option<usize>,i64> {
        let s=&self.list[i];
        let (at,_,to)=passage(s.net,false,IpEndpoint::new(s.address.unwrap(),s.port),s.peer.unwrap())?;
        Ok(self.listener(at,to))
    }

    // What the rules said about this, once. None is for asking them.
    fn answered(&mut self,i:usize,from:IpEndpoint,to:IpEndpoint)->Option<Flow> {
        let s=self.list[i];
        if let Some(f)=self.list[i].answer.take().filter(|f|f.from==from && f.to==to) { return Some(f) }
        let q=&mut flows().question;
        *q=[0;QUESTION];
        q[..4].copy_from_slice(&s.net.to_le_bytes());
        q[4]=s.udp as u8;
        put_end(&mut q[8..],from);
        put_end(&mut q[28..],to);
        None
    }

    // Keeps a flow. Its sender gets another port if somebody there already
    // sees this one talk to the same address.
    fn remember(&mut self,mut f:Flow) {
        for _ in EPHEMERAL {
            let taken=flows().all().iter().any(|g|g.udp==f.udp && g.at==f.at && g.seen_from==f.seen_from && g.seen_to==f.seen_to
                    && (g.net,g.from,g.to)!=(f.net,f.from,f.to))
                || !f.udp && self.list.iter().any(|s|s.used && !s.udp && s.net==f.at && s.port==f.seen_to.port
                    && s.address==Some(f.seen_to.addr) && s.peer==Some(f.seen_from));
            if f.plain || !taken { break }
            self.port=if self.port+1>=EPHEMERAL.end {EPHEMERAL.start} else {self.port+1};
            f.seen_from.port=self.port;
        }
        flows().add(f);
    }

    // Sends the SYN, or waits for the listener to have room for it.
    fn start(&mut self,i:usize)->Result<(),i64> {
        let to=self.list[i].peer.unwrap();
        let target=self.target(i).inspect_err(|_|self.failed(i))?;
        self.list[i].phase=Phase::Queued;
        if target.is_some_and(|l|self.full(l)) { return Ok(()) }
        self.stack.add_tcp(i);
        self.list[i].made=true;
        self.list[i].phase=Phase::Connecting;
        self.marks.add(i);
        if self.stack.connect(i,to,self.list[i].local()) { Ok(()) } else { self.failed(i); Err(EADDRNOTAVAIL) }
    }

    fn failed(&mut self,i:usize) {
        if core::mem::take(&mut self.list[i].made) { self.stack.remove(i); }
        flows().drop(|f|f.owner==Some(i));
        let s=&mut self.list[i];
        s.phase=Phase::Open;
        s.peer=None;
        (s.address,s.port)=s.bound.unwrap_or((None,0));
    }

    // Which socket a packet is for. A datagram goes to the socket connected
    // to its sender before one bound to its address, and that before one
    // bound to any.
    fn route(&self,net:u32,h:&net::Head)->Option<usize> {
        let all=self.list.iter().enumerate().filter(|(_,s)|s.used && s.net==net && s.made && s.udp==h.udp && s.port==h.to.port);
        if h.udp {
            all.filter(|(_,s)|s.covers(h.to.addr) && s.peer.is_none_or(|p|p==h.from))
                .max_by_key(|(_,s)|(s.peer.is_some(),s.address.is_some())).map(|(i,_)|i)
        } else {
            all.filter(|(_,s)|s.peer==Some(h.from) && s.address==Some(h.to.addr)).map(|(i,_)|i).next()
        }
    }

    // A child record for an attempt to connect, before the stack sees its
    // SYN. None if there is no listener, and an error if there is no room.
    fn arrive(&mut self,net:u32,h:&net::Head)->Result<Option<usize>,()> {
        let Some(l)=self.listener(net,h.to) else { return Ok(None) };
        if self.full(l) { return Err(()) }
        let child=Socket{phase:Phase::Connected,told:true,address:Some(h.to.addr),peer:Some(h.from),bound:None,
            parent:Some(l),generation:0,seen:0,error:0,backlog:0,..self.list[l]};
        let i=self.add(child).ok_or(())?;
        self.list[i].made=true;
        self.stack.add_tcp(i);
        self.stack.tcp_mut(i).listen(IpListenEndpoint::from(h.to)).map_err(|_|())?;
        Ok(Some(i))
    }

    // Takes every packet on the link to its socket. One that no route leads
    // anywhere is lost, and so is one whose sender could get no answer.
    fn deliver(&mut self) {
        while self.stack.waiting() {
            let from=self.stack.marked();
            let way=self.stack.head().and_then(|h|passage(from,h.udp,h.from,h.to).ok().map(|way|(h,way)));
            let Some((mut h,(net,seen_from,seen_to)))=way.filter(|(_,(net,seen,_))|*net==from || !loopback(seen.addr)) else { self.stack.skip(); continue };
            if (seen_from,seen_to)!=(h.from,h.to) {
                self.stack.rewrite(seen_from,seen_to);
                (h.from,h.to)=(seen_from,seen_to);
            }
            let to=match self.route(net,&h) {
                None if h.syn=>match self.arrive(net,&h) { Ok(to)=>to, Err(())=>{ self.stack.skip(); continue } },
                to=>to,
            };
            self.stack.mark(net);
            self.stack.ingress(to);
            if let Some(i)=to { self.marks.add(i); }
        }
    }

    // Runs the stack until nothing more can happen by itself, and notes what
    // became of each socket it reached. True if any socket's state changed.
    fn pump(&mut self)->bool {
        loop {
            while let Some(i)=self.marks.take() {
                self.stack.mark(self.list[i].net);
                if self.list[i].used && self.list[i].made && self.stack.egress(i) {
                    self.marks.add(i);
                    self.deliver();
                } else { self.settle(i); }
            }
            // An accept or a close may have made room for one of these. Its
            // SYN takes that room only when it arrives, and one sent after
            // it would be lost, so it goes before another starts.
            // Whether there is takes a while to find out, and is the same for
            // all that go to one place, unless rules send them apart.
            let mut no_room=None;
            let next=if !self.room {None} else {(0..SOCKETS).find(|&i|{
                let s=&self.list[i];
                if !s.used || s.phase!=Phase::Queued || no_room==Some((s.net,s.peer)) { return false }
                let full=self.target(i).is_ok_and(|l|l.is_some_and(|l|self.full(l)));
                if full && flows().n==0 { no_room=Some((s.net,s.peer)); }
                !full
            })};
            self.room=next.is_some();
            if let Some(i)=next && self.vacant().is_some() {
                if let Err(e)=self.start(i) { self.list[i].error=e; }
                self.marks.add(i);
            }
            if self.marks.n==0 { return core::mem::take(&mut self.changed) }
        }
    }

    // Looks at a socket with no more to send for now.
    fn settle(&mut self,i:usize) {
        if !self.list[i].used { return }
        if self.list[i].made && !self.list[i].udp { self.follow(i); }
        let s=self.list[i];
        if !s.used { return }
        let seen=if s.phase==Phase::Listening {
            self.ready(i).map_or(0,|c|self.list[c].order as u64+1)
        } else if !s.made { s.phase as u64 } else if s.udp {
            let u=self.stack.udp(i);
            (u.recv_queue() as u64)<<1 | u.can_recv() as u64
        } else {
            let t=self.stack.tcp(i);
            (t.recv_queue() as u64)<<32 | (t.send_queue() as u64)<<8 | t.state() as u64 | 0x80
        };
        if seen!=s.seen {
            self.list[i].seen=seen;
            self.list[i].generation=s.generation.wrapping_add(1);
            self.changed=true;
            if let Some(l)=s.parent { self.marks.add(l); }
        }
    }

    // Takes a connection's state from the stack's.
    fn follow(&mut self,i:usize) {
        if self.list[i].ending && self.stack.tcp(i).send_queue()==0 {
            self.list[i].ending=false;
            self.stack.tcp_mut(i).close();
            self.marks.add(i);
        }
        let s=self.list[i];
        let t=self.stack.tcp(i);
        let (state,unread,gone)=(t.state(),t.recv_queue(),t.remote_endpoint().is_none());
        // A child whose peer took its attempt back listens again.
        if s.parent.is_some() && state==Tcp::Listen { return self.free(i) }
        if s.orphan {
            match state {
                // No packet of this connection can still be on its way.
                Tcp::TimeWait=>self.free(i),
                Tcp::Closed if gone=>self.free(i),
                Tcp::Closed=>self.marks.add(i),
                // Nobody will read this, which the peer hears as a reset.
                _ if unread>0=>{ self.stack.tcp_mut(i).abort(); self.marks.add(i); }
                // Nor can what is left reach the peer any more.
                _ if s.peer.zip(s.address).is_some_and(|(p,a)|passage(s.net,false,IpEndpoint::new(a,s.port),p).is_err())=>self.free(i),
                _=>(),
            }
            return
        }
        match (s.phase,state) {
            (Phase::Connecting,Tcp::Closed)=>{ self.failed(i); self.list[i].error=ECONNREFUSED; }
            (Phase::Connecting,Tcp::SynSent|Tcp::SynReceived)=>(),
            (_,Tcp::CloseWait|Tcp::LastAck|Tcp::Closing|Tcp::TimeWait)=>{
                self.list[i].phase=Phase::Connected;
                self.list[i].fin=true;
            }
            (_,Tcp::Closed) if !s.fin && !s.reset=>{
                self.list[i].reset=true;
                self.list[i].error=ECONNRESET;
            }
            // A reset after the peer's FIN only ends writing.
            (_,Tcp::Closed)=>self.list[i].reset=true,
            _=>self.list[i].phase=Phase::Connected,
        }
    }

    // Ends a connection's sending side. In LAST-ACK, where a FIN after the
    // peer's leads, smoltcp ignores that the peer has room again, and the
    // rest of the bytes would stay here. So they go first.
    fn end(&mut self,i:usize) {
        let t=self.stack.tcp_mut(i);
        if t.state()==Tcp::CloseWait && t.send_queue()>0 { self.list[i].ending=true; } else { t.close(); }
    }

    fn close(&mut self,i:usize) {
        let s=self.list[i];
        if s.phase==Phase::Listening { self.unlisten(i); }
        if !s.made || s.udp { return self.free(i) }
        let t=self.stack.tcp_mut(i);
        if t.recv_queue()>0 || s.linger==Some(0) { t.abort(); } else { self.end(i); }
        self.list[i].orphan=true;
        self.marks.add(i);
    }

    // Resets the connections nobody accepted.
    fn unlisten(&mut self,l:usize) {
        for i in 0..SOCKETS {
            if !self.list[i].used || self.list[i].parent!=Some(l) { continue }
            self.list[i].parent=None;
            self.list[i].orphan=true;
            self.stack.tcp_mut(i).abort();
            self.marks.add(i);
        }
        self.list[l].phase=Phase::Open;
        self.room=true;
    }

    fn readiness(&self,i:usize)->u32 {
        let s=&self.list[i];
        let mut r=if s.error!=0 { IN|RDNORM|ERR } else { 0 };
        let shut=if s.shut_rd { IN|RDNORM|RDHUP } else { 0 };
        if s.udp {
            let waiting=s.made && self.stack.udp(i).can_recv();
            return r|shut|OUT|WRNORM|if waiting {IN|RDNORM} else {0}
        }
        match s.phase {
            Phase::Open=>r|shut|OUT|WRNORM|HUP,
            Phase::Listening=>if self.ready(i).is_some() {r|IN|RDNORM} else {r},
            Phase::Queued|Phase::Connecting=>r,
            Phase::Connected=>{
                let t=self.stack.tcp(i);
                let ended=s.fin || s.reset;
                r|=shut;
                if t.can_recv() || ended { r|=IN|RDNORM; }
                if ended { r|=RDHUP; }
                if s.shut_wr || s.reset || (t.send_capacity()-t.send_queue())*3>=t.send_capacity() { r|=OUT|WRNORM; }
                if s.reset || (s.fin||s.shut_rd) && s.shut_wr { r|=HUP; }
                r
            }
        }
    }
}

// A socket address the caller passed, as an address (None for any) and a
// port. None for AF_UNSPEC.
fn read_address(token:Token,address:usize,len:usize,s:&Socket)->Result<Option<(Option<IpAddress>,u16)>,i64> {
    if address==0 { return Err(EFAULT) }
    if len>128 || len<2 { return Err(EINVAL) }
    let mut raw=[0u8;28];
    let n=len.min(28);
    if !token.read(address,&mut raw[..n]) { return Err(EFAULT) }
    let port=u16::from_be_bytes([raw[2],raw[3]]);
    match u16::from_le_bytes([raw[0],raw[1]]) {
        0=>Ok(None),
        2 if !s.six=>{
            if n<16 { return Err(EINVAL) }
            let a=IpAddress::v4(raw[4],raw[5],raw[6],raw[7]);
            Ok(Some((Some(a).filter(|a|!a.is_unspecified()),port)))
        }
        10 if s.six=>{
            if n<24 { return Err(EINVAL) }
            let a=core::net::Ipv6Addr::from(<[u8;16]>::try_from(&raw[8..24]).unwrap());
            let a=match a.to_ipv4_mapped() {
                Some(_) if s.only6=>return Err(ENETUNREACH),
                Some(a)=>IpAddress::Ipv4(a),
                None=>IpAddress::Ipv6(a),
            };
            // ::ffff:0.0.0.0 is any IPv4 address, here any address at all.
            Ok(Some((Some(a).filter(|a|!a.is_unspecified()),port)))
        }
        _=>Err(EAFNOSUPPORT),
    }
}

fn octets(six:bool,a:Option<IpAddress>)->[u8;16] {
    match a {
        Some(IpAddress::Ipv4(a)) if six=>a.to_ipv6_mapped().octets(),
        Some(IpAddress::Ipv4(a))=>{ let mut raw=[0;16]; raw[..4].copy_from_slice(&a.octets()); raw }
        Some(IpAddress::Ipv6(a))=>a.octets(),
        None=>[0;16],
    }
}

// Writes an address as far as the caller has room: its whole length.
fn write_address(token:Token,address:usize,room:usize,six:bool,a:Option<IpAddress>,port:u16)->Result<u32,i64> {
    let mut raw=[0u8;28];
    raw[2..4].copy_from_slice(&port.to_be_bytes());
    let bytes=octets(six,a);
    let size=if six {
        raw[0]=10;
        raw[8..24].copy_from_slice(&bytes);
        28
    } else {
        raw[0]=2;
        raw[4..8].copy_from_slice(&bytes[..4]);
        16
    };
    let n=size.min(room);
    if n>0 { put(token,address,&raw[..n])?; }
    Ok(size as u32)
}

// The same where the length is a word the caller set to its room.
fn return_address(token:Token,address:usize,length:usize,six:bool,a:Option<IpAddress>,port:u16)->Result<(),i64> {
    if address==0 { return Ok(()) }
    let mut raw=[0u8;4];
    if !token.read(length,&mut raw) { return Err(EFAULT) }
    let room=i32::from_le_bytes(raw);
    if room<0 { return Err(EINVAL) }
    let size=write_address(token,address,room as usize,six,a,port)?;
    put(token,length,&size.to_le_bytes()).map(|_|())
}

// Gives recvmsg the messages that say which address a datagram came to, as
// far as there is room: their length, and MSG_CTRUNC if that was not enough.
fn tell(token:Token,header:usize,s:&Socket,to:IpAddress)->Result<(u64,u32),i64> {
    let mut h=[0u8;48];
    if !token.read(header,&mut h) { return Err(EFAULT) }
    let (at,room)=(word(&h,4) as usize,word(&h,5) as usize);
    let link=topology::link(s.net,to);
    let mut raw=[0u8;72];
    let mut n=0;
    let mut add=|level:u32,kind:u32,parts:&[&[u8]]| {
        let size:usize=parts.iter().map(|p|p.len()).sum();
        raw[n..n+8].copy_from_slice(&(16+size as u64).to_le_bytes());
        raw[n+8..n+12].copy_from_slice(&level.to_le_bytes());
        raw[n+12..n+16].copy_from_slice(&kind.to_le_bytes());
        let mut k=n+16;
        for p in parts { raw[k..k+p.len()].copy_from_slice(p); k+=p.len(); }
        n+=(16+size).next_multiple_of(8);
    };
    if s.tells[1] { add(41,50,&[&octets(true,Some(to)),&link.to_le_bytes()]); }
    if let (true,IpAddress::Ipv4(a))=(s.tells[0],to) { add(0,8,&[&link.to_le_bytes(),&a.octets(),&a.octets()]); }
    let given=n.min(room);
    if given>0 { put(token,at,&raw[..given])?; }
    Ok((given as u64,if given<n {MSG_CTRUNC} else {0}))
}

// The address that sendmsg's control data says to send from. What it says
// of hops and classes changes nothing here.
fn told(token:Token,address:usize,len:usize,s:&Socket)->Result<Option<IpAddress>,i64> {
    let mut raw=[0u8;256];
    if len>raw.len() { return Err(ENOBUFS) }
    if !token.read(address,&mut raw[..len]) { return Err(EFAULT) }
    let mut from=None;
    let mut at=0;
    while at+16<=len {
        let size=word(&raw[at..],0) as usize;
        if size<16 || size>len-at { return Err(EINVAL) }
        let data=&raw[at+16..at+size];
        let kind=word(&raw[at..],1);
        let a=match (kind as u32,kind>>32,size) {
            (0,8,28)=>{ // IP_PKTINFO: interface, source, unused
                let a:[u8;4]=data[4..8].try_into().unwrap();
                (a!=[0;4]).then_some(IpAddress::Ipv4(a.into()))
            }
            (41,50,36) if s.six=>{ // IPV6_PKTINFO: source, interface
                let a:[u8;16]=data[..16].try_into().unwrap();
                (a!=[0;16]).then(||topology::address(a))
            }
            (0,1|2,20)|(41,52|67,20)=>None, // IP_TOS, IP_TTL, IPV6_HOPLIMIT, IPV6_TCLASS
            _=>return Err(EINVAL),
        };
        from=a.or(from);
        at+=size.next_multiple_of(8);
    }
    Ok(from)
}

impl Vfs {
    // socket(2) for the families here. Others go on as before.
    pub(super) fn inet_socket(&mut self,t:usize,r:&Request,context:NetworkContext)->Result<Option<Step>,i64> {
        let [domain,kind,protocol,..]=r.args;
        if !matches!(domain,2|10) { return Ok(None) }
        if kind&!(0xf|O_NONBLOCK|O_CLOEXEC)!=0 { return Err(EINVAL) }
        let (udp,icmp)=match (kind&0xf,protocol) {
            (1,0|6)=>(false,false),
            (2,0|17)=>(true,false),
            (2,1) if domain==2=>(true,true),
            (2,58) if domain==10=>(true,true),
            (1|2,_)=>return Err(EPROTONOSUPPORT),
            (3,_)=>return Err(EPERM),
            _=>return Err(ESOCKTNOSUPPORT),
        };
        let icmp_rx=if icmp { Some(self.channel(true)? as u16) } else { None };
        let s=Socket{udp,six:domain==10,uid:self.tables[t].creds.fs.0,net:context.id(),icmp,icmp_rx,..UNUSED};
        let Some(i)=inet().add(s) else {
            if let Some(ch)=icmp_rx { self.ipc.free_channel(ch as usize); }
            return Err(ENOBUFS)
        };
        match self.inet_install(t,i,kind) {
            Ok(fd)=>{ self.origins.created(i,t); Ok(Some(Step::Reply(fd))) },
            Err(e)=>{
                if let Some(ch)=icmp_rx { self.ipc.free_channel(ch as usize); }
                Err(e)
            }
        }
    }

    fn inet_install(&mut self,t:usize,i:usize,flags:usize)->Reply {
        let fd=self.install(t,encode(INET,Some(i),None),2|flags&O_NONBLOCK,flags&O_CLOEXEC!=0,b"");
        if fd.is_err() && inet().list[i].parent.is_none() { inet().free(i); }
        fd
    }

    pub(super) fn inet_ioctl(&mut self,net:u32,cmd:usize,token:Token,addr:usize)->Reply {
        if cmd==0x8912 {
            // SIOCGIFCONF: struct ifconf { i32 ifc_len; pad; u64 ifc_buf; }
            let mut raw=[0u8;16];
            copy(token,addr,&mut raw,false)?;
            let cap=i32::from_le_bytes(raw[0..4].try_into().unwrap());
            let buf=u64::from_le_bytes(raw[8..16].try_into().unwrap()) as usize;
            let mut used=0usize;
            let mut err=Ok(());
            topology::each_iface(net,|iface|{
                let Some((ip,_))=iface.ipv4 else { return };
                if err.is_err() { return }
                if buf==0 { used+=40; return }
                if cap<0 || used+40>cap as usize { return }
                let mut req=[0u8;40];
                req[0..16].copy_from_slice(&iface.name);
                req[16..18].copy_from_slice(&2u16.to_le_bytes()); // AF_INET
                req[20..24].copy_from_slice(&ip);
                if let Err(e)=copy_out(token,buf+used,&req) { err=Err(e); return }
                used+=40;
            });
            err?;
            raw[0..4].copy_from_slice(&(used as i32).to_le_bytes());
            return put(token,addr,&raw)
        }
        let mut req=[0u8;40];
        copy(token,addr,&mut req,false)?;
        if cmd==0x8910 {
            let link=i32::from_le_bytes(req[16..20].try_into().unwrap()) as u32;
            let iface=topology::find_iface_by_index(net,link).ok_or(ENODEV)?;
            req[0..16].copy_from_slice(&iface.name);
            return put(token,addr,&req)
        }
        let n=req[0..16].iter().position(|&b|b==0).unwrap_or(16);
        let iface=topology::find_iface_by_name(net,&req[..n]).ok_or(ENODEV)?;
        match cmd {
            0x8913=>req[16..18].copy_from_slice(&(iface.flags as u16).to_le_bytes()),
            0x8915=>{
                let (ip,_)=iface.ipv4.ok_or(EADDRNOTAVAIL)?;
                req[16..32].fill(0);
                req[16..18].copy_from_slice(&2u16.to_le_bytes());
                req[20..24].copy_from_slice(&ip);
            }
            0x891b=>{
                let (_,prefix)=iface.ipv4.ok_or(EADDRNOTAVAIL)?;
                let mask=if prefix==0 {0u32} else {!0u32<<(32-prefix.min(32) as u32)};
                req[16..32].fill(0);
                req[16..18].copy_from_slice(&2u16.to_le_bytes());
                req[20..24].copy_from_slice(&mask.to_be_bytes());
            }
            0x8921=>req[16..20].copy_from_slice(&(iface.mtu as i32).to_le_bytes()),
            0x8933=>req[16..20].copy_from_slice(&(iface.link as i32).to_le_bytes()),
            _=>return Err(ENOTTY),
        }
        put(token,addr,&req)
    }

    pub(super) fn inet_release(&mut self,i:usize) {
        self.origins.closed(i);
        if let Some(ch)=inet().list[i].icmp_rx.take() { self.ipc.free_channel(ch as usize); }
        inet().close(i);
        self.pump();
    }

    // Hands a question to the dispatcher. The call starts over with the
    // answer in the socket.
    pub(super) fn inet_ask(&mut self,r:&Request,i:usize)->Result<Step,i64> {
        let s=self.slot(r.tid,r.group).ok_or(EAGAIN)?;
        area(slot_base(s)+PATH,QUESTION).copy_from_slice(&flows().question);
        self.synthetic_send(r,i,QUESTION,b"/nat")
    }

    // The staged open file, even if the caller has since reused the fd.
    pub(super) fn inet_pending(&self,s:usize)->Option<usize> {
        let h=head(s);
        let file=self.files[h[4] as usize];
        let (kind,i,_)=decode(file.ino);
        i.filter(|_|file.refs>0 && file.serial==h[5] as u32 && file.backend==Backend::Ipc && kind==INET)
    }

    pub(super) fn inet_origin(&self,t:usize,i:usize,r:&Request)->Reply {
        let socket=&inet().list[i];
        // An asynchronous TCP attempt can have failed since connect.
        let active=socket.udp || socket.icmp || !matches!(socket.phase,Phase::Open|Phase::Listening);
        self.origins.describe(t,i,active,r.token,r.args[4],r.args[5])
    }

    pub(super) fn inet_answer(&mut self,token:Token,s:usize,address:usize)->Reply {
        let mut raw=[0u8;QUESTION];
        if !token.read(address,&mut raw) { return Err(EFAULT) }
        let q=area(slot_base(s)+PATH,QUESTION);
        let number=|b:&[u8]|u32::from_le_bytes(b[..4].try_into().unwrap());
        let pending=self.inet_pending(s);
        head(s)[0]=0;
        // Another thread may have closed the descriptor meanwhile.
        let Some(i)=pending else { return Ok(0) };
        let status=number(&raw) as i32;
        inet().list[i].answer=Some(Flow{net:number(q),at:number(&raw[4..]),udp:q[4]!=0,plain:status<=0,
            owner:(q[4]==0).then_some(i),order:0,error:status.min(0) as i64,from:get_end(&q[8..]),to:get_end(&q[28..]),
            seen_from:get_end(&raw[8..]),seen_to:get_end(&raw[28..])});
        Ok(0)
    }

    // Links or routes have changed. What was lost on the way may go out
    // again now, and what waits for nothing can end.
    pub(super) fn inet_rerouted(&mut self) {
        let Some(net)=(unsafe { (*(&raw mut NET)).as_mut() }) else { return };
        net.room=true;
        for i in 0..SOCKETS {
            let s=&net.list[i];
            if s.used && s.made && !s.udp && !s.address.is_some_and(loopback) { net.marks.add(i); }
        }
        self.pump();
    }

    fn pump(&mut self) { if inet().pump() { self.ipc.changed=true; } }

    pub(super) fn inet_ready(&self,i:usize)->u32 {
        let s=inet().list[i];
        if s.icmp {
            let readable=s.icmp_rx.is_some_and(|ch|self.ipc.channels[ch as usize].len>0);
            return OUT|WRNORM|if readable { IN|RDNORM } else { 0 }
        }
        inet().readiness(i)
    }
    pub(super) fn inet_generation(&self,i:usize)->u32 { inet().list[i].generation }

    // How long a call may wait, from SO_RCVTIMEO and SO_SNDTIMEO.
    pub(super) fn inet_timeout(&self,i:usize,n:usize)->i128 {
        let which=match n { 63|65|202|207|212|242=>0, 64|66|203|206|211=>1, _=>return -1 };
        match inet().list[i].timeouts[which] { 0=>-1, us=>us as i128*1000 }
    }

    pub(super) fn inet_timed_out(n:usize)->i64 { if n==203 {EINPROGRESS} else {EAGAIN} }

    // The sockets that /proc/net/tcp and its like show, 64 bytes each:
    // inode, flags (datagram, IPv6), state, owner, queues, ports, addresses.
    pub(super) fn list_inet(&self,token:Token,address:usize,room:usize,of:u32)->Reply {
        let net=inet();
        let mut used=0;
        for (i,s) in net.list.iter().enumerate().filter(|(_,s)|s.used && s.net==of && s.port!=0) {
            if used+64>room { return Err(ERANGE) }
            let (mut rx,mut tx)=(0,0);
            let state=match (s.phase,s.made) {
                (Phase::Listening,_)=>{ rx=net.children(i).count(); 10 }
                (_,true) if s.udp=>{ rx=net.stack.udp(i).recv_queue(); if s.peer.is_some() {1} else {7} }
                (_,true)=>{
                    let t=net.stack.tcp(i);
                    (rx,tx)=(t.recv_queue(),t.send_queue());
                    match t.state() {
                        Tcp::Established=>1, Tcp::SynSent=>2, Tcp::SynReceived=>3, Tcp::FinWait1=>4,
                        Tcp::FinWait2=>5, Tcp::TimeWait=>6, Tcp::CloseWait=>8, Tcp::LastAck=>9,
                        Tcp::Listen=>10, Tcp::Closing=>11, Tcp::Closed=>7,
                    }
                }
                (Phase::Queued,_)=>2,
                _=>7,
            };
            let ino=if s.orphan || s.parent.is_some() {0} else {inode(encode(INET,Some(i),None))};
            let mut out=[0u8;64];
            out[..8].copy_from_slice(&ino.to_le_bytes());
            let flags=s.udp as u32|(s.six as u32)<<1;
            for (at,v) in [(8,flags),(12,state),(16,s.uid),(20,rx as u32),(24,tx as u32)] {
                out[at..at+4].copy_from_slice(&v.to_le_bytes());
            }
            out[28..30].copy_from_slice(&s.port.to_le_bytes());
            out[30..32].copy_from_slice(&s.peer.map_or(0,|p|p.port).to_le_bytes());
            out[32..48].copy_from_slice(&octets(s.six,s.address));
            out[48..].copy_from_slice(&octets(s.six,s.peer.map(|p|p.addr)));
            put(token,address+used,&out)?;
            used+=64;
        }
        Ok(used as i64)
    }

    // A call on socket i, description `file`. Err(BLOCK) means it must wait.
    pub(super) fn inet_fd(&mut self,c:&Call,file:usize,i:usize)->Reply {
        let [_,b,cc,d,e,g]=c.args;
        let token=c.token;
        let flags=self.files[file].flags;
        let s=inet().list[i];
        let wait=|message:usize|flags&O_NONBLOCK==0 && message&MSG_DONTWAIT==0;
        match c.number {
            200=>{
                let (address,port)=read_address(token,b,cc,&s)?.unwrap_or((None,0));
                if s.port!=0 { return Err(EINVAL) }
                if address.is_some_and(|a|!topology::local(s.net,a)) { return Err(EADDRNOTAVAIL) }
                const CAP_NET_BIND_SERVICE: u64 = 1 << 10;
                if (1..1024).contains(&port) && self.tables[c.t].creds.fs.0!=0 && self.tables[c.t].creds.caps&CAP_NET_BIND_SERVICE==0 { return Err(EACCES) }
                inet().bind(i,address,port)?;
                inet().list[i].bound=Some((address,inet().list[i].port));
                Ok(0)
            }
            201=>{
                if s.udp { return Err(EOPNOTSUPP) }
                if !matches!(s.phase,Phase::Open|Phase::Listening) { return Err(EINVAL) }
                let net=inet();
                if s.port==0 { net.bind(i,None,0)?; }
                if s.phase==Phase::Open && net.conflict(i,s.address,net.list[i].port,true) { return Err(EADDRINUSE) }
                net.list[i].phase=Phase::Listening;
                net.list[i].backlog=(b as u32 as usize).min(SOMAXCONN);
                net.room=true;
                net.marks.add(i);
                self.pump();
                Ok(0)
            }
            202|242=>{
                if s.udp { return Err(EOPNOTSUPP) }
                let how=if c.number==242 {d} else {0};
                if s.phase!=Phase::Listening || how&!(O_NONBLOCK|O_CLOEXEC)!=0 { return Err(EINVAL) }
                let Some(child)=inet().ready(i) else { return Err(if wait(0) {BLOCK} else {EAGAIN}) };
                let peer=inet().list[child].peer.unwrap();
                return_address(token,b,cc,s.six,Some(peer.addr),peer.port)?;
                let fd=self.inet_install(c.t,child,how)?;
                self.origins.accepted(child,i,c.t);
                inet().list[child].parent=None;
                inet().room=true;
                inet().marks.add(i);
                self.ipc.changed=true;
                self.pump(); // The backlog has room for another.
                Ok(fd)
            }
            203=>self.inet_connect(c,i,s,wait(0)),
            204=>return_address(token,b,cc,s.six,s.address,s.port).map(|_|0),
            205=>{
                let peer=s.peer.filter(|_|s.udp || s.phase==Phase::Connected && !s.reset).ok_or(ENOTCONN)?;
                return_address(token,b,cc,s.six,Some(peer.addr),peer.port).map(|_|0)
            }
            63|65|207|212=>{
                let (iovs,message,header)=match c.number {
                    63|65=>(Iovs::of(c)?,0,0),
                    207=>(Iovs::one(b,cc),d,0),
                    _=>{ let (v,_)=Iovs::message(token,b)?; (v,cc,b) }
                };
                // Where the datagram came to, for IP_PKTINFO.
                let to=if header!=0 && s.made && s.tells!=[false;2] {
                    inet().stack.udp_mut(i).peek().ok().and_then(|(_,m)|m.local_address)
                } else { None };
                let received=if s.udp { self.datagram_in(token,i,&iovs,message) }
                    else { self.stream_in(token,i,&iovs,message,wait(message)) };
                let (n,size,from)=match received {
                    Err(BLOCK) if !wait(message)=>return Err(EAGAIN),
                    other=>other?,
                };
                if c.number==207 && e!=0 {
                    if let Some(p)=from { return_address(token,e,g,s.six,Some(p.addr),p.port)?; }
                    else if g!=0 { put(token,g,&0u32.to_le_bytes())?; }
                }
                if header!=0 {
                    let mut raw=[0u8;16];
                    if !token.read(header,&mut raw) { return Err(EFAULT) }
                    let (name,room)=(word(&raw,0) as usize,word(&raw,1) as u32 as usize);
                    let length=match from {
                        Some(p) if name!=0=>write_address(token,name,room,s.six,Some(p.addr),p.port)?,
                        _=>0,
                    };
                    if name!=0 { put(token,header+8,&length.to_le_bytes())?; }
                    let (told,cut)=match to { Some(a)=>tell(token,header,&s,a)?, None=>(0,0) };
                    put(token,header+40,&told.to_le_bytes())?; // msg_controllen
                    put(token,header+48,&(cut|if size>n {MSG_TRUNC as u32} else {0}).to_le_bytes())?;
                }
                Ok(if s.udp && message&MSG_TRUNC!=0 {size} else {n} as i64)
            }
            64|66|206|211=>{
                let (iovs,message,name,length,from)=match c.number {
                    64|66=>(Iovs::of(c)?,0,0,0,None),
                    206=>(Iovs::one(b,cc),d,e,g,None),
                    _=>{
                        let (v,h)=Iovs::message(token,b)?;
                        let from=if word(&h,5)==0 { None }
                            else if s.udp { told(token,word(&h,4) as usize,word(&h,5) as usize,&s)? }
                            else { return Err(EINVAL) };
                        (v,cc,word(&h,0) as usize,word(&h,1) as u32 as usize,from)
                    }
                };
                let sent=if s.udp {
                    let to=if name==0 { None } else { read_address(token,name,length,&s)? };
                    self.datagram_out(c,i,&iovs,to,from)
                } else { self.stream_out(token,i,&iovs,wait(message)) };
                match sent { Err(BLOCK) if !wait(message)=>Err(EAGAIN), other=>other }
            }
            208=>self.inet_set(token,i,c.args),
            209=>self.inet_get(token,i,c.args),
            210=>{
                if b>2 { return Err(EINVAL) }
                let net=inet();
                if s.phase==Phase::Listening {
                    // Waiting accepts end, and new attempts are refused.
                    if b!=1 { net.unlisten(i); self.ipc.changed=true; self.pump(); }
                    return Ok(0)
                }
                if s.udp && s.peer.is_none() || !s.udp && (s.phase!=Phase::Connected || s.reset) { return Err(ENOTCONN) }
                if b!=1 { net.list[i].shut_rd=true; }
                if b!=0 && !s.shut_wr {
                    net.list[i].shut_wr=true;
                    if !s.udp { net.end(i); net.marks.add(i); }
                }
                net.list[i].generation=net.list[i].generation.wrapping_add(1);
                self.ipc.changed=true;
                self.pump();
                Ok(0)
            }
            62|67..=70|223=>Err(ESPIPE),
            29=>match b {
                0x541b=>{
                    if s.phase==Phase::Listening { return Err(EINVAL) }
                    let n=if !s.made {0}
                        else if s.udp { inet().stack.udp_mut(i).peek().map_or(0,|(p,_)|p.len()) }
                        else { inet().stack.tcp(i).recv_queue() };
                    put(token,cc,&(n as u32).to_le_bytes())
                }
                0x5411=>put(token,cc,&if !s.made || s.udp {0} else {inet().stack.tcp(i).send_queue() as u32}.to_le_bytes()),
                0x5421=>self.set_nonblock(file,token,cc),
                0x8910|0x8912|0x8913|0x8915|0x891b|0x8921|0x8933=>self.inet_ioctl(s.net,b,token,cc),
                _=>Err(ENOTTY),
            },
            50|61=>Err(ENOTDIR),
            _=>Err(EINVAL),
        }
    }

    fn inet_connect(&mut self,c:&Call,i:usize,s:Socket,wait:bool)->Reply {
        let net=inet();
        if !s.udp {
            if s.error!=0 { net.list[i].error=0; return Err(s.error) }
            match s.phase {
                Phase::Open=>(),
                Phase::Queued|Phase::Connecting=>return Err(if wait {BLOCK} else {EALREADY}),
                Phase::Connected if !s.told=>{ net.list[i].told=true; return Ok(0) }
                _=>return Err(EISCONN),
            }
        }
        let Some((address,port))=read_address(c.token,c.args[1],c.args[2],&s)? else {
            if s.udp { self.origins.disconnected(i); net.list[i].peer=None; net.list[i].address=s.bound.and_then(|b|b.0); }
            return Ok(0)
        };
        // Any address means this host.
        let any=if s.six && s.address.is_none_or(|a|!four(a)) {IpAddress::v6(0,0,0,0,0,0,0,1)} else {IpAddress::v4(127,0,0,1)};
        let address=address.unwrap_or(any);
        if s.address.is_some_and(|a|four(a)!=four(address)) { return Err(ENETUNREACH) }
        let source=topology::source(s.net,address)?;
        if port==0 && !s.icmp { return Err(if s.udp {EINVAL} else {ECONNREFUSED}) }
        let to=IpEndpoint::new(address,if s.icmp {0} else {port});
        let here=s.address.unwrap_or(source);
        if loopback(here) && !topology::local(s.net,address) { return Err(EINVAL) }
        if s.icmp {
            if s.port==0 { net.list[i].port=(i as u16).wrapping_add(1024); }
            net.list[i].peer=Some(to);
            self.origins.connected(i,c.t);
            net.list[i].address=Some(here);
            return Ok(0)
        }
        if s.port==0 { net.bind(i,None,0)?; }
        if s.udp {
            net.list[i].peer=Some(to);
            self.origins.connected(i,c.t);
            net.list[i].address=Some(here);
            return Ok(0)
        }
        let local=net.list[i].port;
        if net.list.iter().any(|o|o.used && o.net==s.net && !o.udp && o.port==local && o.peer==Some(to) && o.address==Some(here)) {
            return Err(EADDRNOTAVAIL)
        }
        if flows().rules && self.tables[c.t].dispatcher!=0 {
            let Some(f)=net.answered(i,IpEndpoint::new(here,local),to) else { return Err(ASK) };
            if f.error<0 { net.failed(i); return Err(f.error) }
            if !f.plain { net.remember(f); }
        }
        // The other end needs a socket too. Nothing would send a dropped
        // SYN again, so one is only sent when there is room.
        if net.vacant().is_none() { net.failed(i); return Err(ENOBUFS) }
        net.list[i]=Socket{address:Some(here),peer:Some(to),told:false,fin:false,reset:false,shut_rd:false,shut_wr:false,..net.list[i]};
        let started=net.start(i);
        self.pump();
        started?;
        self.origins.connected(i,c.t);
        let s=&mut inet().list[i];
        match s.phase {
            Phase::Connected=>{ s.told=true; Ok(0) }
            Phase::Open=>{ let e=core::mem::take(&mut s.error); Err(if e==0 {ECONNREFUSED} else {e}) }
            _=>Err(if wait {BLOCK} else {EINPROGRESS}),
        }
    }

    // Takes what has arrived, as much as fits. With MSG_WAITALL a waiting
    // call keeps what it has in `progress`, as a terminal write does.
    fn stream_in(&mut self,token:Token,i:usize,iovs:&Iovs,message:usize,wait:bool)->Result<(usize,usize,Option<IpEndpoint>),i64> {
        let s=inet().list[i];
        if iovs.total==0 { return Ok((0,0,None)) }
        let mut done=self.ipc.progress;
        if message&MSG_PEEK!=0 {
            if s.made {
                let out=net::staging();
                let n=inet().stack.tcp_mut(i).peek_slice(&mut out[..iovs.total.min(BUFFER)]).unwrap_or(0);
                if n>0 { iovs.scatter(token,0,&out[..n])?; return Ok((n,n,None)) }
            }
        } else if s.made {
            while done<iovs.total {
                let net=inet();
                let t=net.stack.tcp_mut(i);
                // The peer was told of at least this much room, so only
                // making more than twice that is news to it.
                if t.recv_queue()>BUFFER/2 { net.marks.add(i); }
                if !t.can_recv() {
                    self.pump(); // More may follow now there is room.
                    if !inet().stack.tcp(i).can_recv() { break }
                    continue
                }
                let taken=t.recv(|bytes|{
                    let n=bytes.len().min(iovs.total-done);
                    match iovs.scatter(token,done,&bytes[..n]) { Ok(())=>(n,Ok(n)), Err(e)=>(0,Err(e)) }
                }).map_err(|_|ENOTCONN)?;
                match taken { Ok(n)=>{ done+=n; net.list[i].seen=TAKEN; } Err(e) if done==0=>return Err(e), Err(_)=>break }
            }
            self.pump();
        }
        let s=inet().list[i];
        let ended=s.fin || s.reset || s.shut_rd || s.error!=0;
        if done>0 {
            if message&MSG_WAITALL==0 || done==iovs.total || ended || !wait { return Ok((done,done,None)) }
            self.ipc.progress=done;
            return Err(BLOCK)
        }
        if s.error!=0 { inet().list[i].error=0; return Err(s.error) }
        match s.phase {
            _ if ended=>Ok((0,0,None)),
            Phase::Open|Phase::Listening=>Err(ENOTCONN),
            _=>Err(BLOCK),
        }
    }

    // A waiting write goes out whole, and counts what went so far in
    // `progress`; one that may not wait sends what fits.
    fn stream_out(&mut self,token:Token,i:usize,iovs:&Iovs,wait:bool)->Reply {
        let mut done=self.ipc.progress;
        let failed=|done:usize,e:i64|if done>0 {Ok(done as i64)} else {Err(e)};
        loop {
            let net=inet();
            let s=net.list[i];
            if s.error!=0 {
                if done==0 { net.list[i].error=0; }
                return failed(done,s.error)
            }
            match s.phase {
                Phase::Queued|Phase::Connecting=>return Err(BLOCK),
                Phase::Open|Phase::Listening=>return failed(done,EPIPE),
                Phase::Connected if s.shut_wr || s.reset=>return failed(done,EPIPE),
                _=>(),
            }
            if done==iovs.total { return Ok(done as i64) }
            let t=net.stack.tcp_mut(i);
            if !t.can_send() {
                if !wait && done>0 { return Ok(done as i64) }
                self.ipc.progress=done;
                return Err(BLOCK)
            }
            let sent=t.send(|room|{
                let n=room.len().min(iovs.total-done);
                match iovs.gather(token,done,&mut room[..n]) { Ok(n)=>(n,Ok(n)), Err(e)=>(0,Err(e)) }
            }).map_err(|_|EPIPE)?;
            match sent { Ok(n)=>done+=n, Err(e)=>return failed(done,e) }
            net.marks.add(i);
            self.pump();
        }
    }

    fn datagram_in(&mut self,token:Token,i:usize,iovs:&Iovs,message:usize)->Result<(usize,usize,Option<IpEndpoint>),i64> {
        let net=inet();
        let s=net.list[i];
        if s.error!=0 { net.list[i].error=0; return Err(s.error) }
        let none=if s.shut_rd {Ok((0,0,None))} else {Err(BLOCK)};
        if s.icmp {
            let Some(ch)=s.icmp_rx else { return none };
            let out=net::staging();
            let Some((from,size))=self.ipc.pop_packet(ch as usize,out,message&MSG_PEEK!=0) else { return none };
            let n=size.min(iovs.total);
            iovs.scatter(token,0,&out[..n])?;
            return Ok((n,size,Some(IpEndpoint::new(topology::address(from),0))))
        }
        if !s.made { return none }
        let u=net.stack.udp_mut(i);
        let Ok((bytes,meta))=u.peek() else { return none };
        let (size,from)=(bytes.len(),meta.endpoint);
        let n=size.min(iovs.total);
        iovs.scatter(token,0,&bytes[..n])?;
        if message&MSG_PEEK==0 {
            let _=u.recv();
            net.list[i].seen=TAKEN;
        }
        Ok((n,size,Some(from)))
    }

    fn datagram_out(&mut self,c:&Call,i:usize,iovs:&Iovs,to:Option<(Option<IpAddress>,u16)>,from:Option<IpAddress>)->Reply {
        let net=inet();
        let s=net.list[i];
        if s.error!=0 { net.list[i].error=0; return Err(s.error) }
        if s.shut_wr { return Err(EPIPE) }
        let any=if s.six && s.address.is_none_or(|a|!four(a)) {IpAddress::v6(0,0,0,0,0,0,0,1)} else {IpAddress::v4(127,0,0,1)};
        let to=match to {
            Some((address,port))=>IpEndpoint::new(address.unwrap_or(any),if s.icmp {0} else {port}),
            None=>s.peer.ok_or(EDESTADDRREQ)?,
        };
        if s.icmp {
            if s.address.is_some_and(|a|four(a)!=four(to.addr)) { return Err(ENETUNREACH) }
            let _source=topology::source(s.net,to.addr)?;
            if iovs.total<8 || iovs.total>DATAGRAM { return Err(if iovs.total<8 {EINVAL} else {EMSGSIZE}) }
            if s.port==0 { net.list[i].port=(i as u16).wrapping_add(1024); }
            let id=net.list[i].port;
            let out=&mut net::staging()[..iovs.total];
            iovs.gather(c.token,0,out)?;
            if out[0]==if s.six {128} else {8} && out[1]==0 {
                match topology::travel(s.net,to.addr) {
                    Err(e) if e==ENETUNREACH=>return Err(ENETUNREACH),
                    Err(_)=>(),
                    Ok(_)=>{
                        out[0]=if s.six {129} else {0};
                        out[1]=0; out[2]=0; out[3]=0;
                        out[4..6].copy_from_slice(&id.to_be_bytes());
                        if !s.six {
                            let mut sum=0u32;
                            let mut k=0;
                            while k+1<out.len() { sum+=u16::from_be_bytes([out[k],out[k+1]]) as u32; k+=2; }
                            if k<out.len() { sum+=(out[k] as u32)<<8; }
                            while sum>>16!=0 { sum=(sum&0xffff)+(sum>>16); }
                            out[2..4].copy_from_slice(&(!(sum as u16)).to_be_bytes());
                        }
                        if let Some(ch)=s.icmp_rx {
                            self.ipc.push_packet(ch as usize,&topology::octets(to.addr),out);
                            net.list[i].generation=net.list[i].generation.wrapping_add(1);
                        }
                    }
                }
            }
            return Ok(iovs.total as i64)
        }
        if to.port==0 { return Err(EINVAL) }
        if s.address.is_some_and(|a|four(a)!=four(to.addr)) { return Err(ENETUNREACH) }
        let source=topology::source(s.net,to.addr)?;
        if iovs.total>DATAGRAM { return Err(EMSGSIZE) }
        if from.is_some_and(|a|four(a)!=four(to.addr) || !topology::local(s.net,a)) { return Err(EINVAL) }
        if s.port==0 { net.bind(i,None,0)?; }
        let here=from.or(s.address).unwrap_or(source);
        if loopback(here) && !topology::local(s.net,to.addr) { return Err(EINVAL) }
        let from=IpEndpoint::new(here,net.list[i].port);
        // Linux hears of these from ICMP, and tells connected sockets.
        let mut said=None;
        if flows().rules && self.tables[c.t].dispatcher!=0 && !flows().all().iter().any(|f|f.udp
            && (f.net==s.net && f.from==from && f.to==to || f.at==s.net && f.seen_to==from && f.seen_from==to)) {
            let Some(f)=net.answered(i,from,to) else { return Err(ASK) };
            if f.error<0 { said=Some(f.error); } else { net.remember(f); }
        }
        let lost=said.or_else(||match passage(s.net,true,from,to) {
            Ok((at,seen_from,seen_to))=>net.route(at,&net::Head{udp:true,syn:false,from:seen_from,to:seen_to}).is_none().then_some(ECONNREFUSED),
            Err(_)=>Some(EHOSTUNREACH),
        });
        if let Some(e)=lost {
            // The rules may have somebody else for the next one.
            flows().drop(|f|f.udp && f.net==s.net && f.from==from && f.to==to);
            // One that the rules dropped is just gone.
            if s.peer==Some(to) && e!=ETIMEDOUT { net.list[i].error=e; self.ipc.changed=true; }
            return Ok(iovs.total as i64)
        }
        let out=&mut net::staging()[..iovs.total];
        iovs.gather(c.token,0,out)?;
        let to=smoltcp::socket::udp::UdpMetadata{local_address:Some(here),..to.into()};
        if net.stack.udp_mut(i).send_slice(out,to).is_err() { return Err(BLOCK) }
        net.marks.add(i);
        self.pump();
        Ok(iovs.total as i64)
    }

    fn inet_set(&mut self,token:Token,i:usize,args:[usize;6])->Reply {
        let [_,level,name,value,size,_]=args;
        let mut raw=[0u8;16];
        if size as i32>=0 && size<4 { return Err(EINVAL) }
        let n=size.min(16);
        if !token.read(value,&mut raw[..n]) { return Err(EFAULT) }
        let v=i32::from_le_bytes(raw[..4].try_into().unwrap());
        let on=v!=0;
        let s=&mut inet().list[i];
        match (level,name) {
            (1,2)=>s.reuse=on,
            (1,15)=>s.share=on,
            (1,9)=>s.keep=on,
            (1,6)=>s.broadcast=on,
            (1,13)=>{
                if n<8 { return Err(EINVAL) }
                s.linger=on.then(||u32::from_le_bytes(raw[4..8].try_into().unwrap()));
            }
            (1,20|21|66|67)=>{
                if n<16 { return Err(EINVAL) }
                let (seconds,us)=(word(&raw,0),word(&raw,1));
                if !(0..1_000_000).contains(&us) { return Err(-33) } // EDOM
                s.timeouts[if matches!(name,20|66) {0} else {1}]=if seconds<0 {0} else {seconds.saturating_mul(1_000_000).saturating_add(us)};
            }
            // Sizes, priorities and marks that change nothing here.
            (1,1|5|7|8|10|11|12|18|29|32|33|35|36|46|63|64)=>(),
            (6,1) if !s.udp=>s.nodelay=on,
            (6,2..=10|12|13|18|23|25|30) if !s.udp=>(),
            (0,8)=>s.tells[0]=on,
            (41,49) if s.six=>s.tells[1]=on,
            (0,1|2|6|10|11|12|13|24|33|34)=>(),
            (41,26)=>{
                if !s.six { return Err(ENOPROTOOPT) }
                if s.port!=0 { return Err(EINVAL) }
                s.only6=on;
            }
            (41,16|18|19|23|25|51|66|67) if s.six=>(),
            _=>return Err(ENOPROTOOPT),
        }
        Ok(0)
    }

    fn inet_get(&mut self,token:Token,i:usize,args:[usize;6])->Reply {
        let [_,level,name,value,size,_]=args;
        let mut raw=[0u8;4];
        if !token.read(size,&mut raw) { return Err(EFAULT) }
        let room=i32::from_le_bytes(raw);
        if room<0 { return Err(EINVAL) }
        let s=&mut inet().list[i];
        let mut out=[0u8;16];
        let mut n=4;
        let v:i32=match (level,name) {
            (1,2)=>s.reuse as i32,
            (1,3)=>if s.udp {2} else {1},
            (1,4)=>-core::mem::take(&mut s.error) as i32,
            (1,6)=>s.broadcast as i32,
            (1,7|8)=>BUFFER as i32,
            (1,9)=>s.keep as i32,
            (1,13)=>{ n=8; out[4..8].copy_from_slice(&s.linger.unwrap_or(0).to_le_bytes()); s.linger.is_some() as i32 }
            (1,15)=>s.share as i32,
            (1,20|21|66|67)=>{
                n=16;
                let us=s.timeouts[if matches!(name,20|66) {0} else {1}];
                out[8..].copy_from_slice(&(us%1_000_000).to_le_bytes());
                out[..8].copy_from_slice(&(us/1_000_000).to_le_bytes());
                i32::from_le_bytes(out[..4].try_into().unwrap())
            }
            (1,30)=>(s.phase==Phase::Listening) as i32,
            (1,38)=>if s.udp {17} else {6},
            (1,39)=>if s.six {10} else {2},
            (1,1|5|10|12|29|35|36|46)=>0,
            (6,1) if !s.udp=>s.nodelay as i32,
            (6,2) if !s.udp=>65495-if s.six {20} else {0},
            (6,4) if !s.udp=>7200,
            (6,5) if !s.udp=>75,
            (6,6) if !s.udp=>9,
            (0,1|10..=13|24)=>0,
            (0,2)=>64,
            (0,8)=>s.tells[0] as i32,
            (41,49) if s.six=>s.tells[1] as i32,
            (41,26) if s.six=>s.only6 as i32,
            (41,16) if s.six=>64,
            _=>return Err(ENOPROTOOPT),
        };
        out[..4].copy_from_slice(&v.to_le_bytes());
        let n=n.min(room as usize);
        if n>0 { put(token,value,&out[..n])?; }
        put(token,size,&(n as u32).to_le_bytes())
    }
}
