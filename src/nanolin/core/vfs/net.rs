// The TCP/IP stack: smoltcp over a loopback link, with no Linux semantics
// (those are inet.rs). Sending queues a whole IP packet on the link and
// receiving takes the oldest, so driving the stack until the link is empty
// and no socket has more to say finishes everything that can happen. With
// nothing to lose or delay a packet, nothing waits for a timer.
//
// smoltcp looks through a whole socket set for every packet it takes or
// sends. Here each socket has a set of its own, and inet.rs says which one a
// packet is for, so idle sockets cost nothing.

use super::*;
use core::mem::MaybeUninit;
use smoltcp::iface::{Config, Interface, PollResult, SocketHandle, SocketSet, SocketStorage};
use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpListenEndpoint};

pub(super) use crate::limits::net::{BUFFER_BYTES as BUFFER, SOCKETS};
use crate::limits::net::DATAGRAMS;
const FRAME: usize = 65536;
const FRAMES: usize = 8;

// The grant before the channels' rings, where the page cache is with the
// service: the sockets' buffers, the link's frames and one for staging a copy.
pub(super) const MEMORY: usize = 0x1a00_0000;
const LINK: usize = MEMORY+SOCKETS*2*BUFFER;
const STAGING: usize = LINK+FRAMES*FRAME;
const _: () = assert!(STAGING+FRAME<=ipc::BUFFERS);

fn frame(k:usize)->&'static mut [u8] { area(GRANT+LINK+k*FRAME,FRAME) }
pub(super) fn staging()->&'static mut [u8] { area(GRANT+STAGING,FRAME) }
fn buffer(i:usize,half:usize)->&'static mut [u8] { area(GRANT+MEMORY+(2*i+half)*BUFFER,BUFFER) }

// Each packet keeps the mark that was set when it was sent.
struct Link { first:usize, count:usize, lengths:[u16;FRAMES], marks:[u32;FRAMES], mark:u32 }
struct Received(usize,usize);
struct Sending<'a>(&'a mut Link);

impl RxToken for Received {
    fn consume<R,F:FnOnce(&[u8])->R>(self,f:F)->R { f(&frame(self.0)[..self.1]) }
}

impl TxToken for Sending<'_> {
    fn consume<R,F:FnOnce(&mut [u8])->R>(self,len:usize,f:F)->R {
        let k=(self.0.first+self.0.count)%FRAMES;
        self.0.lengths[k]=len as u16;
        self.0.marks[k]=self.0.mark;
        self.0.count+=1;
        f(&mut frame(k)[..len])
    }
}

impl Device for Link {
    type RxToken<'a>=Received;
    type TxToken<'a>=Sending<'a>;

    // One frame always stays free, for the reply to a packet whose own
    // frame is still being read.
    fn receive(&mut self,_:Instant)->Option<(Received,Sending<'_>)> {
        if self.count==0 { return None }
        let k=self.first;
        self.skip();
        Some((Received(k,self.lengths[k] as usize),Sending(self)))
    }

    fn transmit(&mut self,_:Instant)->Option<Sending<'_>> {
        (self.count<FRAMES-1).then_some(Sending(self))
    }

    fn capabilities(&self)->DeviceCapabilities {
        let mut caps=DeviceCapabilities::default();
        caps.medium=Medium::Ip;
        caps.max_transmission_unit=FRAME-1;
        // The link is memory.
        caps.checksum=ChecksumCapabilities::ignored();
        caps
    }
}

impl Link {
    fn skip(&mut self) { self.first=(self.first+1)%FRAMES; self.count-=1; }
}

type Set = SocketSet<'static>;
pub(super) struct Stack { iface:Interface, sets:[Set;SOCKETS], nobody:Set, handles:[Option<SocketHandle>;SOCKETS], link:Link }

// What says which socket a packet is for.
pub(super) struct Head { pub udp:bool, pub syn:bool, pub from:IpEndpoint, pub to:IpEndpoint }


pub(super) fn now()->Instant {
    let hz:u64;
    unsafe { asm!("mrs {}, cntfrq_el0",out(reg) hz,options(nomem,nostack)); }
    Instant::from_micros((counter() as u128*1_000_000/hz as u128) as i64)
}

impl Stack {
    pub fn new()->Stack {
        static mut STORAGE:MaybeUninit<[[SocketStorage<'static>;1];SOCKETS]>=MaybeUninit::uninit();
        for i in 0..SOCKETS { unsafe { (&raw mut STORAGE).cast::<[SocketStorage;1]>().add(i).write([SocketStorage::EMPTY]); } }
        let mut link=Link{first:0,count:0,lengths:[0;FRAMES],marks:[0;FRAMES],mark:0};
        let mut config=Config::new(HardwareAddress::Ip);
        config.random_seed=counter() as u64;
        let mut iface=Interface::new(config,&mut link,now());
        iface.update_ip_addrs(|list|{
            let _=list.push(IpCidr::new(IpAddress::v4(127,0,0,1),8));
            let _=list.push(IpCidr::new(IpAddress::v6(0,0,0,0,0,0,0,1),128));
        });
        // Any address may be somebody's here. Whose, and what to let in, is
        // inet.rs's to say. Without a route nothing would leave.
        iface.set_any_ip(true);
        let routes=iface.routes_mut();
        let _=routes.add_default_ipv4_route(smoltcp::wire::Ipv4Address::new(127,0,0,1));
        let _=routes.add_default_ipv6_route(smoltcp::wire::Ipv6Address::LOCALHOST);
        let mut storage=unsafe { (&mut *(&raw mut STORAGE)).assume_init_mut() }.iter_mut();
        let sets=core::array::from_fn(|_|SocketSet::new(storage.next().unwrap().as_mut_slice()));
        Stack{iface,sets,nobody:SocketSet::new(&mut [][..]),handles:[None;SOCKETS],link}
    }

    pub fn add_tcp(&mut self,i:usize) {
        let mut s=tcp::Socket::new(tcp::SocketBuffer::new(buffer(i,0)),tcp::SocketBuffer::new(buffer(i,1)));
        // Nothing drives the stack later, so nothing may wait.
        s.set_ack_delay(None);
        s.set_nagle_enabled(false);
        self.handles[i]=Some(self.sets[i].add(s));
    }

    pub fn add_udp(&mut self,i:usize) {
        // Empty records are not all zeros, and would fill the program's file.
        static mut RECORDS:MaybeUninit<[[[udp::PacketMetadata;DATAGRAMS];2];SOCKETS]>=MaybeUninit::uninit();
        let [rx,tx]=unsafe {
            let own=(&raw mut RECORDS).cast::<[[udp::PacketMetadata;DATAGRAMS];2]>().add(i);
            own.write([[udp::PacketMetadata::EMPTY;DATAGRAMS];2]);
            &mut *own
        };
        self.handles[i]=Some(self.sets[i].add(udp::Socket::new(
            udp::PacketBuffer::new(rx.as_mut_slice(),buffer(i,0)),udp::PacketBuffer::new(tx.as_mut_slice(),buffer(i,1)))));
    }

    pub fn remove(&mut self,i:usize) { if let Some(h)=self.handles[i].take() { self.sets[i].remove(h); } }
    pub fn tcp(&self,i:usize)->&tcp::Socket<'static> { self.sets[i].get(self.handles[i].unwrap()) }
    pub fn tcp_mut(&mut self,i:usize)->&mut tcp::Socket<'static> { self.sets[i].get_mut(self.handles[i].unwrap()) }
    pub fn udp(&self,i:usize)->&udp::Socket<'static> { self.sets[i].get(self.handles[i].unwrap()) }
    pub fn udp_mut(&mut self,i:usize)->&mut udp::Socket<'static> { self.sets[i].get_mut(self.handles[i].unwrap()) }

    pub fn connect(&mut self,i:usize,to:IpEndpoint,from:IpListenEndpoint)->bool {
        let h=self.handles[i].unwrap();
        self.sets[i].get_mut::<tcp::Socket>(h).connect(self.iface.context(),to,from).is_ok()
    }

    pub fn waiting(&self)->bool { self.link.count>0 }

    // The next packet's, unless it is neither TCP nor UDP.
    pub fn head(&self)->Option<Head> {
        if !self.waiting() { return None }
        let p=&frame(self.link.first)[..self.link.lengths[self.link.first] as usize];
        let (protocol,body,from,to)=match p.first()?>>4 {
            4 if p.len()>=20=>{
                let at=|k:usize|IpAddress::v4(p[k],p[k+1],p[k+2],p[k+3]);
                (p[9],(p[0]&15) as usize*4,at(12),at(16))
            }
            6 if p.len()>=40=>{
                let at=|k:usize|IpAddress::Ipv6(<[u8;16]>::try_from(&p[k..k+16]).unwrap().into());
                (p[6],40,at(8),at(24))
            }
            _=>return None,
        };
        if !matches!(protocol,6|17) { return None }
        let h=p.get(body..)?;
        let port=|k:usize|Some(u16::from_be_bytes([*h.get(k)?,*h.get(k+1)?]));
        // SYN without ACK asks for a connection.
        let syn=protocol==6 && h.get(13)?&0x12==2;
        Some(Head{udp:protocol==17,syn,from:IpEndpoint::new(from,port(0)?),to:IpEndpoint::new(to,port(2)?)})
    }

    pub fn skip(&mut self) { self.link.skip(); }

    // Marks what is sent from now on, and says how the next packet is.
    pub fn mark(&mut self,mark:u32) { self.link.mark=mark; }
    pub fn marked(&self)->u32 { self.link.marks[self.link.first] }

    // Gives the next packet, which head took apart, other addresses of the
    // same family. Nothing here has checksums.
    pub fn rewrite(&mut self,from:IpEndpoint,to:IpEndpoint) {
        let p=frame(self.link.first);
        let (at,body)=if p[0]>>4==4 {(12,(p[0]&15) as usize*4)} else {(8,40)};
        for (k,end) in [from,to].iter().enumerate() {
            match end.addr {
                IpAddress::Ipv4(a)=>p[at+4*k..at+4*k+4].copy_from_slice(&a.octets()),
                IpAddress::Ipv6(a)=>p[at+16*k..at+16*k+16].copy_from_slice(&a.octets()),
            }
            p[body+2*k..body+2*k+2].copy_from_slice(&end.port.to_be_bytes());
        }
    }

    // Gives the next packet to a socket, or has it refused.
    pub fn ingress(&mut self,to:Option<usize>) {
        let set=match to { Some(i)=>&mut self.sets[i], None=>&mut self.nobody };
        self.iface.poll_ingress_single(now(),&mut self.link,set);
    }

    // Lets a socket send. False if it had nothing to. The link should be
    // empty, as a full one would look the same.
    pub fn egress(&mut self,i:usize)->bool {
        self.iface.poll_egress(now(),&mut self.link,&mut self.sets[i])!=PollResult::None
    }
}
