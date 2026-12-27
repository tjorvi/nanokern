// Where a packet goes between network namespaces. The dispatcher has the
// links, and works out of them which ones share a wire: the two ends of a
// veth pair, or everything on a bridge. What arrives here is a list of
// records, replaced as a whole when anything changes: the addresses of links
// that are up, the routes over them in the order to try them, and which
// namespaces forward. inet.rs asks of every packet that is not for a
// loopback which namespace it ends up in.

use super::*;
use crate::limits::net::{HOPS, RECORDS};
use smoltcp::wire::IpAddress;

const EINVAL: i64 = -22;
const ENETUNREACH: i64 = -101;
const ENOBUFS: i64 = -105;
const EHOSTUNREACH: i64 = -113;

const ADDRESS: u8 = 0;
const ROUTE: u8 = 1;
const FORWARDS: u8 = 2; // prefix is 1 for IPv4, 2 for IPv6, 3 for both

// IPv4 addresses are mapped ones, and their prefixes count from there. No
// gateway or source is all zero. Nothing else is on wire zero. An address
// comes with the number of its link.
#[repr(C)]
#[derive(Clone,Copy)]
struct Record { kind:u8, prefix:u8, _pad:[u8;2], net:u32, wire:u32, link:u32, to:[u8;16], gateway:[u8;16], source:[u8;16] }
const SIZE: usize = size_of::<Record>();
const NONE: Record = Record{kind:ADDRESS,prefix:0,_pad:[0;2],net:0,wire:0,link:0,to:[0;16],gateway:[0;16],source:[0;16]};

static mut TABLE: [Record;RECORDS] = [NONE;RECORDS];
static mut USED: usize = 0;

fn records(kind:u8)->impl Iterator<Item=&'static Record> {
    unsafe { &(&*(&raw const TABLE))[..USED] }.iter().filter(move |r|r.kind==kind)
}

pub(super) fn octets(a:IpAddress)->[u8;16] {
    match a { IpAddress::Ipv4(a)=>a.to_ipv6_mapped().octets(), IpAddress::Ipv6(a)=>a.octets() }
}

pub(super) fn address(a:[u8;16])->IpAddress {
    let a=core::net::Ipv6Addr::from(a);
    a.to_ipv4_mapped().map_or(IpAddress::Ipv6(a),IpAddress::Ipv4)
}

fn four(a:&[u8;16])->bool { a[..12]==[0,0,0,0,0,0,0,0,0,0,0xff,0xff] }

pub(super) fn loopback(a:IpAddress)->bool {
    match a { IpAddress::Ipv4(a)=>a.is_loopback(), IpAddress::Ipv6(a)=>a.is_loopback() }
}

// Replaces the records only after a complete bounded transfer.
pub(super) fn replace(token:Token,address:usize,len:usize)->Reply {
    if !len.is_multiple_of(SIZE) { return Err(EINVAL) }
    if len>RECORDS*SIZE { return Err(ENOBUFS) }
    // Do not partially install invalid snapshots. The worker is single
    // threaded and swaps the routing view between requests.
    static mut STAGED: [Record;RECORDS] = [NONE;RECORDS];
    let raw=unsafe { core::slice::from_raw_parts_mut((&raw mut STAGED).cast::<u8>(),len) };
    copy(token,address,raw,false)?;
    let next=unsafe { &(&*(&raw const STAGED))[..len/SIZE] };
    if next.iter().any(|r| !matches!(r.kind,ADDRESS|ROUTE|FORWARDS) || r.prefix>128) { return Err(EINVAL) }
    unsafe {
        (&mut *(&raw mut TABLE))[..next.len()].copy_from_slice(next);
        USED=next.len();
    }
    Ok(0)
}

// Whether an address is one of the namespace's own. All of 127/8 is, with
// the loopback up, and the first namespace's always is.
pub(super) fn local(net:u32,a:IpAddress)->bool {
    if NetworkContext::is_private(net) { return loopback(a) }
    if loopback(a) && net==0 { return true }
    let one=if loopback(a) && matches!(a,IpAddress::Ipv4(_)) { IpAddress::v4(127,0,0,1) } else { a };
    let one=octets(one);
    records(ADDRESS).any(|r|r.net==net && r.to==one)
}

// The number of the link that has an address; the loopback's is 1.
pub(super) fn link(net:u32,a:IpAddress)->u32 {
    if NetworkContext::is_private(net) { return 1 }
    let one=octets(a);
    records(ADDRESS).find(|r|r.net==net && r.to==one).map_or(1,|r|r.link)
}

fn route(net:u32,to:&[u8;16])->Option<&'static Record> {
    if NetworkContext::is_private(net) { return None }
    let value=u128::from_be_bytes(*to);
    records(ROUTE).find(|r|{
        let mask=if r.prefix==0 {0} else {!0u128<<(128-r.prefix as u32)};
        r.net==net && four(&r.to)==four(to) && (u128::from_be_bytes(r.to)^value)&mask==0
    })
}

// The address a packet to another one starts from.
pub(super) fn source(net:u32,to:IpAddress)->Result<IpAddress,i64> {
    if local(net,to) {
        if !loopback(to) { return Ok(to) }
        return Ok(match to { IpAddress::Ipv4(_)=>IpAddress::v4(127,0,0,1), _=>to })
    }
    if loopback(to) { return Err(ENETUNREACH) }
    let from=route(net,&octets(to)).ok_or(ENETUNREACH)?.source;
    if from==[0;16] { return Err(ENETUNREACH) }
    Ok(address(from))
}

// The namespace a packet to an address arrives in. It goes over the wire of
// the best route to whoever there has the address, or the gateway's, which
// sends it on from its own namespace.
pub(super) fn travel(from:u32,to:IpAddress)->Result<u32,i64> {
    let mut net=from;
    if loopback(to) { return if local(net,to) {Ok(net)} else {Err(ENETUNREACH)} }
    let wide=octets(to);
    for hop in 0..HOPS {
        if local(net,to) { return Ok(net) }
        let family=if four(&wide) {1} else {2};
        if hop>0 && !records(FORWARDS).any(|r|r.net==net && r.prefix&family!=0) { return Err(EHOSTUNREACH) }
        let r=route(net,&wide).ok_or(if hop==0 {ENETUNREACH} else {EHOSTUNREACH})?;
        let next=if r.gateway==[0;16] {wide} else {r.gateway};
        net=records(ADDRESS).find(|a|a.wire==r.wire && a.wire!=0 && a.net!=net && a.to==next).ok_or(EHOSTUNREACH)?.net;
    }
    Err(EHOSTUNREACH)
}

#[derive(Clone,Copy)]
pub(super) struct Iface {
    pub name:[u8;16],
    pub link:u32,
    pub ipv4:Option<([u8;4],u8)>,
    pub mtu:u32,
    pub flags:u32,
}

fn default_lo()->Iface {
    let mut name=[0u8;16];
    name[..2].copy_from_slice(b"lo");
    Iface{name,link:1,ipv4:Some(([127,0,0,1],8)),mtu:65536,flags:0x49}
}

fn record_iface(r:&Record)->Iface {
    let mut name=r.source;
    name[15]=0;
    if name[0]==0 && r.link==1 { name[..2].copy_from_slice(b"lo"); }
    let mtu=u32::from_le_bytes(r.gateway[0..4].try_into().unwrap());
    let flags=u32::from_le_bytes(r.gateway[4..8].try_into().unwrap());
    let ipv4=if four(&r.to) { Some(([r.to[12],r.to[13],r.to[14],r.to[15]],r.prefix)) } else { None };
    Iface{name,link:r.link,ipv4,mtu:if mtu==0 {65536} else {mtu},flags:if flags==0 {0x49} else {flags}}
}

// Visits every ADDRESS record in `net` (with a built-in `lo` for net 0 before
// the dispatcher publishes its topology).
pub(super) fn each_iface(net:u32,mut f:impl FnMut(Iface)) {
    if NetworkContext::is_private(net) { return f(default_lo()) }
    let mut any=false;
    for r in records(ADDRESS).filter(|r|r.net==net) {
        any=true;
        f(record_iface(r));
    }
    if !any && net==0 { f(default_lo()); }
}

pub(super) fn find_iface_by_name(net:u32,want:&[u8])->Option<Iface> {
    let mut found:Option<Iface>=None;
    each_iface(net,|iface|{
        let n=iface.name.iter().position(|&b|b==0).unwrap_or(16);
        if &iface.name[..n]==want {
            if found.is_none() || (found.unwrap().ipv4.is_none() && iface.ipv4.is_some()) { found=Some(iface); }
        }
    });
    found
}

pub(super) fn find_iface_by_index(net:u32,link:u32)->Option<Iface> {
    let mut found=None;
    each_iface(net,|iface| if iface.link==link && found.is_none() { found=Some(iface); });
    found
}
