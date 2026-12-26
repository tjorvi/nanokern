// In-process datagram provider. The caller reserves a slot and selects
// its network and port. The shared link drives ingress and egress for
// both transports. No Linux flags, descriptors or guest pointers here.
use super::{Stack, buffer, MaybeUninit};
use crate::limits::net::{DATAGRAMS, SOCKETS};
use core::net::{IpAddr, SocketAddr};
use smoltcp::socket::udp;
use smoltcp::wire::IpListenEndpoint;

pub(in super::super) struct Datagram<'a> {
    pub bytes: &'a [u8],
    pub from: SocketAddr,
    pub local: Option<IpAddr>,
}

impl Stack {
    // Create lazily on explicit bind or the first send/connect.
    pub(in super::super) fn open_udp(&mut self,i:usize,address:Option<IpAddr>,port:u16)->bool {
        // Empty records are not all zeros, and would fill the program's file.
        static mut RECORDS:MaybeUninit<[[[udp::PacketMetadata;DATAGRAMS];2];SOCKETS]>=MaybeUninit::uninit();
        let [rx,tx]=unsafe {
            let own=(&raw mut RECORDS).cast::<[[udp::PacketMetadata;DATAGRAMS];2]>().add(i);
            own.write([[udp::PacketMetadata::EMPTY;DATAGRAMS];2]);
            &mut *own
        };
        self.handles[i]=Some(self.sets[i].add(udp::Socket::new(
            udp::PacketBuffer::new(rx.as_mut_slice(),buffer(i,0)),udp::PacketBuffer::new(tx.as_mut_slice(),buffer(i,1)))));
        let local=IpListenEndpoint{addr:address.map(Into::into),port};
        if self.datagram(i).bind(local).is_ok() { return true }
        self.remove(i);
        false
    }

    fn datagram(&mut self,i:usize)->&mut udp::Socket<'static> {
        self.sets[i].get_mut(self.handles[i].unwrap())
    }

    pub(in super::super) fn send_udp(&mut self,i:usize,from:IpAddr,to:SocketAddr,bytes:&[u8])->bool {
        let endpoint=smoltcp::wire::IpEndpoint::from(to);
        let meta=udp::UdpMetadata{local_address:Some(from.into()),..endpoint.into()};
        self.datagram(i).send_slice(bytes,meta).is_ok()
    }

    // A failed guest copy or MSG_PEEK must leave the head in place.
    pub(in super::super) fn peek_udp(&mut self,i:usize)->Option<Datagram<'_>> {
        let (bytes,meta)=self.datagram(i).peek().ok()?;
        Some(Datagram{bytes,from:meta.endpoint.into(),local:meta.local_address.map(Into::into)})
    }

    pub(in super::super) fn consume_udp(&mut self,i:usize) {
        let _=self.datagram(i).recv();
    }

    // An empty datagram is readable even when the byte count is zero.
    pub(in super::super) fn udp_queue(&self,i:usize)->(usize,bool) {
        let socket=self.sets[i].get::<udp::Socket>(self.handles[i].unwrap());
        (socket.recv_queue(),socket.can_recv())
    }

    pub(in super::super) fn close_udp(&mut self,i:usize) { self.remove(i) }
}
