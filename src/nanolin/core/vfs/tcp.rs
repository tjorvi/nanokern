// One transport socket per slot. The adapter manages the listening queue
// and gives each incoming connection a slot before delivering its SYN.
use super::{Stack, buffer};
use core::net::{IpAddr, SocketAddr};
use smoltcp::socket::tcp;
use smoltcp::wire::{IpEndpoint, IpListenEndpoint};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in super::super) enum TcpState {
    Closed, Listen, SynSent, SynReceived, Established, FinWait1,
    FinWait2, CloseWait, Closing, LastAck, TimeWait,
}

pub(in super::super) struct Status {
    pub state: TcpState,
    pub rx: usize,
    pub tx: usize,
    pub capacity: usize,
    pub detached: bool,
}

impl Stack {
    fn open_stream(&mut self, i: usize) {
        let mut socket = tcp::Socket::new(tcp::SocketBuffer::new(buffer(i, 0)),
                                          tcp::SocketBuffer::new(buffer(i, 1)));
        // The shared link has no delayed work.
        socket.set_ack_delay(None);
        socket.set_nagle_enabled(false);
        self.handles[i] = Some(self.sets[i].add(socket));
    }

    fn stream(&self, i: usize) -> &tcp::Socket<'static> {
        self.sets[i].get(self.handles[i].unwrap())
    }

    fn stream_mut(&mut self, i: usize) -> &mut tcp::Socket<'static> {
        self.sets[i].get_mut(self.handles[i].unwrap())
    }

    pub(in super::super) fn connect_tcp(&mut self, i: usize, address: Option<IpAddr>, port: u16, to: SocketAddr) -> bool {
        self.open_stream(i);
        let local = IpListenEndpoint { addr: address.map(Into::into), port };
        let socket = self.sets[i].get_mut::<tcp::Socket>(self.handles[i].unwrap());
        socket.connect(self.iface.context(), IpEndpoint::from(to), local).is_ok()
    }

    pub(in super::super) fn listen_tcp(&mut self, i: usize, local: SocketAddr) -> bool {
        self.open_stream(i);
        self.stream_mut(i).listen(IpEndpoint::from(local)).is_ok()
    }

    pub(in super::super) fn tcp_status(&self, i: usize) -> Status {
        use tcp::State as S;
        let socket = self.stream(i);
        let state = match socket.state() {
            S::Closed => TcpState::Closed,
            S::Listen => TcpState::Listen,
            S::SynSent => TcpState::SynSent,
            S::SynReceived => TcpState::SynReceived,
            S::Established => TcpState::Established,
            S::FinWait1 => TcpState::FinWait1,
            S::FinWait2 => TcpState::FinWait2,
            S::CloseWait => TcpState::CloseWait,
            S::Closing => TcpState::Closing,
            S::LastAck => TcpState::LastAck,
            S::TimeWait => TcpState::TimeWait,
        };
        Status { state, rx: socket.recv_queue(), tx: socket.send_queue(),
                 capacity: socket.send_capacity(), detached: socket.remote_endpoint().is_none() }
    }

    pub(in super::super) fn finish_tcp(&mut self, i: usize) {
        self.stream_mut(i).close();
    }

    pub(in super::super) fn reset_tcp(&mut self, i: usize) {
        self.stream_mut(i).abort();
    }

    pub(in super::super) fn peek_tcp(&mut self, i: usize, out: &mut [u8]) -> usize {
        self.stream_mut(i).peek_slice(out).unwrap_or(0)
    }

    pub(in super::super) fn can_send_tcp(&self, i: usize) -> bool {
        self.stream(i).can_send()
    }

    // Borrow the ring directly. A failed copy commits zero bytes, and
    // the caller retains its own error type. None means the stream closed.
    pub(in super::super) fn receive_tcp<E>(&mut self, i: usize, limit: usize,
        copy: impl FnOnce(&[u8]) -> Result<(), E>) -> Option<Result<usize, E>> {
        self.stream_mut(i).recv(|bytes| {
            let n = bytes.len().min(limit);
            match copy(&bytes[..n]) {
                Ok(()) => (n, Ok(n)),
                Err(e) => (0, Err(e)),
            }
        }).ok()
    }

    pub(in super::super) fn send_tcp<E>(&mut self, i: usize, limit: usize,
        copy: impl FnOnce(&mut [u8]) -> Result<usize, E>) -> Option<Result<usize, E>> {
        self.stream_mut(i).send(|room| {
            let n = room.len().min(limit);
            match copy(&mut room[..n]) {
                Ok(sent) => (sent, Ok(sent)),
                Err(e) => (0, Err(e)),
            }
        }).ok()
    }
}
