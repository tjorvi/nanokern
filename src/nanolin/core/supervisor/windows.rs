// Linux owns the shape of each call. The service owns only its end of
// the transfer. No window is granted for an unrecognised call.
use crate::abi::{Message, Peer, Request};
use crate::limits::ipc::{BUFFERS_PER_CALL, WINDOW_SLOTS};
use crate::{limits::native::TRANSFER_BYTES, load::PAGE};

pub const UNAME: (usize, usize) = (0, 6 * 65);
const EINVAL: usize = (-22isize) as usize;
const EFAULT: usize = (-14isize) as usize;
const ENAMETOOLONG: usize = (-36isize) as usize;

// Never expose bytes beyond the terminator, even when another thread
// is changing the string. Copy out of the same snapshot that was scanned.
fn path(req: &Request, peer: &Peer, buffer: usize, capacity: usize) -> usize {
    if !matches!(peer.number, 48 | 56 | 79 | 291 | 439) || capacity == 0 {
        return EINVAL;
    }
    let address = peer.args[1];
    let mut name = [0u8; 4096]; // Linux PATH_MAX
    let limit = capacity.min(name.len());
    let mut start = 0;
    while start < limit {
        let Some(at) = address.checked_add(start) else {
            return EFAULT;
        };
        let end = limit.min(start + PAGE - at % PAGE);
        if !peer.read(at, &mut name[start..end]) {
            return EFAULT;
        }
        if let Some(n) = name[start..end].iter().position(|&b| b == 0) {
            let length = start + n + 1;
            return if req.token.write(buffer, &name[..length]) {
                length
            } else {
                EFAULT
            };
        }
        start = end;
    }
    ENAMETOOLONG
}

// Take indirect bounds before the first transfer. Subsequent writes (even
// to an overlapping iovec or socklen) cannot widen a service's authority.
#[derive(Clone, Copy)]
struct Shape {
    stamp: (usize, usize),
    header: [u8; 56],
    vectors: [[u8; 16]; BUFFERS_PER_CALL],
    count: usize,
    room: usize,
}
const EMPTY: Shape = Shape {
    stamp: (0, 0),
    header: [0; 56],
    vectors: [[0; 16]; BUFFERS_PER_CALL],
    count: 0,
    room: 0,
};
#[unsafe(link_section = ".windows")]
static mut SHAPES: [Shape; WINDOW_SLOTS] = [EMPTY; WINDOW_SLOTS];

fn word(b: &[u8], offset: usize) -> usize {
    usize::from_le_bytes(b[offset..offset + 8].try_into().unwrap())
}

fn shape(req: &Request, p: &Peer) -> Option<&'static Shape> {
    let stamp = (req.token.sender(), req.args[0]);
    let slot = crate::signal::thread_slot(p.tid)?;
    let s = unsafe { &mut *(&raw mut SHAPES[slot]) };
    if stamp == s.stamp {
        return Some(s);
    }
    s.stamp = (0, 0);
    let [_, b, c, _, e, f] = p.args;
    let (address, count) = match p.number {
        29 => {
            if !p.read(c, &mut s.header[..16]) { return None; }
            s.room = i32::from_le_bytes(s.header[..4].try_into().unwrap()).max(0) as usize;
            (0, 0)
        }
        65 | 66 => (b, c),
        211 | 212 => {
            if !p.read(b, &mut s.header) {
                return None;
            }
            (word(&s.header, 16), word(&s.header, 24))
        }
        _ => {
            let length = match p.number {
                207 => f,
                209 => e,
                _ => c,
            };
            let mut room = [0; 4];
            if !p.read(length, &mut room) {
                return None;
            }
            s.room = u32::from_le_bytes(room) as usize;
            (0, 0)
        }
    };
    if count > 1024 {
        return None;
    } // Linux IOV_MAX
    s.count = count.min(BUFFERS_PER_CALL);
    if s.count != 0 && !p.read(address, s.vectors[..s.count].as_flattened_mut()) {
        return None;
    }
    s.stamp = stamp;
    Some(s)
}

fn allows(req: &Request, p: &Peer, address: usize, len: usize, write: bool) -> bool {
    let within = |base: usize, size: usize| {
        base != 0
            && address
                .checked_sub(base)
                .and_then(|n| n.checked_add(len))
                .is_some_and(|n| n <= size)
    };
    let [a, b, c, d, e, f] = p.args;
    match (p.number, write) {
        (64, false) | (63, true) => within(b, c),
        // The VFS has already validated the dispatcher and the binding.
        (25, _) if b == crate::network_routes::CONTROL_FCNTL => {
            use crate::network_routes::*;
            matches!((c, write), (SOCKETS_VIEW, true) | (TOPOLOGY | VERDICT, false)) && within(e, f)
        }
        (29, true) if matches!(b, 0x5411 | 0x541b) => within(c, 4),
        (29, _) if matches!(b, 0x8910 | 0x8913 | 0x8915 | 0x891b | 0x8921 | 0x8933) => within(c, 40),
        (29, _) if b == 0x8912 => {
            let Some(s) = shape(req, p) else { return false };
            within(c, 16) || write && within(word(&s.header, 8), s.room)
        }
        (200 | 203, false) => within(b, c.min(128)),
        (206, false) => within(b, c) || within(e, f.min(128)),
        (207, true) if within(b, c) && e == 0 => true,
        (161 | 162, false) => within(a, b.min(64)),
        (208, false) => within(d, e.min(16)),
        (202 | 204 | 205 | 207 | 209 | 242, _) => {
            let (name, size, cap) = match p.number {
                207 => (e, f, 128),
                209 => (d, e, 16),
                _ => (b, c, 128),
            };
            if name == 0 {
                return false;
            }
            let Some(s) = shape(req, p) else { return false };
            within(size, 4)
                || write && (within(name, s.room.min(cap)) || p.number == 207 && within(b, c))
        }
        (65 | 66 | 211 | 212, _) => {
            let Some(s) = shape(req, p) else { return false };
            let output = matches!(p.number, 65 | 212);
            let mut list = b;
            if p.number >= 211 {
                let h = &s.header;
                if !write && within(b, h.len()) {
                    return true;
                }
                if write
                    && output
                    && [(8, 4), (40, 8), (48, 4)].iter().any(|&(offset, size)| {
                        b.checked_add(offset).is_some_and(|base| within(base, size))
                    })
                {
                    return true;
                }
                if output == write
                    && (within(word(h, 0), (word(h, 8) as u32 as usize).min(128))
                        || within(word(h, 32), word(h, 40)))
                {
                    return true;
                }
                list = word(h, 16);
            }
            !write && within(list, s.count * 16)
                || write == output
                    && s.vectors[..s.count]
                        .iter()
                        .any(|v| within(word(v, 0), word(v, 8)))
        }
        _ => false,
    }
}

fn transfer(req: &Request) -> usize {
    let [_, address, buffer, len, option, _] = req.args;
    let Some(peer) = req.token.peer() else {
        return EINVAL;
    };
    if req.number == 3917 {
        match address as isize {
            -32 => {
                let flags = match peer.number {
                    64 | 66 => 0,
                    206 => peer.args[3],
                    211 => peer.args[2],
                    _ => return EINVAL,
                };
                if flags & 0x4000 == 0 {
                    crate::signal::notice([0, 13, peer.tid, 0]);
                }
            }
            -4 => {
                return if peer.forward_check(crate::handoff::INTERRUPTED) {
                    0
                } else {
                    EINVAL
                };
            }
            _ => return EINVAL,
        }
        return if peer.reply(address) { 0 } else { EINVAL };
    }
    if req.number == 3909 && option == 1 {
        return path(req, &peer, buffer, len);
    }
    if len > TRANSFER_BYTES || option != 0 {
        return EINVAL;
    }
    if req.number == 3908 {
        let (arg, size) = match peer.number {
            79 => (2, 128), // AArch64 struct stat
            160 => UNAME,
            291 => (4, 256), // struct statx
            _ => return EINVAL,
        };
        if len != size || address != 0 {
            return EINVAL;
        }
        return peer.transfer(peer.args[arg], buffer, size, true, Some(0));
    }
    let write = req.number == 3910;
    if !allows(req, &peer, address, len, write) {
        return EINVAL;
    }
    peer.transfer(address, buffer, len, write, None)
}

pub fn handle(req: Request) -> Message {
    req.token.reply_and_receive(transfer(&req), &[])
}
