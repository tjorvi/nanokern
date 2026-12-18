//! DNS for a VM without a network: every name is the gateway. What a name
//! leads to outside is the provider's business, and nothing is asked there.
use std::io;
use std::net::{Ipv4Addr, UdpSocket};

pub fn serve(address: Ipv4Addr) -> io::Result<()> {
    let socket = UdpSocket::bind((address, 53))?;
    std::thread::Builder::new().name("names".into()).spawn(move || {
        let mut query = [0; 512];
        loop {
            let Ok((n, from)) = socket.recv_from(&mut query) else { continue };
            if let Some(reply) = answer(&query[..n], address) { let _ = socket.send_to(&reply, from); }
        }
    })?;
    Ok(())
}

// An address for questions about IPv4 and no records for any other, so that
// nobody waits for IPv6. Nothing for what is not one question.
fn answer(query: &[u8], address: Ipv4Addr) -> Option<Vec<u8>> {
    let head: &[u8; 12] = query.first_chunk()?;
    if head[2] & 0xf8 != 0 || head[4..6] != [0, 1] { return None }
    let mut at = 12;
    let mut name = Vec::new();
    loop {
        let length = *query.get(at)? as usize;
        if length == 0 { break }
        if length > 63 { return None }
        name.extend(query.get(at + 1..at + 1 + length)?.to_ascii_lowercase());
        name.push(b'.');
        at += 1 + length;
    }
    let question = query.get(12..at + 5)?;
    let wanted = question[question.len() - 4..] == [0, 1, 0, 1];
    let address = if name == b"localhost." || name.ends_with(b".localhost.") { Ipv4Addr::LOCALHOST } else { address };
    let mut reply = vec![head[0], head[1], 0x80 | head[2] & 1, 0x80, 0, 1, 0, wanted as u8, 0, 0, 0, 0];
    reply.extend(question);
    if wanted {
        reply.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]); // The name above, for a minute.
        reply.extend(address.octets());
    }
    Some(reply)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers() {
        let ask = |kind: u8| [&b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03Npm\x02js\x00\x00"[..], &[kind, 0, 1]].concat();
        let gateway = Ipv4Addr::new(127, 0, 0, 80);
        let reply = answer(&ask(1), gateway).unwrap();
        assert_eq!(&reply[..8], b"\x12\x34\x81\x80\x00\x01\x00\x01");
        assert!(reply.ends_with(&[0, 4, 127, 0, 0, 80]));
        let reply = answer(&ask(28), gateway).unwrap();
        assert_eq!((reply[7], reply.len()), (0, ask(28).len()));
        for n in 0..ask(1).len() { assert!(answer(&ask(1)[..n], gateway).is_none(), "{n}"); }
        assert!(answer(&[0xff; 64], gateway).is_none());
    }
}
