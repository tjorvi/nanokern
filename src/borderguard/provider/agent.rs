// A private local service selected by the launcher. No guest-controlled
// destination or headers cross this boundary. Never forward it upstream.
use nano_http::{
    Exchange,
    limits::agent::{FRAME_BYTES, IO_SECONDS},
};
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

fn frame(reader: impl Read) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.take(FRAME_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > FRAME_BYTES {
        return Err(io::Error::other("oversize agent frame"));
    }
    Ok(bytes)
}

pub fn relay(socket: &Path, exchange: Exchange, layers: &crate::layers::Layers) -> io::Result<()> {
    let request = frame(&exchange)?;
    let reply = match layers.check(&request)? {
        Ok(request) => forward(socket, &request)?,
        Err(denial) => denial,
    };
    let len = reply.len().to_string();
    exchange.respond(
        200,
        &[
            ("content-type", b"application/json"),
            ("content-length", len.as_bytes()),
        ],
    )?;
    (&exchange).write_all(&reply)?;
    exchange.finish();
    Ok(())
}

fn forward(socket: &Path, request: &[u8]) -> io::Result<Vec<u8>> {
    let mut stream = UnixStream::connect(socket)?;
    let timeout = Some(Duration::from_secs(IO_SECONDS));
    stream.set_read_timeout(timeout)?;
    stream.set_write_timeout(timeout)?;
    stream.write_all(request)?;
    stream.shutdown(Shutdown::Write)?;
    frame(stream)
}

// Use only the access grant. Nanoagent owns refresh and the
// next launch reads the replacement. No auth.json enters the guest.
pub fn codex(directory: &Path) -> io::Result<borderguard_host::upstream::Secret> {
    let auth: serde_json::Value =
        serde_json::from_slice(&std::fs::read(directory.join("codex/auth.json"))?)?;
    let token = auth["tokens"]["access_token"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| io::Error::other("no Codex access grant"))?;
    bearer("chatgpt.com", token)
}

pub fn bearer(authority: &str, token: &str) -> io::Result<borderguard_host::upstream::Secret> {
    use std::sync::{Arc, RwLock};
    Ok(borderguard_host::upstream::Secret {
        placeholder: placeholder()?,
        authorities: vec![authority.into()],
        value: Arc::new(RwLock::new(token.into())),
    })
}

pub fn placeholder() -> io::Result<String> {
    let mut random = [0; nano_http::limits::agent::PLACEHOLDER_BYTES];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut random)?;
    Ok(random.iter().map(|byte| format!("{byte:02x}")).collect())
}
