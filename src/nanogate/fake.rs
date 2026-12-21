// A provider for tests: answers from thin air, and runs the command it is
// given with `--http OWNER=...` after the program's name.
//   fake OWNER nano kernel.bin app.bin
//
// Paths: /echo, /bytes/N, /slow/N (N bytes, 1000 at a time), /cut/N (gives up
// halfway through N), /early (answers without reading), /hang (until the
// guest gives up) and /die (ends this process).
use nano_http::{Exchange, Service};
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::Duration;

static ACTIVE: AtomicUsize = AtomicUsize::new(0);
static MOST: AtomicUsize = AtomicUsize::new(0);
static TOTAL: AtomicUsize = AtomicUsize::new(0);

// Byte i of a body is i % 251, so a lost or repeated block shows.
fn pattern(exchange: &mut Exchange, size: u64, chunk: usize, pause: Duration) -> io::Result<()> {
    let block: Vec<u8> = (0..251 * 1024).map(|i| (i % 251) as u8).collect();
    let mut at = 0;
    while at < size {
        let from = (at % 251) as usize;
        let n = (block.len() - from).min(chunk).min((size - at) as usize);
        exchange.write_all(&block[from..from + n])?;
        at += n as u64;
        if !pause.is_zero() { std::thread::sleep(pause); }
    }
    Ok(())
}

fn answer(exchange: Exchange) -> io::Result<()> {
    let Some((mut exchange, request)) = exchange.gateway_request()? else { return Ok(()) };
    let path = request.url.strip_prefix("https://fake").unwrap_or("");
    let (name, size) = path[path.len().min(1)..].split_once('/').unwrap_or((path.trim_start_matches('/'), "0"));
    let size: u64 = size.parse().unwrap_or(0);
    let length = size.to_string();
    let headers: &[(&str, &[u8])] = &[("content-length", length.as_bytes())];
    match name {
        "echo" => {
            exchange.respond(200, &[("x-method", request.method.as_bytes())])?;
            let mut buffer = vec![0; 65536];
            loop {
                let n = exchange.read(&mut buffer)?;
                if n == 0 { break }
                exchange.write_all(&buffer[..n])?;
            }
        }
        "bytes" => { exchange.respond(200, headers)?; pattern(&mut exchange, size, 251 * 1024, Duration::ZERO)?; }
        "slow" => { exchange.respond(200, headers)?; pattern(&mut exchange, size, 1000, Duration::from_millis(2))?; }
        "cut" => { exchange.respond(200, headers)?; return pattern(&mut exchange, size / 2, 251 * 1024, Duration::ZERO) }
        "early" => exchange.respond(413, &[])?,
        "hang" => {
            exchange.respond(200, &[])?;
            while exchange.write(&[0; 4096])? > 0 {}
        }
        "die" => std::process::exit(0),
        _ => exchange.respond(404, &[])?,
    }
    exchange.finish();
    Ok(())
}

fn main() -> io::Result<()> {
    let mut words = std::env::args().skip(1);
    let (Some(owner), Some(program)) = (words.next(), words.next()) else {
        eprintln!("usage: fake OWNER nano [option...] kernel app...");
        std::process::exit(2)
    };
    let (service, guest) = Service::new()?;
    let option = format!("{owner}={}", guest.inherit()?);
    let mut child = std::process::Command::new(program).arg("--http").arg(option).args(words).spawn()?;
    drop(guest);
    service.serve(|exchange| {
        TOTAL.fetch_add(1, SeqCst);
        MOST.fetch_max(ACTIVE.fetch_add(1, SeqCst) + 1, SeqCst);
        let _ = answer(exchange); // Failures are the guest's to see.
        ACTIVE.fetch_sub(1, SeqCst);
    })?;
    let status = child.wait()?;
    eprintln!("fake: {} exchanges, at most {} at once", TOTAL.load(SeqCst), MOST.load(SeqCst));
    std::process::exit(status.code().unwrap_or(1))
}
