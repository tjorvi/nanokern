//! Connects Linux programs to the VM's HTTP service.
//!   gateway [NAME=VALUE...] program [argument...]
//!
//! Runs as the VM's first process and starts the program as its child. Every
//! name resolves to GATEWAY, where this accepts connections and makes each
//! request an exchange with the provider. For HTTPS it has a certificate
//! authority of its own, made anew for each VM, which the program is told to
//! trust. It has no more rights than the
//! programs it serves: a provider judges what it gets, not who sent it.
use std::io;
use std::net::{Ipv4Addr, TcpListener};
use std::process::{Command, exit};
use std::sync::{Arc, Condvar, Mutex};

#[path = "../../limits.rs"]
mod limits;
mod names;
mod proxy;
mod service;
mod tls;
mod trust;
#[allow(dead_code)]
#[path = "../../http/window.rs"]
mod window;

use limits::gateway::{CONNECTIONS, STACK_BYTES};
use service::Service;

/// Where every name leads. Not 127.0.0.1, whose ports are the programs' own.
const GATEWAY: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 80);

fn fail(what: &str, error: impl std::fmt::Display) -> ! {
    eprintln!("gateway: {what}: {error}");
    exit(125)
}

// Counts connections, so that there are never more threads than fit.
#[derive(Default)]
struct Count { used: Mutex<usize>, freed: Condvar }
struct Place(Arc<Count>);

impl Count {
    fn take(self: &Arc<Self>) -> Place {
        let mut used = self.used.lock().unwrap();
        while *used >= CONNECTIONS { used = self.freed.wait(used).unwrap(); }
        *used += 1;
        Place(self.clone())
    }
}

impl Drop for Place {
    fn drop(&mut self) { *self.0.used.lock().unwrap() -= 1; self.0.freed.notify_one(); }
}

fn listen(service: &'static Service, count: Arc<Count>, port: u16, tls: Option<Arc<rustls::ServerConfig>>) -> io::Result<()> {
    let listener = TcpListener::bind((GATEWAY, port))?;
    std::thread::Builder::new().name(format!("port {port}")).spawn(move || loop {
        let place = count.take();
        let Ok((socket, _)) = listener.accept() else { std::thread::sleep(std::time::Duration::from_millis(10)); continue };
        let tls = tls.clone();
        let _ = std::thread::Builder::new().stack_size(STACK_BYTES).spawn(move || {
            let _place = place;
            match tls.map(rustls::ServerConnection::new) {
                None => proxy::serve(service, "http", &socket, &socket),
                Some(Ok(connection)) => proxy::serve(service, "https", tls::Stream::new(connection, &socket), &socket),
                Some(Err(_)) => {}
            }
        });
    })?;
    Ok(())
}

fn main() {
    let mut words = std::env::args_os().skip(1).peekable();
    let mut environment = Vec::new();
    while let Some(word) = words.next_if(|word| word.to_string_lossy().contains('=')) {
        let word = word.to_string_lossy().into_owned();
        let (name, value) = word.split_once('=').unwrap();
        environment.push((name.to_owned(), value.to_owned()));
    }
    let Some(program) = words.next() else { fail("usage", "gateway [NAME=VALUE...] program [argument...]") };
    let Some(service) = Service::new() else { fail("no HTTP service", "start nano with --http and this program as the owner") };
    names::serve(GATEWAY).unwrap_or_else(|error| fail("serving names", error));
    let authority = tls::Authority::new().unwrap_or_else(|error| fail("making a certificate authority", error));
    trust::publish(authority.pem(), GATEWAY).unwrap_or_else(|error| fail("publishing in /certs", error));
    let count = Arc::default();
    listen(service, Arc::clone(&count), 80, None).unwrap_or_else(|error| fail("listening", error));
    listen(service, count, 443, Some(authority.serve())).unwrap_or_else(|error| fail("listening", error));
    exit(run(Command::new(program).args(words).envs(trust::VARIABLES.map(|name| (name, trust::CERTIFICATE))).envs(environment).env_remove("NANO_HTTP")));
}

// The child, and as the first process, whatever is orphaned meanwhile.
fn run(command: &mut Command) -> i32 {
    // The terminal's signals are for the child. Handlers, unlike SIG_IGN, do
    // not outlive an exec.
    extern "C" fn nothing(_: i32) {}
    for signal in [libc::SIGINT, libc::SIGQUIT, libc::SIGTSTP, libc::SIGTTOU] {
        unsafe { libc::signal(signal, nothing as *const () as usize); }
    }
    let child = match command.spawn() {
        Ok(child) => child.id() as i32,
        Err(error) => { eprintln!("gateway: {}: {error}", command.get_program().to_string_lossy()); return 127 }
    };
    loop {
        let mut status = 0;
        let ended = unsafe { libc::waitpid(-1, &mut status, 0) };
        if ended < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted { return 1 }
        if ended == child { return if libc::WIFEXITED(status) { libc::WEXITSTATUS(status) } else { 128 + libc::WTERMSIG(status) } }
    }
}
