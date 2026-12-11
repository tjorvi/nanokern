#![no_std]
#![no_main]

pub mod abi;
pub mod routes;

// The host owns PID namespaces and seccomp. A binding is the PID visible
// to this group. Without one the host must evaluate the call itself.
fn identity(number: usize, pid: usize) -> Option<usize> {
    (number == routes::GETPID && pid != 0).then_some(pid)
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.boot")]
extern "C" fn _start() -> ! {
    let mut message = abi::receive();
    loop {
        message = match message {
            abi::Message::Request(req) => match identity(req.number, req.context) {
                Some(result) => req.token.reply_and_receive(result, &[]),
                None => req.token.forward_and_receive(),
            },
            // No module retains tokens yet.
            abi::Message::Revoked => abi::receive(),
        };
    }
}
