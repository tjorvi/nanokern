#![no_std]
#![no_main]

pub mod abi;
pub mod routes;
mod sleep;

fn handle(req: abi::Request) -> abi::Message {
    // Python owns PID namespaces and seccomp. No binding means that
    // Python must evaluate the original call, including all its arguments.
    match req.number {
        routes::GETPID if req.context != 0 => req.token.reply_and_receive(req.context, &[]),
        routes::NANOSLEEP if req.context != 0 || req.event != 0 => sleep::handle(req),
        _ => req.token.forward_and_receive(),
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.boot")]
extern "C" fn _start() -> ! {
    let mut message = abi::receive();
    loop {
        message = match message {
            abi::Message::Request(req) => handle(req),
            // The scheduler removes registered waits when a caller exits.
            abi::Message::Revoked => abi::receive(),
        };
    }
}
