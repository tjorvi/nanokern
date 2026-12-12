#![no_std]
#![no_main]

pub mod abi;
pub mod routes;
mod futex;
mod sleep;

fn handle(futexes: &mut futex::Futexes, req: abi::Request) -> abi::Message {
    // Python owns PID namespaces and seccomp. No binding means that
    // Python must evaluate the original call, including all its arguments.
    // A wait registered before the binding went away still ends here.
    match req.number {
        routes::GETPID if req.context != 0 => req.token.reply_and_receive(req.context, &[]),
        routes::NANOSLEEP if req.context != 0 || req.event != 0 => sleep::handle(req),
        routes::FUTEX if req.context != 0 || req.event != 0 => futexes.handle(req),
        _ => req.token.forward_and_receive(),
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.boot")]
extern "C" fn _start() -> ! {
    // The only reference to the server's state.
    let futexes = unsafe { &mut *(&raw mut futex::FUTEXES) };
    let mut message = abi::receive();
    loop {
        message = match message {
            abi::Message::Request(req) => handle(futexes, req),
            // The scheduler removes registered waits when a caller exits,
            // but the futex queues keep tokens of their own.
            abi::Message::Revoked => {
                futexes.revoke();
                abi::receive()
            }
            abi::Message::Notice(words) => {
                futexes.notice(words);
                abi::receive()
            }
            abi::Message::Lost => {
                futexes.wake_all();
                abi::receive()
            }
        };
    }
}
