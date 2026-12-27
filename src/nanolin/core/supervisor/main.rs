#![no_std]
#![no_main]

#[path = "../../../nanokern/limits.rs"]
mod limits;
#[path = "../handoff.rs"]
mod handoff;
#[path = "../../../nanokern/guest/server.rs"]
pub mod abi;
#[path = "../../../nanokern/abi/routes.rs"]
pub mod routes;
#[allow(dead_code)] // Shared with the VFS broker and network worker.
#[path="../network_routes.rs"] mod network_routes;
#[path="../../../nanokern/abi/plan.rs"] mod plan;
mod pipeline;
mod windows;
mod areas;
mod cgroup;
mod delegate;
mod futex;
mod load;
mod process;
mod python;
mod random;
mod seccomp;
mod signal;
mod sleep;
mod pids;
mod standalone;

fn handle(futexes: &mut futex::Futexes, req: abi::Request) -> abi::Message {
    // Python supplies the namespace-local PID as the binding.
    // A wait registered before the binding went away still ends here.
    match req.handoff & !handoff::VALUE {
        handoff::COPY_FAULT => return standalone::copy_fault(req),
        handoff::NO_PAGE => return standalone::no_page(req),
        // The host's service has its own filters, at its own endpoint.
        handoff::SECCOMP if standalone::alone() => return seccomp::check(req),
        _ => {}
    }
    match req.number {
        network_routes::REPORT if standalone::alone() => delegate::message(req),
        3908..=3910 | 3917 if standalone::alone() => windows::handle(req),
        pipeline::CONTROL_CALL if standalone::alone() => pipeline::configure(req),
        routes::GETPID if req.context != 0 => req.token.reply_and_receive(req.context, &[]),
        routes::NANOSLEEP if req.context != 0 || req.event != 0 => sleep::handle(req),
        // Not routed here in the service's chain: only when the server runs alone.
        sleep::CLOCK_NANOSLEEP => sleep::handle(req),
        routes::FUTEX if req.context != 0 || req.event != 0 => futexes.handle(req),
        _ => standalone::handle(req),
    }
}

// The entry page holds only this call (server.ld): the rest of the code
// lives above the state, where it has room to grow.
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.boot")]
extern "C" fn _start() -> ! {
    serve()
}

#[inline(never)]
fn serve() -> ! {
    // The only reference to the server's state.
    let futexes = unsafe { &mut *(&raw mut futex::FUTEXES) };
    let mut message = abi::receive();
    loop {
        message = match message {
            abi::Message::Request(req) => {
                standalone::release_objects();
                handle(futexes, req)
            }
            // The scheduler removes registered waits when a caller exits,
            // but the futex queues keep tokens of their own.
            abi::Message::Revoked => {
                futexes.revoke();
                delegate::revoke();
                process::processes().revoke();
                abi::receive()
            }
            // Without the service only the guest VFS posts notices: signals.
            abi::Message::Notice(words) => {
                if words[1] == standalone::NOTE_MAPPED { standalone::mapped(words[0], words[2]) }
                else if standalone::alone() { signal::notice(words) } else { futexes.notice(words) }
                abi::receive()
            }
            abi::Message::Exited([pid, status]) => {
                standalone::exited(pid, status);
                standalone::release_objects();
                abi::receive()
            }
            abi::Message::Lost => {
                futexes.wake_all();
                if standalone::alone() { signal::recheck_masks(); }
                abi::receive()
            }
        };
    }
}
