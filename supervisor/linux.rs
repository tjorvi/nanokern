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
extern "C" fn _start(number: usize, context: usize) -> ! {
    match identity(number, context) {
        Some(result) => abi::reply(result, &[]),
        None => abi::next(),
    }
}
