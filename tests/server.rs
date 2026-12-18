// Stand-in for the Linux endpoint. Use getpid's otherwise unused
// arguments to exercise the server ABI without adding a production call.
#![no_std]
#![no_main]

#[path = "../src/nanokern/guest/server.rs"]
pub mod abi;
#[path = "../src/nanokern/abi/routes.rs"]
pub mod routes;

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.boot")]
extern "C" fn _start() -> ! {
    let mut pending: Option<(abi::Token, usize)> = None;
    let mut cancelled = false;
    let mut message = abi::receive();
    loop {
        let mut bytes = [0; 4];
        let req = match message {
            abi::Message::Request(req) => req,
            // Python's futex notices do not concern this stand-in.
            abi::Message::Notice(_) | abi::Message::Lost | abi::Message::Exited(_) => {
                message = abi::receive();
                continue;
            }
            abi::Message::Revoked => {
            let (token, address) = pending.take().unwrap();
            assert!(!token.live());
            assert!(!token.read(address, &mut bytes));
            assert!(!token.write(address, b"oops"));
            assert!(!token.reply(99, &[]));
            cancelled = true;
            message = abi::receive();
            continue;
            }
        };
        if req.number != routes::GETPID {
            message = req.token.forward_and_receive();
            continue;
        }
        let [address, phase, ..] = req.args;
        let token = req.token;
        message = match phase {
            100 => {
                assert!(!token.read(0, &mut bytes));
                assert!(!token.write(0, &bytes));
                assert!(token.read(address, &mut bytes) && &bytes == b"abcd");
                assert!(token.write(address, b"wxyz"));
                // PROTECT the second page read-only in the client's tables.
                token.reply_and_receive(42, &[[3 | (4 << 32), address + 2, 1, 0]])
            }
            101 => {
                assert!(token.read(address, &mut bytes) && &bytes == b"wxyz");
                assert!(!token.write(address + 2, b"!!"));
                token.reply_and_receive(43, &[])
            }
            102 => {
                assert!(pending.replace((token, address)).is_none());
                assert!(token.write(address, &[1]));
                // Both exit_group and an explicit reply must unlink this timer.
                token.wait_and_receive(abi::events::TIMER, usize::MAX)
            }
            103 => {
                let (older, addr) = pending.take().unwrap();
                assert!(older.live() && older.write(addr, &[2]));
                assert!(token.reply(45, &[]));
                assert!(!token.reply(99, &[]));
                older.reply_and_receive(44, &[])
            }
            104 => token.reply_and_receive(cancelled as usize, &[]),
            105 => match req.event {
                0 => {
                    let ticks: usize;
                    let hz: usize;
                    unsafe {
                        core::arch::asm!("mrs {}, cntvct_el0", "mrs {}, cntfrq_el0",
                                         out(reg) ticks, out(reg) hz, options(nostack));
                    }
                    assert!(token.write(address, &[1]));
                    token.wait_and_receive(abi::events::TIMER, ticks + hz / 20)
                }
                abi::events::TIMER => {
                    assert!(req.deadline != 0);
                    // A check arriving during the first wait must still be pending.
                    token.wait_and_receive(abi::events::CHECK, 0)
                }
                abi::events::CHECK => {
                    assert_eq!(req.deadline, 0);
                    token.reply_and_receive(46, &[])
                }
                _ => unreachable!(),
            },
            _ => token.forward_and_receive(),
        };
    }
}
