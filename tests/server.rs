// Stand-in for the Linux endpoint. Use getpid's otherwise unused
// arguments to exercise the server ABI without adding a production call.
#![no_std]
#![no_main]

#[path = "../supervisor/abi.rs"]
pub mod abi;
#[path = "../supervisor/routes.rs"]
pub mod routes;

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.boot")]
extern "C" fn _start(number: usize, _: usize, _: usize, _: usize, address: usize, phase: usize) -> ! {
    assert_eq!(number, routes::GETPID);
    let mut bytes = [0; 4];
    match phase {
        100 => {
            assert!(!abi::read(0, &mut bytes));
            assert!(!abi::write(0, &bytes));
            assert!(abi::read(address, &mut bytes) && &bytes == b"abcd");
            assert!(abi::write(address, b"wxyz"));
            // PROTECT the second page read-only in the client's tables.
            abi::reply(42, &[[3 | (4 << 32), address + 2, 1, 0]])
        }
        101 => {
            assert!(abi::read(address, &mut bytes) && &bytes == b"wxyz");
            assert!(!abi::write(address + 2, b"!!"));
            abi::reply(43, &[])
        }
        _ => abi::next(),
    }
}
