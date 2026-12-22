// Answers a server lets the kernel give again without asking it: a build can
// ask the same few questions hundreds of thousands of times, and with one
// server every caller waits for all the others. The server decides which calls,
// for whom and for how long. The kernel compares words and bytes and
// returns a number. It does not know what a call means or what the text is.
//
// An answer is for a call number, the text that x1 points at, the words in
// x2 and x3 the server says matter, and a context: callers the server
// treats alike. A thread is in the context the server last remembered an
// answer in for it. The server forgets all answers and contexts at once,
// before it completes whatever makes one of them wrong. It may hear of such
// a change by a notice, so nothing is answered while it has one to deal with.
//
// All of this runs under the EL1 lock.
use super::*;
use limits::native::ANSWERS;
use server::ipc;

pub const TEXT: usize = 88; // With its terminating zero.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Answer { epoch: u64, number: u32, context: u32, result: u64, words: [u64; 2], text: [u64; TEXT / 8] }
const _: () = assert!(size_of::<Answer>() == ipc::ANSWER_BYTES && size_of::<Answer>() == 128);
const _: () = assert!(ANSWERS.is_power_of_two() && ANSWERS * 128 <= 0x2_0000); // Room at __answers.
unsafe extern "C" { static mut __answers: [Answer; ANSWERS]; }

const NUMBERS: usize = 512;
// Above zero, so that zeroed RAM holds no answers. A thread's hook word
// holds the epoch it learned its context in and the context.
static mut EPOCH: u64 = 1;
// For each call number, which of x2 and x3 matter, plus 4 once it has answers.
static mut MATTER: [u8; NUMBERS] = [0; NUMBERS];

fn at(number: u32, text: &[u64; TEXT / 8]) -> usize {
    let mut h = number as u64;
    for &w in text {
        if w == 0 { break }
        h = (h.rotate_left(23) ^ w).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    }
    (h >> 40) as usize % ANSWERS
}

// The current process's text at `address`, padded with zeros. None if it is
// longer, crosses a page or is not there, which is for the server to handle.
fn text(address: usize) -> Option<[u64; TEXT / 8]> {
    let room = (PAGE - address % PAGE).min(TEXT);
    let chunk = memory::user_chunks(address, room, false)?.next()?;
    let mut out = [0u64; TEXT / 8];
    for (i, w) in out.iter_mut().enumerate() {
        let bytes = chunk.get(8 * i..8 * i + 8)?;
        *w = u64::from_le_bytes(bytes.try_into().unwrap());
        let zero = w.wrapping_sub(0x0101_0101_0101_0101) & !*w & 0x8080_8080_8080_8080;
        if zero != 0 {
            // Bits below the first zero byte.
            *w &= (1u64 << (zero.trailing_zeros() & !7)) - 1;
            return Some(out)
        }
    }
    None
}

pub fn find(caller: usize, number: usize, regs: &[usize; 31]) -> Option<usize> {
    unsafe {
        let matter = *(&raw const MATTER).cast::<u8>().add(if number < NUMBERS { number } else { return None });
        let known = (*process(caller)).hooks[calls::ANSWERS] as u64;
        if matter == 0 || known >> 16 != EPOCH { return None }
        let text = text(regs[1])?;
        let a = &*(&raw const __answers).cast::<Answer>().add(at(number as u32, &text));
        let word = |i: usize| if matter & 1 << i != 0 { regs[2 + i] as u64 } else { 0 };
        (a.epoch == EPOCH && a.number == number as u32 && a.context == known as u16 as u32
            && a.words == [word(0), word(1)] && a.text == text).then_some(a.result as usize)
    }
}

// The server's words are Answer's, with what matters in place of the epoch.
pub fn remember(caller: usize, mut a: Answer) -> bool {
    let matter = a.epoch as u8 & 3;
    if a.number as usize >= NUMBERS || a.context >> 16 != 0 || a.text[TEXT / 8 - 1] >> 56 != 0 { return false }
    // Zeros after the first, as `text` leaves them.
    let bytes = unsafe { &mut *(&raw mut a.text).cast::<[u8; TEXT]>() };
    let len = bytes.iter().position(|&b| b == 0).unwrap();
    bytes[len..].fill(0);
    for i in 0..2 { if matter & 1 << i == 0 { a.words[i] = 0; } }
    unsafe {
        a.epoch = EPOCH;
        accounts::answer(accounts::LEARNED);
        MATTER[a.number as usize] = matter | 4;
        (*process(caller)).hooks[calls::ANSWERS] = (EPOCH << 16) as usize | a.context as usize;
        (&raw mut __answers).cast::<Answer>().add(at(a.number, &a.text)).write(a);
    }
    true
}

// A number is never used twice: at a million a second it lasts nine years.
pub fn forget() { unsafe { EPOCH += 1; } }
