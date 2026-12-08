#![no_std]
#![no_main]

use core::arch::{asm, global_asm};
use core::ptr::write_volatile;

mod memory;
use memory::{CATALOG, PAGE, RAM_END, USER, USER_SIZE};

global_asm!(include_str!("entry.S"));

const EXIT: *mut u8 = 0x1000_0001 as *mut u8;
const LOG_LENGTH: *mut u32 = 0x1000_0004 as *mut u32;
const LOG_CAPACITY: usize = 4096;

unsafe extern "C" {
    fn enter_user(frame: &Frame) -> !;
    static mut __log_buffer: [u8; LOG_CAPACITY];
}

fn log(message: &[u8]) {
    for chunk in message.chunks(LOG_CAPACITY) {
        // The linker reserves this buffer. The host drains it before resuming us.
        unsafe {
            core::ptr::copy_nonoverlapping(chunk.as_ptr(), (&raw mut __log_buffer).cast(), chunk.len());
            // DMB SY is a full-system data memory barrier. Order the buffer
            // writes before the length store below, which traps to the runner
            // and tells it to read those bytes. The barrier itself uses no
            // stack and leaves condition flags intact. Keep the default asm
            // memory clobber so the compiler respects the ordering too.
            asm!("dmb sy", options(nostack, preserves_flags));
            write_volatile(LOG_LENGTH, chunk.len() as u32);
        }
    }
}

#[unsafe(no_mangle)]
extern "C" fn stop_guest(status: u8) -> ! {
    // The host ends this VM when it sees the exit register write.
    unsafe { write_volatile(EXIT, status) }
    loop { core::hint::spin_loop() }
}

// Each live process owns six pages of EL0 memory and one kernel-only
// bookkeeping page. Synchronous launch lets us reclaim them in stack order.
const SLOT: usize = USER_SIZE + PAGE;
const FAULT: usize = 256;
const LAUNCH_ERROR: usize = usize::MAX;
static mut CURRENT: usize = 0;

#[repr(C)]
#[derive(Clone, Copy)]
struct Frame {
    regs: [usize; 31],
    sp: usize,
    pc: usize,
    status: usize,
}
const _: () = assert!(size_of::<Frame>() == 272);

impl Frame {
    fn initial() -> Self {
        Self { regs: [0; 31], sp: USER + USER_SIZE, pc: USER, status: 0x3c0 }
    }
}

fn catalog_end() -> usize {
    CATALOG + unsafe { (CATALOG as *const usize).read() }
}

fn root_slot() -> usize {
    catalog_end().next_multiple_of(PAGE)
}

// The trusted runner packs the catalog before boot. EL0 has no mapping for it.
fn find_image(name: Option<&[u8]>) -> Option<&'static [u8]> {
    let mut cursor = CATALOG + 8;
    while cursor < catalog_end() {
        unsafe {
            let name_len = (cursor as *const u32).read_unaligned() as usize;
            let image_len = ((cursor + 4) as *const u32).read_unaligned() as usize;
            cursor += 8;
            let candidate = core::slice::from_raw_parts(cursor as *const u8, name_len);
            cursor += name_len;
            if name.is_none_or(|n| candidate == n) {
                return Some(core::slice::from_raw_parts(cursor as *const u8, image_len));
            }
            cursor += image_len;
        }
    }
    None
}

fn start(base: usize, image: &[u8]) {
    unsafe {
        (base as *mut u8).write_bytes(0, USER_SIZE);
        (base as *mut u8).copy_from_nonoverlapping(image.as_ptr(), image.len());
        let ctr: usize;
        asm!("mrs {}, ctr_el0", out(reg) ctr, options(nostack));
        let line = 4 << ((ctr >> 16) & 15);
        for address in (base..base + image.len()).step_by(line) {
            asm!("dc cvau, {}", in(reg) address, options(nostack));
        }
        CURRENT = base;
    }
    memory::activate(base);
}

fn user_bytes(base: usize, address: usize, length: usize) -> Option<&'static [u8]> {
    let offset = address.checked_sub(USER)?;
    if length > USER_SIZE.checked_sub(offset)? { return None }
    // Read via the privileged physical alias while this process is stopped.
    Some(unsafe { core::slice::from_raw_parts((base + offset) as *const u8, length) })
}

fn finish(frame: &mut Frame, base: usize, status: usize) {
    if base == root_slot() {
        log(b"back in kernel\n");
        stop_guest(if status == FAULT { 1 } else { status as u8 });
    }
    let parent = base - SLOT;
    unsafe {
        *frame = ((parent + USER_SIZE) as *const Frame).read();
        CURRENT = parent;
    }
    frame.regs[0] = status;
    memory::activate(parent);
}

#[unsafe(no_mangle)]
extern "C" fn dispatch(frame: &mut Frame, syndrome: usize) {
    let base = unsafe { CURRENT };
    if syndrome >> 26 != 0x15 {
        finish(frame, base, FAULT);
        return;
    }
    match syndrome & 0xffff {
        0 => {
            frame.regs[0] = match user_bytes(base, frame.regs[0], frame.regs[1]) {
                Some(bytes) => { log(bytes); 0 }
                None => 1,
            };
        }
        1 => finish(frame, base, frame.regs[0] as u8 as usize),
        2 => {
            let image = user_bytes(base, frame.regs[0], frame.regs[1])
                .and_then(|name| find_image(Some(name)));
            let child = base + SLOT;
            if let Some(image) = image.filter(|_| child + SLOT <= RAM_END) {
                unsafe { ((base + USER_SIZE) as *mut Frame).write(*frame) };
                start(child, image);
                *frame = Frame::initial();
            } else {
                frame.regs[0] = LAUNCH_ERROR;
            }
        }
        _ => finish(frame, base, FAULT),
    }
}

#[unsafe(no_mangle)]
extern "C" fn kernel() -> ! {
    memory::enable();
    log(b"hello from nano\n");
    let image = find_image(None).unwrap();
    start(root_slot(), image);
    unsafe { enter_user(&Frame::initial()) }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! { stop_guest(1) }
