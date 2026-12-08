#![no_std]
#![no_main]

use core::arch::{asm, global_asm};
use core::ptr::write_volatile;

mod linux;
mod messages;
mod pipes;
mod memory;
use memory::{CATALOG, PAGE, RAM_END, USER, USER_SIZE};

global_asm!(include_str!("entry.S"));

const EXIT: *mut u8 = 0x1000_0001 as *mut u8;
const LOG_LENGTH: *mut u32 = 0x1000_0004 as *mut u32;
const LOG_CAPACITY: usize = 4096;

unsafe extern "C" {
    fn idle_until_irq();
    fn save_fp(state: *mut FpState);
    fn restore_fp(state: *const FpState);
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
// bookkeeping page. A zeroed bookkeeping page describes a free slot.
const SLOT: usize = USER_SIZE + PAGE;
const FAULT: usize = 256;
const LAUNCH_ERROR: usize = usize::MAX;
// Only the idle assembly routine unmasks IRQs in EL1.
static mut SCHEDULER: Scheduler = Scheduler { current: 0, head: 0, tail: 0, sleeping: 0, retry_host: false, last_request: 0, pending_calls: 0, last_id: 0, pipes: pipes::Table::new() };

#[repr(C)]
#[derive(Clone, Copy)]
struct Frame {
    regs: [usize; 31],
    sp: usize,
    pc: usize,
    status: usize,
    thread_pointer: usize,
}
const _: () = assert!(size_of::<Frame>() == 280);

impl Frame {
    fn initial() -> Self {
        Self { regs: [0; 31], sp: USER + USER_SIZE, pc: USER, status: 0x340, thread_pointer: 0 }
    }
}

fn catalog_end() -> usize {
    CATALOG + unsafe { (CATALOG as *const usize).read() }
}

fn root_slot() -> usize {
    catalog_end().next_multiple_of(PAGE)
}

// The trusted runner packs the catalog before boot. EL0 has no mapping for it.
fn find_image(name: Option<&[u8]>) -> Option<(&'static [u8], usize)> {
    let mut cursor = CATALOG + 8;
    while cursor < catalog_end() {
        unsafe {
            let name_len = (cursor as *const u32).read_unaligned() as usize;
            let image_len = ((cursor + 4) as *const u32).read_unaligned() as usize;
            let entry = ((cursor + 8) as *const u32).read_unaligned() as usize;
            cursor += 12;
            let candidate = core::slice::from_raw_parts(cursor as *const u8, name_len);
            cursor += name_len;
            if name.is_none_or(|n| candidate == n) {
                return Some((core::slice::from_raw_parts(cursor as *const u8, image_len), entry));
            }
            cursor += image_len;
        }
    }
    None
}

fn load_image(base: usize, image: &[u8]) {
    unsafe {
        (base as *mut u8).write_bytes(0, USER_SIZE);
        (base as *mut u8).copy_from_nonoverlapping(image.as_ptr(), image.len());
        let ctr: usize;
        asm!("mrs {}, ctr_el0", out(reg) ctr, options(nostack));
        let line = 4 << ((ctr >> 16) & 15);
        for address in (base..base + image.len()).step_by(line) {
            asm!("dc cvau, {}", in(reg) address, options(nostack));
        }
    }
}

fn user_bytes(base: usize, address: usize, length: usize) -> Option<&'static [u8]> {
    let ptr = user_pointer(base, address, length)?;
    Some(unsafe { core::slice::from_raw_parts(ptr, length) })
}

fn user_pointer(base: usize, address: usize, length: usize) -> Option<*mut u8> {
    let offset = address.checked_sub(USER)?;
    if length > USER_SIZE.checked_sub(offset)? { return None }
    // Read via the privileged physical alias while this process is stopped.
    Some((base + offset) as *mut u8)
}

// Layout shared with save_fp and restore_fp in entry.S.
#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct FpState {
    vectors: [[u64; 2]; 32],
    control: u64,
    status: u64,
}
const _: () = assert!(core::mem::offset_of!(FpState, control) == 512);
const _: () = assert!(core::mem::offset_of!(FpState, status) == 520);

#[derive(Clone, Copy)]
struct Process {
    frame: Frame,
    fp: FpState,
    waiter: usize,
    next: usize,
    id: usize,       // Zero denotes a free slot.
    owner: usize,    // Parent entitled to collect the exit status, or zero.
    exit_status: Option<u16>,
    deadline: usize,
    inbox_head: usize,
    inbox_len: usize,
    receiving: bool,
    linux: bool,
    request: usize,
}

fn process(base: usize) -> *mut Process {
    (base + USER_SIZE) as *mut Process
}

const _: () = assert!(size_of::<Process>() <= PAGE);

struct Scheduler {
    current: usize,
    head: usize,
    tail: usize,
    sleeping: usize, // Sorted by deadline, using Process.next while asleep.
    retry_host: bool,
    last_request: usize,
    pending_calls: usize,
    last_id: usize,
    pipes: pipes::Table,
}

impl Scheduler {
    fn enqueue(&mut self, base: usize) {
        unsafe {
            (*process(base)).next = 0;
            if self.tail == 0 {
                self.head = base;
            } else {
                (*process(self.tail)).next = base;
            }
        }
        self.tail = base;
    }

    fn resume_next(&mut self, frame: &mut Frame) {
        while self.head == 0 {
            unsafe { idle_until_irq(); }
            self.timer_elapsed();
        }
        let next = self.head;
        unsafe {
            // EL1 Rust uses the soft-float target, so hardware retains the
            // outgoing process's FP state until we select a different one.
            if self.current != next {
                if self.current != 0 {
                    save_fp(&raw mut (*process(self.current)).fp);
                }
                restore_fp(&raw const (*process(next)).fp);
            }
            self.head = (*process(next)).next;
            *frame = (*process(next)).frame;
        }
        if self.head == 0 { self.tail = 0; }
        self.current = next;
        memory::activate(next);
    }

    fn create(&mut self, (image, entry): (&[u8], usize), owner: usize, waiter: usize) -> Option<usize> {
        let slots = (root_slot()..=RAM_END - SLOT).step_by(SLOT);
        for base in slots {
            unsafe {
                if (*process(base)).id != 0 { continue }
                let id = self.last_id.checked_add(1).filter(|&id| id != LAUNCH_ERROR)?;
                self.last_id = id;
                load_image(base, image);
                let mut frame = Frame::initial();
                if entry != 0 {
                    frame.pc = entry;
                    // Zeroed stack: argc=0, argv/envp terminators and AT_NULL.
                    frame.sp -= 48;
                }
                let fp = FpState { vectors: [[0; 2]; 32], control: 0, status: 0 };
                process(base).write(Process { frame, fp, linux: entry != 0, request: 0, waiter, next: 0, id, owner, exit_status: None, deadline: 0, inbox_head: 0, inbox_len: 0, receiving: false });
            }
            self.enqueue(base);
            return Some(base);
        }
        None
    }

    fn pipe_io(&mut self, frame: &mut Frame, end: pipes::End) {
        let [handle, address, length, ..] = frame.regs;
        let Some(index) = self.pipes.lookup(handle, end, self.current) else {
            frame.regs[0] = LAUNCH_ERROR;
            return;
        };
        if length == 0 {
            frame.regs[0] = 0;
            return;
        }
        let Some(ptr) = user_pointer(self.current, address, length) else {
            frame.regs[0] = LAUNCH_ERROR;
            return;
        };
        let pipe = &mut self.pipes.slots[index];
        // This physical alias is valid for this syscall only. A blocked
        // transfer re-enters the syscall and validates the arguments again.
        let result = unsafe {
            match end {
                pipes::End::Read => pipe.read(core::slice::from_raw_parts_mut(ptr, length)),
                pipes::End::Write => pipe.write(core::slice::from_raw_parts(ptr, length)),
            }
        };
        match result {
            Some((count, wake)) => {
                frame.regs[0] = count;
                if wake != 0 { self.enqueue(wake); }
            }
            None => {
                frame.pc -= 4; // ELR points to the instruction after SVC.
                unsafe { (*process(self.current)).frame = *frame; }
                self.resume_next(frame);
            }
        }
    }

    fn sleep(&mut self, frame: &mut Frame) {
        let ms = frame.regs[0];
        frame.regs[0] = 0;
        if ms == 0 { return }
        let ticks = (ms as u128 * frequency() as u128).div_ceil(1000);
        let Some(deadline) = usize::try_from(ticks).ok().and_then(|t| now().checked_add(t)) else {
            frame.regs[0] = LAUNCH_ERROR;
            return;
        };
        unsafe {
            let sleeper = process(self.current);
            (*sleeper).frame = *frame;
            (*sleeper).deadline = deadline;
            let mut link = &mut self.sleeping;
            while *link != 0 && (*process(*link)).deadline <= deadline {
                link = &mut (*process(*link)).next;
            }
            (*sleeper).next = *link;
            *link = self.current;
        }
        self.resume_next(frame);
    }

    fn wait_child(&mut self, frame: &mut Frame) {
        let id = frame.regs[0];
        frame.regs[0] = LAUNCH_ERROR;
        if id == 0 { return }
        for base in (root_slot()..=RAM_END - SLOT).step_by(SLOT) {
            unsafe {
                let child = process(base);
                if (*child).id != id || (*child).owner != self.current { continue }
                if let Some(status) = (*child).exit_status {
                    frame.regs[0] = status as usize;
                    (*child).id = 0;
                } else {
                    (*child).waiter = self.current;
                    (*process(self.current)).frame = *frame;
                    self.resume_next(frame);
                }
                return;
            }
        }
    }

    fn timer_elapsed(&mut self) {
        self.poll_linux();
        self.poll_host();
        let time = now();
        unsafe {
            while self.sleeping != 0 && (*process(self.sleeping)).deadline <= time {
                let ready = self.sleeping;
                self.sleeping = (*process(ready)).next;
                self.enqueue(ready);
            }
        }
        arm_timer();
        unsafe { write_volatile(0x1000_0008 as *mut u32, 1); }
    }

    fn tick(&mut self, frame: &mut Frame) {
        self.timer_elapsed();
        if self.head != 0 {
            unsafe { (*process(self.current)).frame = *frame; }
            self.enqueue(self.current);
            self.resume_next(frame);
        }
    }

    fn finish(&mut self, frame: &mut Frame, status: usize) {
        self.retire(self.current, status);
        self.resume_next(frame);
    }

    fn retire(&mut self, exiting_base: usize, status: usize) {
        if exiting_base == root_slot() {
            log(b"back in kernel\n");
            stop_guest(if status == FAULT { 1 } else { status as u8 });
        }
        for index in 0..pipes::COUNT {
            for end in [pipes::End::Read, pipes::End::Write] {
                let pipe = &mut self.pipes.slots[index];
                if pipe.owner(end) == exiting_base {
                    let wake = pipe.close(end);
                    if wake != 0 { self.enqueue(wake); }
                }
            }
        }
        unsafe {
            let exiting = process(exiting_base);
            let waiter = (*exiting).waiter;
            // Orphan live children and release uncollected completions
            // before this parent's slot can be reused.
            for base in (root_slot()..=RAM_END - SLOT).step_by(SLOT) {
                let child = process(base);
                if (*child).id != 0 && (*child).owner == exiting_base {
                    (*child).owner = 0;
                    if (*child).exit_status.is_some() { (*child).id = 0; }
                }
            }
            if waiter == 0 && (*exiting).owner != 0 {
                (*exiting).exit_status = Some(status as u16);
            } else {
                (*exiting).id = 0;
            }
            if waiter != 0 {
                (*process(waiter)).frame.regs[0] = status;
                self.enqueue(waiter);
            }
        }
    }
}

fn now() -> usize {
    let ticks;
    unsafe { asm!("isb", "mrs {}, cntvct_el0", out(reg) ticks, options(nostack)); }
    ticks
}

fn frequency() -> usize {
    let hz;
    unsafe { asm!("mrs {}, cntfrq_el0", out(reg) hz, options(nostack)); }
    hz
}

fn arm_timer() {
    unsafe {
        asm!("msr cntv_tval_el0, {}", "msr cntv_ctl_el0, {}", "isb",
             in(reg) (frequency() / 100).max(1), in(reg) 1usize, options(nostack));
    }
}

#[unsafe(no_mangle)]
extern "C" fn dispatch(frame: &mut Frame, syndrome: usize) {
    let scheduler = unsafe { &mut *(&raw mut SCHEDULER) };
    if syndrome == usize::MAX {
        scheduler.tick(frame);
        return;
    }
    let base = scheduler.current;
    if syndrome >> 26 != 0x15 {
        scheduler.finish(frame, FAULT);
        return;
    }
    if unsafe { (*process(base)).linux } {
        if syndrome & 0xffff == 0 { scheduler.forward_linux(frame); }
        else { scheduler.finish(frame, FAULT); }
        return;
    }
    match syndrome & 0xffff {
        0 => {
            frame.regs[0] = match user_bytes(base, frame.regs[0], frame.regs[1]) {
                Some(bytes) => { log(bytes); 0 }
                None => 1,
            };
        }
        1 => scheduler.finish(frame, frame.regs[0] as u8 as usize),
        call @ (2 | 3 | 5 | 8) => {
            let image = user_bytes(base, frame.regs[0], frame.regs[1])
                .and_then(|name| find_image(Some(name)));
            let waiter = if call == 2 { base } else { 0 };
            let owner = if matches!(call, 5 | 8) { base } else { 0 };
            let writer = frame.regs[2];
            let pipe_index = if call == 8 {
                let Some(index) = scheduler.pipes.lookup(writer, pipes::End::Write, base) else {
                    frame.regs[0] = LAUNCH_ERROR;
                    return;
                };
                Some(index)
            } else { None };
            let Some(child) = image.and_then(|image| scheduler.create(image, owner, waiter)) else {
                frame.regs[0] = LAUNCH_ERROR;
                return;
            };
            if let Some(index) = pipe_index {
                scheduler.pipes.slots[index].writer = child;
                unsafe { (*process(child)).frame.regs[0] = writer; }
            }
            if call == 2 {
                unsafe { (*process(base)).frame = *frame; }
                scheduler.resume_next(frame);
            } else {
                frame.regs[0] = if owner != 0 { unsafe { (*process(child)).id } } else { 0 };
            }
        }
        4 => scheduler.sleep(frame),
        6 => scheduler.wait_child(frame),
        7 => frame.regs[0] = scheduler.pipes.create(base).unwrap_or(LAUNCH_ERROR),
        9 => scheduler.pipe_io(frame, pipes::End::Read),
        10 => scheduler.pipe_io(frame, pipes::End::Write),
        11 => {
            let handle = frame.regs[0];
            let end = pipes::End::from_handle(handle);
            frame.regs[0] = LAUNCH_ERROR;
            if let Some(index) = scheduler.pipes.lookup(handle, end, base) {
                let wake = scheduler.pipes.slots[index].close(end);
                if wake != 0 { scheduler.enqueue(wake); }
                frame.regs[0] = 0;
            }
        }
        12 => frame.regs[0] = scheduler.send_message(frame),
        13 => scheduler.receive_message(frame),
        14 => frame.regs[0] = unsafe { (*process(base)).id },
        _ => scheduler.finish(frame, FAULT),
    }
}

#[unsafe(no_mangle)]
extern "C" fn kernel() -> ! {
    memory::enable();
    log(b"hello from nano\n");
    let image = find_image(None).unwrap();
    let scheduler = unsafe { &mut *(&raw mut SCHEDULER) };
    assert!(scheduler.create(image, 0, 0).is_some());
    let mut frame = Frame::initial();
    scheduler.resume_next(&mut frame);
    arm_timer();
    unsafe { enter_user(&frame) }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! { stop_guest(1) }
