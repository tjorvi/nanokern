#![no_std]
#![no_main]

use core::arch::{asm, global_asm};
use core::ptr::write_volatile;

mod linux;
mod messages;
mod pipes;
mod memory;
use memory::{CATALOG, PAGE};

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

// Each process owns one kernel-only bookkeeping page, which identifies it,
// plus its translation tables and EL0 pages until it exits.
const FAULT: usize = 256;
const LAUNCH_ERROR: usize = usize::MAX;
// Only the idle assembly routine unmasks IRQs in EL1.
static mut SCHEDULER: Scheduler = Scheduler { current: 0, processes: 0, head: 0, tail: 0, sleeping: 0, retry_host: false, last_request: 0, last_id: 0, pipes: pipes::Table::new() };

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
        Self { regs: [0; 31], sp: memory::NATIVE_STACK_TOP, pc: memory::NATIVE_ENTRY, status: 0x340, thread_pointer: 0 }
    }
}

fn catalog_end() -> usize {
    CATALOG + unsafe { (CATALOG as *const usize).read() }
}

fn read_u32(address: usize) -> usize {
    unsafe { (address as *const u32).read_unaligned() as usize }
}

fn read_u64(address: usize) -> usize {
    unsafe { (address as *const u64).read_unaligned() as usize }
}

// A catalog record: whether the app runs Linux code, its name, and a native
// app's page-aligned regions, each a header followed by its file bytes. The
// Linux service builds a Linux app's image itself.
#[derive(Clone, Copy)]
struct Image { linux: bool, name: usize, name_len: usize, regions: usize, count: usize }

// The trusted runner packs the catalog before boot. EL0 has no mapping for it.
fn find_image(matches: impl Fn(&[u8]) -> bool) -> Option<Image> {
    let mut cursor = CATALOG + 8;
    while cursor < catalog_end() {
        let name_len = read_u32(cursor);
        let count = read_u32(cursor + 4);
        let linux = read_u32(cursor + 8) != 0;
        let name = cursor + 12;
        cursor = name + name_len;
        let image = Image { linux, name, name_len, regions: cursor, count };
        for _ in 0..count { cursor += 20 + read_u32(cursor + 16); }
        if matches(unsafe { core::slice::from_raw_parts(name as *const u8, name_len) }) { return Some(image) }
    }
    None
}

// Builds a fresh address space holding the image's regions and, for a native
// app, a zeroed stack page. A Linux app's space starts empty.
fn load_image(image: Image) -> Option<usize> {
    let root = memory::new_space()?;
    let map_all = || -> Option<()> {
        let mut cursor = image.regions;
        for _ in 0..image.count {
            let va = read_u64(cursor);
            let pages = read_u32(cursor + 8);
            let flags = read_u32(cursor + 12) as u32;
            let length = read_u32(cursor + 16);
            cursor += 20;
            for i in 0..pages {
                let page = memory::map(root, va.checked_add(i * PAGE)?, flags)?;
                let offset = i * PAGE;
                if offset < length {
                    let count = (length - offset).min(PAGE);
                    unsafe { (page as *mut u8).copy_from_nonoverlapping((cursor + offset) as *const u8, count); }
                }
                if flags & memory::EXECUTE != 0 { memory::clean_for_execution(page); }
            }
            cursor += length;
        }
        if !image.linux { memory::map(root, memory::NATIVE_STACK_TOP - PAGE, memory::WRITE)?; }
        Some(())
    };
    if map_all().is_none() {
        memory::destroy(root);
        return None;
    }
    Some(root)
}

// Copies between the current process's address space and the kernel.
// The whole range is validated before any byte moves.
fn copy_from_user(dst: &mut [u8], address: usize) -> bool {
    let Some(chunks) = memory::user_chunks(address, dst.len(), false) else { return false };
    let mut offset = 0;
    for chunk in chunks {
        dst[offset..offset + chunk.len()].copy_from_slice(chunk);
        offset += chunk.len();
    }
    true
}

fn copy_to_user(address: usize, src: &[u8]) -> bool {
    let Some(chunks) = memory::user_chunks(address, src.len(), true) else { return false };
    let mut offset = 0;
    for chunk in chunks {
        chunk.copy_from_slice(&src[offset..offset + chunk.len()]);
        offset += chunk.len();
    }
    true
}

fn user_equals(address: usize, length: usize, expected: &[u8]) -> bool {
    if expected.len() != length { return false }
    let Some(chunks) = memory::user_chunks(address, length, false) else { return false };
    let mut offset = 0;
    for chunk in chunks {
        if chunk != &expected[offset..offset + chunk.len()] { return false }
        offset += chunk.len();
    }
    true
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

// The Linux service reads and writes frame and fp of a thread blocked in a
// call, at offsets 0 and 288 of this page, so the layout is fixed.
#[repr(C)]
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
    root: usize,     // Translation tables, or zero once the process has exited.
    link: usize,     // Next process in Scheduler.processes.
    // Linux thread group ID: the leader's ID, shared by every thread on the
    // same translation tables. Native processes are their own group.
    group: usize,
    reserved: usize, // ID set aside for the thread a pending clone creates.
    zombie: bool,    // A Linux leader that exited while its threads run on.
    call: usize,     // Linux call number of the pending request.
    signal: bool,    // The service asked to check this thread's signals.
}
const _: () = assert!(core::mem::offset_of!(Process, fp) == 288);

fn process(base: usize) -> *mut Process {
    base as *mut Process
}

// Walks the process list. The successor is read before yielding, so the
// caller may release the yielded process.
struct Processes(usize);

impl Iterator for Processes {
    type Item = usize;
    fn next(&mut self) -> Option<usize> {
        let base = self.0;
        if base == 0 { return None }
        self.0 = unsafe { (*process(base)).link };
        Some(base)
    }
}

const _: () = assert!(size_of::<Process>() <= PAGE);

struct Scheduler {
    current: usize,
    processes: usize,
    head: usize,
    tail: usize,
    sleeping: usize, // Sorted by deadline, using Process.next while asleep.
    retry_host: bool,
    last_request: usize,
    last_id: usize,
    pipes: pipes::Table,
}

impl Scheduler {
    fn processes(&self) -> Processes { Processes(self.processes) }

    // Frees a bookkeeping page after the process has exited and its status
    // is no longer needed.
    fn release(&mut self, base: usize) {
        unsafe {
            (*process(base)).id = 0;
            let mut link = &mut self.processes;
            while *link != base { link = &mut (*process(*link)).link; }
            *link = (*process(base)).link;
        }
        if self.current == base { self.current = 0; }
        memory::free_page(base);
    }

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

    fn dequeue(&mut self, base: usize) {
        let mut previous = 0;
        let mut cursor = self.head;
        while cursor != 0 && cursor != base {
            previous = cursor;
            cursor = unsafe { (*process(cursor)).next };
        }
        if cursor == 0 { return }
        let next = unsafe { (*process(base)).next };
        if previous == 0 { self.head = next } else { unsafe { (*process(previous)).next = next } }
        if self.tail == base { self.tail = previous; }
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
        memory::activate(unsafe { (*process(next)).root });
    }

    fn create(&mut self, image: Image, owner: usize, waiter: usize) -> Option<usize> {
        let id = self.last_id.checked_add(1).filter(|&id| id != LAUNCH_ERROR)?;
        let base = memory::alloc_page()?;
        let Some(root) = load_image(image) else {
            memory::free_page(base);
            return None;
        };
        self.last_id = id;
        let mut frame = Frame::initial();
        // A Linux app first asks the service to start it: the pending check
        // carries its catalog name in x0 and x1, and the reply execs it.
        if image.linux { [frame.regs[0], frame.regs[1]] = [image.name, image.name_len]; }
        let fp = FpState { vectors: [[0; 2]; 32], control: 0, status: 0 };
        unsafe {
            process(base).write(Process { frame, fp, linux: image.linux, request: 0, waiter, next: 0, id, owner, exit_status: None, deadline: 0, inbox_head: 0, inbox_len: 0, receiving: false, root, link: self.processes, group: id, reserved: 0, zombie: false, call: 0, signal: image.linux });
        }
        self.processes = base;
        self.enqueue(base);
        Some(base)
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
        // A blocked transfer re-enters the syscall and validates again.
        if memory::user_chunks(address, length, end == pipes::End::Read).is_none() {
            frame.regs[0] = LAUNCH_ERROR;
            return;
        }
        // No transfer exceeds the pipe capacity, so bounce through the stack.
        let mut bounce = [0u8; pipes::CAPACITY];
        let bounce = &mut bounce[..length.min(pipes::CAPACITY)];
        let pipe = &mut self.pipes.slots[index];
        let result = match end {
            pipes::End::Read => pipe.read(bounce),
            pipes::End::Write => {
                copy_from_user(bounce, address);
                pipe.write(bounce)
            }
        };
        match result {
            Some((count, wake)) => {
                if end == pipes::End::Read { copy_to_user(address, &bounce[..count]); }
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
        for base in self.processes() {
            unsafe {
                let child = process(base);
                if (*child).id != id || (*child).owner != self.current { continue }
                if let Some(status) = (*child).exit_status {
                    frame.regs[0] = status as usize;
                    self.release(base);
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
        // A completed exit_group may have ended the interrupted thread.
        if self.current == 0 {
            self.resume_next(frame);
        } else if self.head != 0 {
            unsafe { (*process(self.current)).frame = *frame; }
            self.enqueue(self.current);
            self.resume_next(frame);
        }
    }

    fn finish(&mut self, frame: &mut Frame, status: usize) {
        let current = self.current;
        // A fault in any Linux thread ends its whole thread group.
        if unsafe { (*process(current)).linux } { self.exit_linux(current, status, true) }
        else { self.retire(current, status) }
        self.resume_next(frame);
    }

    // Live threads of a Linux thread group, the leader included unless it
    // has already exited.
    fn members(&self, group: usize) -> impl Iterator<Item = usize> + use<> {
        self.processes().filter(move |&base| unsafe {
            let p = &*process(base);
            p.linux && p.id != 0 && p.root != 0 && p.group == group && !p.zombie
        })
    }

    // Ends one Linux thread, or with whole set, its entire thread group.
    // The group's status goes to the leader's owner once no thread is left.
    fn exit_linux(&mut self, base: usize, status: usize, whole: bool) {
        let group = unsafe { (*process(base)).group };
        let leader = self.processes()
            .find(|&b| unsafe { let p = &*process(b); p.linux && p.id == group && p.root != 0 })
            .unwrap_or(base);
        if whole {
            for member in self.members(group) {
                if member != leader { self.drop_thread(member); }
            }
        } else {
            self.drop_thread(base);
            if self.members(group).next().is_some() { return }
        }
        unsafe { (*process(leader)).zombie = false; }
        self.retire(leader, status);
    }

    // Stops a thread whose translation tables other threads still use.
    // A leader stays behind as a zombie so its owner can collect the status.
    fn drop_thread(&mut self, base: usize) {
        unsafe {
            let p = &mut *process(base);
            p.request = 0;
            self.dequeue(base);
            if p.id == p.group {
                p.zombie = true;
                if self.current == base { self.current = 0; }
            } else {
                p.root = 0;
                self.release(base);
            }
        }
    }

    // Starts the thread a completed clone asked for: a copy of the parent's
    // registers on the same tables, with x0 zero and optionally a new stack
    // and thread pointer.
    fn spawn(&mut self, parent: usize, stack: usize, tls: usize, flags: u32) -> Option<()> {
        let id = core::mem::take(unsafe { &mut (*process(parent)).reserved });
        if id == 0 { return None }
        let base = memory::alloc_page()?;
        unsafe {
            if parent == self.current { save_fp(&raw mut (*process(parent)).fp); }
            let mut child = *process(parent);
            child.frame.regs[0] = 0;
            if stack != 0 { child.frame.sp = stack; }
            if flags & linux::SET_TLS != 0 { child.frame.thread_pointer = tls; }
            child.id = id;
            child.owner = 0;
            child.waiter = 0;
            child.exit_status = None;
            child.inbox_head = 0;
            child.inbox_len = 0;
            child.receiving = false;
            child.request = 0;
            child.signal = false;
            child.link = self.processes;
            process(base).write(child);
        }
        self.processes = base;
        self.enqueue(base);
        Some(())
    }

    // Starts the child a completed fork asked for: a copy of the parent's
    // registers on a copy of its address space, in a thread group of its
    // own. Nothing waits for it in the kernel; the service learns its exit
    // status when its address space is released.
    fn fork(&mut self, parent: usize, stack: usize, tls: usize, flags: u32) -> Option<()> {
        let id = core::mem::take(unsafe { &mut (*process(parent)).reserved });
        if id == 0 { return None }
        let source = unsafe { (*process(parent)).root };
        let base = memory::alloc_page();
        let root = base.and_then(|_| memory::copy_space(source));
        let (Some(base), Some(root)) = (base, root) else {
            if let Some(base) = base { memory::free_page(base); }
            linux::released(id, linux::NOT_STARTED);
            return None;
        };
        unsafe {
            linux::inherit((*process(parent)).group, id);
            if parent == self.current { save_fp(&raw mut (*process(parent)).fp); }
            let mut child = *process(parent);
            child.frame.regs[0] = 0;
            if stack != 0 { child.frame.sp = stack; }
            if flags & linux::SET_TLS != 0 { child.frame.thread_pointer = tls; }
            child.id = id;
            child.group = id;
            child.root = root;
            child.owner = 0;
            child.waiter = 0;
            child.exit_status = None;
            child.inbox_head = 0;
            child.inbox_len = 0;
            child.receiving = false;
            child.request = 0;
            child.signal = false;
            child.zombie = false;
            child.link = self.processes;
            process(base).write(child);
            if flags & linux::VFORK_WAIT != 0 { (*process(parent)).signal = true; }
        }
        self.processes = base;
        self.enqueue(base);
        Some(())
    }

    // Gives a Linux process an empty address space for a completed execve.
    // Its other threads end. It restarts at entry with SP at stack, zeroed
    // registers, FP state, and thread pointer.
    fn exec(&mut self, caller: usize, entry: usize, stack: usize) -> Option<()> {
        let group = unsafe { (*process(caller)).group };
        for member in self.members(group) {
            if member != caller {
                unsafe {
                    let m = &mut *process(member);
                    if m.id == group {
                        let c = &mut *process(caller);
                        c.owner = m.owner;
                        c.waiter = m.waiter;
                        m.owner = 0;
                        m.waiter = 0;
                        m.id = 0;
                    }
                }
                self.drop_thread(member);
            }
        }
        let fresh = memory::new_space()?;
        unsafe {
            let p = &mut *process(caller);
            p.id = group;
            let old = core::mem::replace(&mut p.root, fresh);
            // Leave the old tables before freeing them if they are active.
            if self.current == 0 || (*process(self.current)).root == old || self.current == caller {
                memory::kernel_space();
            }
            memory::destroy(old);
            p.frame = Frame { regs: [0; 31], sp: stack, pc: entry, status: Frame::initial().status, thread_pointer: 0 };
            p.fp = FpState { vectors: [[0; 2]; 32], control: 0, status: 0 };
            // The caller's FP registers may still be live in hardware.
            if self.current == caller { restore_fp(&raw const p.fp); }
        }
        Some(())
    }

    fn retire(&mut self, exiting_base: usize, status: usize) {
        if unsafe { (*process(exiting_base)).id } == 1 {
            // A death by signal (FAULT plus its number) exits as 128 plus it.
            stop_guest(match status { FAULT => 1, s if s > FAULT => (128 + s - FAULT) as u8, s => s as u8 });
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
            (*exiting).request = 0;
            self.dequeue(exiting_base);
            // Leave the exiting address space before returning its pages.
            // No current process means a thread of this group was running.
            if exiting_base == self.current || self.current == 0 { memory::kernel_space(); }
            memory::destroy(core::mem::take(&mut (*exiting).root));
            if (*exiting).linux { linux::released((*exiting).id, status); }
            // Orphan live children and release uncollected completions
            // before this parent's page can be reused.
            for base in self.processes() {
                let child = process(base);
                if (*child).owner == exiting_base {
                    (*child).owner = 0;
                    if (*child).exit_status.is_some() { self.release(base); }
                }
            }
            if waiter == 0 && (*exiting).owner != 0 {
                (*exiting).exit_status = Some(status as u16);
                if exiting_base == self.current { self.current = 0; }
            } else {
                self.release(exiting_base);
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
    handle(scheduler, frame, syndrome);
    check_flagged(scheduler, frame);
}

// Before a flagged Linux thread returns to EL0, hand it to the service,
// which may deliver a signal or, for a new app, exec it.
fn check_flagged(scheduler: &mut Scheduler, frame: &mut Frame) {
    while scheduler.current != 0 && unsafe { core::mem::take(&mut (*process(scheduler.current)).signal) } {
        scheduler.forward_linux(frame, linux::CHECK, [frame.regs[0], frame.regs[1]]);
    }
}

fn handle(scheduler: &mut Scheduler, frame: &mut Frame, syndrome: usize) {
    if syndrome == usize::MAX {
        scheduler.tick(frame);
        return;
    }
    let base = scheduler.current;
    if unsafe { (*process(base)).linux } {
        let number = frame.regs[8] as u32 as usize;
        if syndrome >> 26 == 0x15 && syndrome & 0xffff == 0 {
            scheduler.forward_linux(frame, number, [frame.regs[0], frame.regs[1]]);
        } else {
            // The service turns a fault into a signal, which a handler may catch.
            let address: usize;
            unsafe { asm!("mrs {}, far_el1", out(reg) address, options(nostack)); }
            // Lower-EL data abort, write, L3 permission fault. Retry the store.
            if syndrome >> 26 == 0x24 && syndrome & 0x7f == 0x4f {
                let p = unsafe { &*process(base) };
                if memory::make_writable(p.root, p.group, address) { return }
            }
            scheduler.forward_linux(frame, linux::FAULTED, [syndrome, address]);
        }
        return;
    }
    if syndrome >> 26 != 0x15 {
        scheduler.finish(frame, FAULT);
        return;
    }
    match syndrome & 0xffff {
        0 => {
            frame.regs[0] = match memory::user_chunks(frame.regs[0], frame.regs[1], false) {
                Some(chunks) => { chunks.for_each(|chunk| log(chunk)); 0 }
                None => 1,
            };
        }
        1 => scheduler.finish(frame, frame.regs[0] as u8 as usize),
        call @ (2 | 3 | 5 | 8) => {
            let [address, length, ..] = frame.regs;
            let image = memory::user_chunks(address, length, false)
                .and_then(|_| find_image(|name| user_equals(address, length, name)));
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
    memory::enable(catalog_end().next_multiple_of(PAGE));
    let image = find_image(|_| true).unwrap();
    let scheduler = unsafe { &mut *(&raw mut SCHEDULER) };
    assert!(scheduler.create(image, 0, 0).is_some());
    let mut frame = Frame::initial();
    arm_timer();
    scheduler.resume_next(&mut frame);
    check_flagged(scheduler, &mut frame);
    unsafe { enter_user(&frame) }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! { stop_guest(1) }
