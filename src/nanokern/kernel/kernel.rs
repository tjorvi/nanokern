#![no_std]
#![no_main]

use core::arch::{asm, global_asm};
use core::ptr::write_volatile;

// The EL1 core is mechanism only. Modules keep one flat namespace; the
// directories group them by subsystem:
//   machine/      interrupts, devices, page tables
//   sched/        the ready queues, selective waits, messages, pipes
//   chain/        the per-process call chain and its generic endpoints
//   personality/  how each kind of process's traps become calls
// The contract with EL0 servers lives in the top-level abi/, shared with
// guest/server.rs.
#[path = "../limits.rs"] mod limits;
#[path = "machine/smp.rs"] mod smp;
#[path = "machine/gic.rs"] mod gic;
#[path = "machine/device.rs"] mod device;
#[path = "machine/memory.rs"] mod memory;
#[path = "machine/records.rs"] mod records;
#[path = "machine/frames.rs"] mod frames;
#[path = "sched/queue.rs"] mod queue;
use queue::Queue;
#[path = "sched/ready.rs"] mod ready;
#[path = "sched/capacity.rs"] mod capacity;
#[path = "sched/waits.rs"] mod waits;
#[path = "sched/messages.rs"] mod messages;
#[path = "sched/pipes.rs"] mod pipes;
#[path = "sched/accounts.rs"] mod accounts;
#[path = "../guest/metrics.rs"] mod metrics;
#[path = "chain/sets.rs"] mod sets;
#[path = "chain/pipeline.rs"] mod pipeline;
#[path = "chain/services.rs"] mod services;
#[path = "chain/calls.rs"] mod calls;
#[path = "chain/profile.rs"] mod profile;
#[path = "chain/supervisor.rs"] mod supervisor;
#[path = "chain/answers.rs"] mod answers;
#[path = "chain/server.rs"] mod server;
#[path = "personality/native.rs"] mod native;
#[path = "personality/linux.rs"] mod linux;
use memory::{CATALOG, PAGE};
#[path = "../guest/panic.rs"]
mod panic;

global_asm!(include_str!("entry.S"));

const EXIT: *mut u8 = 0x7000_0001 as *mut u8;
const LOG_LENGTH: *mut u32 = 0x7000_0004 as *mut u32;
const LOG_CAPACITY: usize = 4096;
const CAPACITY_CONTROL: usize = 0x7000_0040; // Optional CPU control register.

unsafe extern "C" {
    fn idle_until_irq();
    fn save_fp(state: *mut FpState);
    fn restore_fp(state: *const FpState);
    fn enter_user(frame: &Frame) -> !;
    static mut __log_buffer: [u8; LOG_CAPACITY];
    static __capacity: core::sync::atomic::AtomicU64; // 0x400F0000 in kernel.ld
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
    accounts::flush_all();
    unsafe { write_volatile(EXIT, status) }
    loop { core::hint::spin_loop() }
}

// Each process owns one kernel-only bookkeeping slot, which identifies it,
// plus its translation tables and EL0 pages until it exits.
const FAULT: usize = 256;
const LAUNCH_ERROR: usize = usize::MAX;
// Guarded by the EL1 lock (machine/smp.rs).
static mut SCHEDULER: Scheduler = Scheduler {
    device_owners: [0; device::COUNT], processes: 0,
    woken: Queue::EMPTY, depth: [0; limits::native::MAX_CPUS], ready: 0,
    sleeping: Queue::EMPTY, timer_cpu: 0, capacity: capacity::Capacity::INITIAL,
    waiting: [0; 3], idle_cpus: 0, waking_cpus: 0, handoff: false,
    retry_host: false, host_pending: false, last_request: 0, last_id: 0,
    servers: server::Directory::new(), pipes: pipes::Table::new(),
};

#[inline]
fn set_fp_el0(allow: bool) {
    let val: usize = if allow { 3 << 20 } else { 1 << 20 };
    unsafe { asm!("msr cpacr_el1, {}", "isb", in(reg) val, options(nostack)); }
}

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

// A catalog record: the app's personality (an index into
// calls::PERSONALITIES), its name, and an unsupervised app's page-aligned
// regions, each a header followed by its file bytes. A supervisor builds a
// supervised app's image itself.
#[derive(Clone, Copy)]
struct Image { devices: usize, personality: u8, name: usize, name_len: usize, regions: usize, count: usize }

impl Image {
    fn supervised(&self) -> bool { calls::PERSONALITIES[self.personality as usize].supervised.is_some() }
}

// The trusted runner packs the catalog before boot. EL0 has no mapping for it.
fn find_image(matches: impl Fn(u8, &[u8]) -> bool) -> Option<Image> {
    let mut cursor = CATALOG + 8;
    while cursor < catalog_end() {
        let name_len = read_u32(cursor);
        let count = read_u32(cursor + 4);
        let kind = read_u32(cursor + 8);
        let personality = kind & !device::GRANTS;
        let name = cursor + 12;
        cursor = name + name_len;
        let image = Image { devices: (kind & device::GRANTS) >> 8, personality: personality as u8, name, name_len, regions: cursor, count };
        for _ in 0..count { cursor += 20 + read_u32(cursor + 16); }
        if personality < calls::PERSONALITIES.len() && matches(personality as u8, unsafe { core::slice::from_raw_parts(name as *const u8, name_len) }) { return Some(image) }
    }
    None
}

// Builds a fresh address space holding the image's regions and, for an
// unsupervised app, a zeroed stack page. A supervised app's space starts empty.
fn load_image(image: Image, instance: usize) -> Option<usize> {
    let root = memory::new_space()?;
    let map_all = || -> Option<()> {
        let mut cursor = image.regions;
        for _ in 0..image.count {
            let va = read_u64(cursor);
            let pages = read_u32(cursor + 8);
            let flags = read_u32(cursor + 12) as u32;
            let length = read_u32(cursor + 16);
            cursor += 20;
            // Every native program's metrics region.
            if flags == 8 && length == 8 && va == memory::METRICS_VA {
                memory::share_metrics(root, va, pages, read_u64(cursor))?;
                cursor += length;
                continue;
            }
            // An anonymous server can receive a grant of the supervisor's part of
            // the host window.
            if flags == 8 && image.devices & 2 != 0 && length == 8 && va > device::SERVICE {
                // What the host service in the second slot shares.
                memory::map_service(root, va, pages)?;
                cursor += length;
                continue;
            }
            // Anonymous servers can request private zero-on-touch storage
            // or one disjoint slice of a runner-provided shared region.
            if flags == 22 && image.name_len == 0 && length == 0 {
                memory::reserve(root, va, pages, memory::READ | memory::WRITE)?;
                continue;
            }
            if flags == 8 && image.name_len == 0 && matches!(length,8|16) {
                let mut physical = read_u64(cursor);
                if length == 16 {
                    if instance >= read_u64(cursor + 8) {return None}
                    physical = physical.checked_add(instance.checked_mul(pages.checked_mul(PAGE)?)?)?;
                }
                if physical >= memory::NANOFS_BASE { memory::share_image(root, va, pages, physical)?; }
                else { memory::share(root, va, pages, memory::READ | memory::WRITE, physical)?; }
                cursor += length;
                continue;
            }
            // Instantiated services only pay for the BSS pages they touch.
            let eager = if image.personality==limits::native::INSTANCE_PERSONALITY && flags==6 {
                length.div_ceil(PAGE).min(pages)
            } else { pages };
            if eager<pages { memory::reserve(root,va+eager*PAGE,pages-eager,flags)?; }
            for i in 0..eager {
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
        if image.devices & 1 != 0 { memory::map_device(root, image.name_len == 0 && image.personality == 0)?; }
        if !image.supervised() { memory::map(root, memory::NATIVE_STACK_TOP - PAGE, memory::WRITE)?; }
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
    let _in = accounts::enter(accounts::IN_COPY);
    let Some(chunks) = memory::user_chunks(address, dst.len(), false) else { return false };
    let mut offset = 0;
    for chunk in chunks {
        dst[offset..offset + chunk.len()].copy_from_slice(chunk);
        offset += chunk.len();
    }
    true
}

fn copy_to_user(address: usize, src: &[u8]) -> bool {
    let _in = accounts::enter(accounts::IN_COPY);
    let Some(chunks) = memory::user_chunks(address, src.len(), true) else { return false };
    let mut offset = 0;
    for chunk in chunks {
        chunk.copy_from_slice(&src[offset..offset + chunk.len()]);
        offset += chunk.len();
    }
    true
}

fn user_equals(address: usize, length: usize, expected: &[u8]) -> bool {
    let _in = accounts::enter(accounts::IN_COPY);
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

// A runnable thread's saved machine state belongs to exactly one CPU.
// Shared operations use the owning CPU's visitor before touching it.
// The supervisor can access offsets 0, 280 and 288 while blocked.
#[repr(C)]
#[derive(Clone, Copy)]
struct Saved {
    frame: Frame,
    wait_status: usize,
    fp: FpState,
    next: usize,     // Queue link, also used while sleeping.
    slice: usize,    // Ticks left before it counts as busy.
    cpu_ticks: u64,
    account: usize,  // Group counter, assigned on first run.
    local_root: usize, // Nonzero if a local switch may return here.
    fp_cpu: u8,      // CPU + 1 with the latest register image, or zero.
    uses_fp: bool,
    busy: bool,
}
const _: () = assert!(core::mem::offset_of!(Saved, wait_status) == 280);
const _: () = assert!(core::mem::offset_of!(Saved, fp) == 288);

// Process metadata is only accessed with the shared lock held. Keeping
// this separate avoids aliasing a local switch while walking the list.
#[derive(Clone)]
struct Process {
    waiter: usize,
    id: usize,
    owner: usize,    // Parent entitled to collect the exit status, or zero.
    exit_status: Option<u16>,
    wait: Option<waits::Wait>,
    inbox_head: usize,
    inbox_len: usize,
    personality: u8,
    request: usize,
    root: usize,     // Translation tables, or zero after exit.
    link: usize,     // Next process in Scheduler.processes.
    group: usize,    // Group leader's ID, shared by all threads on the same tables.
    reserved: usize, // ID set aside for a pending clone.
    budget: usize,   // Reserved-page first-touch budget (usize::MAX = unlimited).
    zombie: bool,    // A group leader that exited while its threads run on.
    call: usize,     // Call number of the pending request.
    check: bool,     // Consult the supervisor before returning to EL0.
    lane: u8,        // CPU + 1 if running or on a local queue, zero otherwise.
    sets: sets::Bindings,
    services: services::State,
    mailbox: usize, // Private reference, never passed to EL0.
    hooks: [usize; calls::HOOK_WORDS],
}

fn saved(base: usize) -> *mut Saved { base as *mut Saved }
fn process(base: usize) -> *mut Process { unsafe { saved(base).add(1).cast() } }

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
    device_owners: [usize; device::COUNT],
    processes: usize,
    woken: Queue,
    depth: [usize; limits::native::MAX_CPUS], // Local queue lengths, excluding running threads.
    ready: usize, // Both kinds, excluding running threads.
    capacity: capacity::Capacity,
    timer_cpu: usize, // CPU responsible for the head of the sleep list.
    sleeping: Queue, // Sorted by deadline, using Saved.next while asleep.
    // Threads waiting, by what an idle guest would be waiting on
    // (accounts::IDLE_DEVICE, IDLE_SERVICE, IDLE_TIMER).
    waiting: [usize; 3],
    // vCPUs waiting for an interrupt with nothing to run, and those woken
    // for ready work that have not taken the lock yet, a bit each.
    idle_cpus: u16,
    waking_cpus: u16,
    handoff: bool,
    retry_host: bool,
    host_pending: bool, // The last host poll stopped before the runner ran dry.
    last_request: usize,
    last_id: usize,
    servers: server::Directory,
    pipes: pipes::Table,
}

impl Scheduler {
    #[inline(always)]
    pub(crate) fn current(&self) -> usize { smp::this_cpu().current }

    #[inline(always)]
    pub(crate) fn set_current(&mut self, base: usize) { smp::this_cpu().current = base; }

    fn processes(&self) -> Processes { Processes(self.processes) }

    // Frees a bookkeeping slot after the process has exited and its status
    // is no longer needed.
    fn release(&mut self, base: usize) {
        unsafe {
            (*process(base)).id = 0;
            (*process(base)).lane = 0;
            let mut link = &mut self.processes;
            while *link != base { link = &mut (*process(*link)).link; }
            *link = (*process(base)).link;
        }
        self.free_record(base);
    }

    // Mailbox servers have records but are never in the guest process list.
    fn free_record(&mut self, base: usize) {
        for id in 0..smp::num_cpus() {
            smp::visit(id, |cpu| {
                if cpu.current == base { cpu.current = 0; }
                if cpu.fp_owner == base { cpu.fp_owner = 0; }
                if cpu.payer == base { cpu.payer = 0; }
            });
        }
        unsafe { process(base).drop_in_place(); }
        records::free(base);
    }

    // A supervisor may read or replace the registers of a blocked caller.
    pub(crate) fn flush_fp(&mut self, target: usize) {
        let _in = accounts::enter(accounts::IN_FP);
        let cpu = smp::this_cpu();
        if cpu.fp_live(target) {
            set_fp_el0(true);
            unsafe { save_fp(&raw mut (*saved(target)).fp); }
            set_fp_el0(false);
        }
        if target != 0 { unsafe { (*saved(target)).fp_cpu = 0; } }
        if cpu.fp_owner == target { cpu.fp_owner = 0; }
    }

    fn take_fp(&mut self) {
        let cur = self.current();
        unsafe { (*saved(cur)).uses_fp = true; }
        set_fp_el0(true);
        smp::this_cpu().load_fp(cur);
    }

    fn with_owner<T>(&self, base: usize, work: impl FnOnce(&mut Saved) -> T) -> T {
        let lane = unsafe { (*process(base)).lane };
        if lane == 0 { return work(unsafe { &mut *saved(base) }) }
        smp::visit(lane as usize - 1, |_| work(unsafe { &mut *saved(base) }))
    }

    fn revoke(&self, base: usize) {
        let lane = unsafe { (*process(base)).lane };
        if lane != 0 {
            let id = lane as usize - 1;
            smp::visit(id, |cpu| {
                unsafe { (*saved(base)).local_root = 0; }
                if cpu.current == base && id != smp::cpu_id() {
                    gic::send_resched(1 << id);
                }
            });
        } else {
            unsafe { (*saved(base)).local_root = 0; }
        }
    }

    fn ticks(&self, base: usize) -> u64 {
        let lane = unsafe { (*process(base)).lane };
        if lane == 0 { return unsafe { (*saved(base)).cpu_ticks } }
        smp::visit(lane as usize - 1, |cpu| {
            let ticks = unsafe { (*saved(base)).cpu_ticks };
            if cpu.payer == base { ticks.saturating_add(now().saturating_sub(cpu.charged) as u64) }
            else { ticks }
        })
    }

    // Shoot down any sibling thread of `group` (other than `keep`) currently
    // executing on another vCPU, waiting until it has detached from its tables.
    fn shootdown_group(&mut self, group: usize, keep: usize) {
        if smp::num_cpus() <= 1 { return }
        let me = (smp::cpu_id() + 1) as u8;
        loop {
            let mut mask = 0u16;
            for member in self.members(group) {
                if member == keep { continue }
                let m = unsafe { &mut *process(member) };
                if m.lane != 0 && m.lane != me {
                    let id = m.lane as usize - 1;
                    smp::visit(id, |cpu| {
                        unsafe { (*saved(member)).local_root = 0; }
                        if cpu.current == member {
                            mask |= 1u16 << id;
                        }
                    });
                }
            }
            if mask == 0 { return }
            smp::stop(mask);
            gic::send_resched(mask);
            let _ = self.wake_for_ready();
            accounts::unlock();
            smp::wait_for_stop(mask);
            accounts::lock(accounts::SITE_SHOOTDOWN);
        }
    }

    fn resume_next(&mut self, frame: &mut Frame) {
        let _in = accounts::enter(accounts::IN_PICK);
        let prev = self.current();
        if prev != 0 {
            unsafe { (*process(prev)).lane = 0; }
            smp::this_cpu().save_leaving(prev);
            self.set_current(0);
        }
        self.pay(0);
        let next = loop {
            if self.capacity.admitted() {
                if let Some(next) = self.next_ready() { break next; }
            }
            self.account_idle();
            memory::kernel_space();
            self.expire_timers();
            // A timer may have made a thread ready: run it here.
            if !self.idle() && self.capacity.admitted() { continue }
            self.going_idle();
            if !self.capacity.admitted() { self.parked(); }
            self.program_timer(None);
            accounts::unlock();
            unsafe { idle_until_irq(); }
            accounts::lock(accounts::SITE_IDLE);
            self.back_from_idle();
            self.charge();
            self.timer_elapsed();
        };
        self.switch_to(next, frame);
    }

    // Select a process that is off the run queue. The caller has already
    // saved the outgoing frame, whether scheduling or handing off directly.
    fn switch_to(&mut self, next: usize, frame: &mut Frame) {
        let _in = accounts::enter(accounts::IN_SWITCH);
        let prev = self.current();
        if prev != 0 && prev != next {
            unsafe { (*process(prev)).lane = 0; }
            // On SMP, save FP before prev can ever be picked up by another vCPU.
            smp::this_cpu().save_leaving(prev);
        }
        self.pay(next);
        self.account_run(next);
        unsafe { (*process(next)).lane = (smp::cpu_id() + 1) as u8; }
        smp::this_cpu().restore(next, frame);
        memory::activate(unsafe { (*process(next)).root });
    }

    fn create(&mut self, image: Image, owner: usize, waiter: usize) -> Option<usize> {
        self.create_instance(image,owner,waiter,0)
    }

    fn create_instance(&mut self, image: Image, owner: usize, waiter: usize, instance: usize) -> Option<usize> {
        let id = self.last_id.checked_add(1).filter(|&id| id != LAUNCH_ERROR)?;
        if !self.devices_free(image.devices) { return None }
        let devices = image.devices;
        let base = Self::allocate_process(image, id, owner, waiter, instance)?;
        self.own_devices(base, devices);
        self.last_id = id;
        unsafe { (*process(base)).link = self.processes; }
        self.processes = base;
        self.enqueue(base);
        Some(base)
    }

    fn allocate_process(image: Image, id: usize, owner: usize, waiter: usize, instance: usize) -> Option<usize> {
        let base = records::alloc()?;
        let modes = calls::PERSONALITIES[image.personality as usize].supervised.as_ref().map_or(&[][..], |l| l.sets);
        let Some(sets) = sets::Bindings::new(modes) else {
            records::free(base);
            return None;
        };
        let Some(root) = load_image(image, instance) else {
            records::free(base);
            return None;
        };
        let mut frame = Frame::initial();
        // A supervised app first asks its supervisor to start it: the pending
        // check carries its catalog name in x0 and x1, and the reply execs it.
        let supervised = image.supervised();
        if supervised { [frame.regs[0], frame.regs[1]] = [image.name, image.name_len]; }
        let fp = FpState { vectors: [[0; 2]; 32], control: 0, status: 0 };
        accounts::created(id, &image);
        unsafe {
            saved(base).write(Saved { frame, wait_status: 0, fp, next: 0, slice: ready::slice(),
                busy: false, cpu_ticks: 0, fp_cpu: 0, uses_fp: false, account: 0, local_root: 0 });
            process(base).write(Process { personality: image.personality, request: 0, waiter,
                id, owner, exit_status: None, wait: None, inbox_head: 0, inbox_len: 0, root,
                link: 0, group: id, reserved: 0, budget: usize::MAX, zombie: false, call: 0,
                check: supervised, lane: 0, sets, services:services::State::default(), mailbox: 0, hooks: [0; calls::HOOK_WORDS] });
        }
        Some(base)
    }

    fn pipe_io(&mut self, frame: &mut Frame, end: pipes::End) {
        let [handle, address, length, ..] = frame.regs;
        let cur = self.current();
        let Some(index) = self.pipes.lookup(handle, end, cur) else {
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
                unsafe { (*saved(cur)).frame = *frame; }
                self.resume_next(frame);
            }
        }
    }

    fn sleep(&mut self, frame: &mut Frame) {
        let ms = frame.regs[0];
        frame.regs[0] = 0;
        if ms == 0 { return }
        let Some(deadline) = deadline_after(ms) else {
            frame.regs[0] = LAUNCH_ERROR;
            return;
        };
        let cur = self.current();
        unsafe { (*saved(cur)).frame = *frame; }
        self.wait_for(cur, waits::events::TIMER, deadline, |s, base, _, _| s.enqueue(base));
        self.resume_next(frame);
    }

    fn wait_child(&mut self, frame: &mut Frame) {
        let id = frame.regs[0];
        let cur = self.current();
        frame.regs[0] = LAUNCH_ERROR;
        if id == 0 { return }
        for base in self.processes() {
            unsafe {
                let child = process(base);
                if (*child).id != id || (*child).owner != cur { continue }
                if let Some(status) = (*child).exit_status {
                    frame.regs[0] = status as usize;
                    self.release(base);
                } else {
                    (*child).waiter = cur;
                    (*saved(cur)).frame = *frame;
                    self.resume_next(frame);
                }
                return;
            }
        }
    }

    fn timer_elapsed(&mut self) {
        let started = now();
        let (deadline, control): (usize, usize);
        unsafe {
            asm!("mrs {}, cntv_cval_el0", "mrs {}, cntv_ctl_el0",
                 out(reg) deadline, out(reg) control, options(nostack));
        }
        // ISTATUS: the deadline has passed, so this interrupt is (also) the timer's.
        if control & 5 == 5 { profile::record(profile::LATENESS, deadline); }
        // Only the runner's lines need exits, each for its own source. New
        // host datagrams are announced once, so a host poll that stopped
        // early (a full inbox or the per-interrupt budget) resumes on later
        // interrupts.
        let id = gic::acknowledge();
        if let Some(index) = id.checked_sub(gic::DEVICES).filter(|&i| i < device::COUNT) { self.device_interrupt(index); }
        if id == gic::CAPACITY { self.change_capacity(); }
        if id == gic::REPLIES { self.poll_supervisor(); }
        if id == gic::MESSAGES || self.host_pending { self.poll_host(); }
        self.expire_timers();
        if id != gic::SPURIOUS { gic::complete(id); }
        profile::record(profile::INTERRUPT, started);
    }

    fn tick(&mut self, frame: &mut Frame) {
        self.charge();
        self.timer_elapsed();
        // A completed exit_group may have ended the interrupted thread.
        if self.current() == 0 { self.resume_next(frame); }
    }

    fn finish(&mut self, frame: &mut Frame, status: usize) {
        let current = self.current();
        // A fault in any thread ends its whole thread group.
        self.exit_thread(current, status, true);
        self.resume_next(frame);
    }

    // The leader remains the owner of retired threads' time and the
    // parent's wait even after its own thread exits.
    fn group_records(&self, group: usize) -> impl Iterator<Item = usize> + use<> {
        self.processes().filter(move |&base| unsafe {
            let p = &*process(base);
            p.id != 0 && p.root != 0 && p.group == group
        })
    }

    fn members(&self, group: usize) -> impl Iterator<Item = usize> + use<> {
        self.group_records(group).filter(|&base| !unsafe { (*process(base)).zombie })
    }

    // Ends one thread, or with whole set, its entire thread group. The
    // group's status goes to the leader's owner once no thread is left.
    fn exit_thread(&mut self, base: usize, status: usize, whole: bool) {
        let group = unsafe { (*process(base)).group };
        if smp::this_cpu().payer == base { self.pay(0); }
        let leader = self.processes()
            .find(|&b| unsafe { let p = &*process(b); p.id == group && p.root != 0 })
            .unwrap_or(base);
        if whole {
            if base == self.current() { unsafe { (*process(base)).lane = 0; } }
            self.shootdown_group(group, base);
            for member in self.members(group) {
                if member != leader { self.drop_thread(member); }
            }
        } else {
            // Keep the group's charged time after a worker is reaped. A
            // zombie leader retains its account until the last thread exits.
            if base != leader {
                let ticks = self.ticks(base);
                self.with_owner(leader, |p| p.cpu_ticks = p.cpu_ticks.saturating_add(ticks));
            }
            self.drop_thread(base);
            if self.members(group).next().is_some() { return }
        }
        unsafe { (*process(leader)).zombie = false; }
        self.lifecycle_notice([group, 3, 0, 0]);
        self.retire(leader, status);
    }

    // Stops a thread whose translation tables other threads still use.
    // A leader stays behind as a zombie so its owner can collect the status.
    fn drop_thread(&mut self, base: usize) {
        services::close(self,base);
        calls::cancel(self, base);
        self.cancel_wait(base);
        unsafe {
            let p = &mut *process(base);
            p.request = 0;
            self.dequeue(base);
            p.lane = 0;
            if p.id == p.group {
                p.zombie = true;
                if self.current() == base { self.set_current(0); }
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
        let base = records::alloc()?;
        self.flush_fp(parent);
        unsafe {
            self.share_slice(parent);
            let mut child = (*process(parent)).clone();
            child.mailbox=0;
            let mut state = *saved(parent);
            state.local_root = 0;
            state.frame.regs[0] = 0;
            if stack != 0 { state.frame.sp = stack; }
            if flags & supervisor::SET_TLS != 0 { state.frame.thread_pointer = tls; }
            child.id = id;
            state.cpu_ticks = 0;
            child.owner = 0;
            child.waiter = 0;
            child.exit_status = None;
            child.inbox_head = 0;
            child.inbox_len = 0;
            child.request = 0;
            child.check = false;
            child.lane = 0;
            child.link = self.processes;
            saved(base).write(state);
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
        let base = if self.notices_full() { None } else { records::alloc() };
        let sets = base.and_then(|_| {
            let p = unsafe { &*process(parent) };
            p.sets.fork(calls::lifecycle(p)?.sets)
        });
        let root = sets.as_ref().and_then(|_| memory::copy_space(source));
        memory::flush_asid(source);
        let (Some(base), Some(root)) = (base, root) else {
            if let Some(base) = base { records::free(base); }
            supervisor::released(id, supervisor::NOT_STARTED);
            if calls::lifecycle(unsafe { &*process(parent) }).is_some_and(|l| l.server_exits) {
                self.exit_notice(id, supervisor::NOT_STARTED);
            }
            return None;
        };
        self.flush_fp(parent);
        unsafe {
            self.share_slice(parent);
            let mut child = (*process(parent)).clone();
            child.mailbox=0;
            let mut state = *saved(parent);
            state.local_root = 0;
            state.frame.regs[0] = 0;
            if stack != 0 { state.frame.sp = stack; }
            if flags & supervisor::SET_TLS != 0 { state.frame.thread_pointer = tls; }
            child.id = id;
            state.cpu_ticks = 0;
            child.group = id;
            child.sets = sets.unwrap();
            state.account = 0;
            child.root = root;
            child.owner = 0;
            child.waiter = 0;
            child.exit_status = None;
            child.inbox_head = 0;
            child.inbox_len = 0;
            child.request = 0;
            child.check = false;
            child.zombie = false;
            child.lane = 0;
            child.link = self.processes;
            saved(base).write(state);
            process(base).write(child);
            if flags & supervisor::VFORK_WAIT != 0 { (*process(parent)).check = true; }
        }
        self.processes = base;
        self.lifecycle_notice([unsafe { (*process(parent)).group }, 1, id, unsafe { (*process(parent)).id }]);
        self.enqueue(base);
        Some(())
    }

    // Gives a supervised process an empty address space for a completed exec.
    // Its other threads end. It restarts at entry with SP at stack, zeroed
    // registers, FP state, and thread pointer.
    fn exec(&mut self, caller: usize, entry: usize, stack: usize) -> Option<()> {
        let group = unsafe { (*process(caller)).group };
        self.shootdown_group(group, caller);
        for member in self.group_records(group) {
            if member != caller {
                let ticks = self.ticks(member);
                unsafe {
                    let state = &mut *saved(caller);
                    state.cpu_ticks = state.cpu_ticks.saturating_add(ticks);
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
        services::close(self,caller);
        unsafe {
            let p = &mut *process(caller);
            // Only the program the catalog names gets its devices, not one
            // it runs in its place.
            let state = &mut *saved(caller);
            if state.frame.pc == Frame::initial().pc { memory::pass_service(p.root, fresh)?; } else { self.release_devices(caller); }
            if let Some(lifecycle) = calls::lifecycle(p) { p.sets.exec(lifecycle.sets); }
            p.id = group;
            let old = core::mem::replace(&mut p.root, fresh);
            // Leave the old tables before freeing them if they are active.
            let cur = self.current();
            if cur == 0 || (*process(cur)).root == old || cur == caller {
                memory::kernel_space();
            }
            memory::destroy(old);
            state.frame = Frame { regs: [0; 31], sp: stack, pc: entry, status: Frame::initial().status, thread_pointer: 0 };
            state.fp = FpState { vectors: [[0; 2]; 32], control: 0, status: 0 };
            state.fp_cpu = 0;
            state.uses_fp = false;
            state.local_root = 0;
            if smp::this_cpu().fp_owner == caller { smp::this_cpu().fp_owner = 0; set_fp_el0(false); }
        }
        self.lifecycle_notice([group, 2, 0, 0]);
        Some(())
    }

    fn retire(&mut self, exiting_base: usize, status: usize) {
        services::close(self,exiting_base);
        self.failed_service(exiting_base);
        calls::cancel(self, exiting_base);
        // Whatever registered the wait, never leave a freed page on the timer queue.
        self.cancel_wait(exiting_base);
        self.release_devices(exiting_base);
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
            let cur = self.current();
            if exiting_base == cur || cur == 0 { memory::kernel_space(); }
            memory::destroy(core::mem::take(&mut (*exiting).root));
            (*exiting).services.detach(self);
            if let Some(lifecycle) = calls::lifecycle(&*exiting) {
                supervisor::released((*exiting).id, status);
                if lifecycle.server_exits { self.exit_notice((*exiting).id, status); }
            }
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
                (*exiting).lane = 0;
                if exiting_base == self.current() { self.set_current(0); }
            } else {
                self.release(exiting_base);
            }
            if waiter != 0 {
                (*saved(waiter)).frame.regs[0] = status;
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

// The virtual counter deadline ms milliseconds from now, rounded up.
fn deadline_after(ms: usize) -> Option<usize> {
    let ticks = (ms as u128 * frequency() as u128).div_ceil(1000);
    usize::try_from(ticks).ok().and_then(|t| now().checked_add(t))
}

impl smp::Cpu {
    // SMP saves state on departure so migration is always safe. On one
    // CPU defer the save until a different thread uses FP. Soft-float
    // servers can leave their caller's registers undisturbed.
    fn fp_live(&self, base: usize) -> bool {
        base != 0 && self.fp_owner == base && unsafe { (*saved(base)).fp_cpu } == (smp::cpu_id() + 1) as u8
    }

    fn save_leaving(&mut self, base: usize) {
        if smp::num_cpus() > 1 && self.fp_live(base) {
            unsafe { save_fp(&raw mut (*saved(base)).fp); }
        }
    }

    fn load_fp(&mut self, base: usize) {
        if self.fp_live(base) { return }
        unsafe {
            if smp::num_cpus() == 1 && self.fp_live(self.fp_owner) {
                save_fp(&raw mut (*saved(self.fp_owner)).fp);
            }
            restore_fp(&raw const (*saved(base)).fp);
            (*saved(base)).fp_cpu = (smp::cpu_id() + 1) as u8;
        }
        self.fp_owner = base;
    }

    fn restore(&mut self, next: usize, frame: &mut Frame) {
        let enable = unsafe { (*saved(next)).uses_fp };
        if self.current == 0 || unsafe { (*saved(self.current)).uses_fp } != enable {
            set_fp_el0(enable);
        }
        if enable { self.load_fp(next); }
        *frame = unsafe { (*saved(next)).frame };
        self.current = next;
    }

    fn arm(&mut self, deadline: Option<usize>) {
        if self.armed == deadline { return }
        let enabled = self.armed.is_some();
        self.armed = deadline;
        unsafe {
            match deadline {
                Some(at) if enabled => asm!("msr cntv_cval_el0, {}", "isb", in(reg) at, options(nostack)),
                Some(at) => asm!("msr cntv_cval_el0, {}", "msr cntv_ctl_el0, {}", "isb",
                    in(reg) at, in(reg) 1usize, options(nostack)),
                None => asm!("msr cntv_ctl_el0, xzr", "isb", options(nostack)),
            }
        }
    }
}

#[unsafe(no_mangle)]
extern "C" fn dispatch(frame: &mut Frame, syndrome: usize) {
    if linux::local(syndrome, frame) { return }
    let spin = smp::lock();
    accounts::account_spin(spin);
    let scheduler = unsafe { &mut *(&raw mut SCHEDULER) };
    let cur = scheduler.current();
    accounts::locked(match syndrome {
        usize::MAX => accounts::SITE_IRQ,
        s if s >> 26 == 0x07 => accounts::SITE_FP,
        s if s >> 26 == 0x15 && cur != 0 && matches!(unsafe { (*process(cur)).personality }, 2 | 3 | limits::native::INSTANCE_PERSONALITY) => accounts::SITE_SERVER,
        s if s >> 26 == 0x15 => accounts::SITE_APP,
        _ => accounts::SITE_FAULT,
    }, spin);
    if cur != 0 && smp::stopping() {
        if syndrome == usize::MAX {
            let id = gic::acknowledge();
            if id != gic::SPURIOUS { gic::complete(id); }
        }
        unsafe { (*process(cur)).lane = 0; }
        scheduler.flush_fp(cur);
        scheduler.set_current(0);
        memory::kernel_space();
        smp::detached();
        scheduler.resume_next(frame);
    } else {
        handle(scheduler, frame, syndrome);
        if scheduler.capacity.admitted() { scheduler.reschedule(frame); }
        else { scheduler.withdraw(frame); }
    }
    check_flagged(scheduler, frame);
    let handoff = scheduler.wake_for_ready();
    scheduler.program_timer(handoff);
    accounts::unlock();
}

// Before a flagged thread returns to EL0, hand it to its supervisor, which
// may deliver a signal or, for a new app, exec it.
fn check_flagged(scheduler: &mut Scheduler, frame: &mut Frame) {
    let _in = accounts::enter(accounts::IN_SUPERVISOR);
    while scheduler.current() != 0 {
        if supervisor::resume_filtered(scheduler, frame) { continue }
        let cur = scheduler.current();
        if !unsafe { core::mem::take(&mut (*process(cur)).check) } {
            let p = unsafe { &*process(cur) };
            unsafe { (*saved(cur)).local_root = if linux::can_yield(p) { p.root } else { 0 }; }
            break
        }
        let call = calls::Call { number: calls::CHECK, args: [frame.regs[0], frame.regs[1]], caller: cur };
        calls::handle(scheduler, frame, call);
    }
}

fn handle(scheduler: &mut Scheduler, frame: &mut Frame, syndrome: usize) {
    if syndrome == usize::MAX {
        scheduler.tick(frame);
        return;
    }
    if syndrome >> 26 == 0x07 {
        scheduler.take_fp();
        return;
    }
    calls::trap(scheduler, frame, syndrome);
}

#[unsafe(no_mangle)]
extern "C" fn kernel(num_cpus: usize, cpu_id: usize, redistributor: usize, controlled: usize) -> ! {
    if cpu_id == 0 {
        let started = metrics::now();
        smp::set_num_cpus(num_cpus.max(1));
        memory::enable(catalog_end().next_multiple_of(PAGE));
        gic::init_distributor(controlled == 1);
        gic::init_cpu(redistributor);
        profile::init();
        accounts::init(started);
        let image = find_image(|_, name| !name.is_empty()).unwrap();
        let scheduler = unsafe { &mut *(&raw mut SCHEDULER) };
        scheduler.capacity.init(controlled == 1);
        scheduler.create(image, 0, 0).unwrap();
        // A private native driver is started alongside the initial application.
        if let Some(driver) = find_image(|kind, name| kind == 0 && name.is_empty()) {
            assert!(driver.devices == 1);
            let base = scheduler.create(driver, 0, 0).unwrap();
            unsafe { (*saved(base)).frame.regs[0] = 1; } // host client
        }
        if let Some(image) = find_image(|kind, name| kind == 3 && name.is_empty()) {
            scheduler.start_endpoint(1, image).unwrap();
        }
        smp::signal_ready();
    } else {
        smp::wait_ready();
        memory::enable_secondary();
        gic::init_cpu(redistributor);
    }
    let mut frame = Frame::initial();
    accounts::lock(accounts::SITE_START);
    let scheduler = unsafe { &mut *(&raw mut SCHEDULER) };
    smp::this_cpu().charged = now();
    if cpu_id == 0 { scheduler.expire_timers(); }
    scheduler.resume_next(&mut frame);
    check_flagged(scheduler, &mut frame);
    let handoff = scheduler.wake_for_ready();
    scheduler.program_timer(handoff);
    accounts::unlock();
    unsafe { enter_user(&frame) }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    panic::report(b"kernel", info, log);
    stop_guest(1)
}
