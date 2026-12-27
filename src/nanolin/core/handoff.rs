// Private messages between the two EL0 servers, never interpreted by EL1.
pub const NOTE_DELEGATE: usize = 13;
pub const NOTE_UID: usize = 14;
pub const NOTE_GID: usize = 15;
pub const NOTE_JOB: usize = 16;
// The VFS's pseudoterminals: a thread may go on with a call that
// job control questioned, and signals for a process group or a process.
pub const NOTE_PASS: usize = 17;
// A process moves to a mount namespace, a copy of its own if it is new. The
// one a clone makes is numbered after the child, MOUNTS_OF plus its PID.
pub const NOTE_NS: usize = 8;
pub const MOUNTS_OF: usize = 0xc000_0000;
// A clone made a network namespace, and unless `kind` is zero one of mounts
// too, as with NOTE_NS.
pub const NOTE_NET: usize = 19;
pub const NOTE_SIGNAL_WAKE: usize = 20;
pub const NOTE_SIGNAL_GROUP: usize = 0x101;
pub const NOTE_SIGNAL: usize = 0x102;
pub const NOTE_RETRY: usize = 0x103;
// With BACKGROUND: the call is on a pseudoterminal, so it restarts.
pub const PTY: usize = 1 << 44;
pub const BACKGROUND: usize = 1 << 47; // Console snapshot awaiting a job-control check.
pub const SYNTHETIC: usize = 1 << 46;
pub const ENTROPY: usize = 1 << 45;
pub const VALUE: usize = (1 << 48) - 1;
pub const READY: usize = 0x5244 << 48;
// A ticket remains with its provider. Only the validated staging key
// travels through the supervisor's ordered dispatcher mailbox.
pub const SERVICE_MESSAGE: usize = 0x5356 << 48;
pub const SNAPSHOT: usize = 0x4644 << 48;
pub const INTERRUPTED: usize = 0x5349 << 48;
// A call to check against seccomp filters first. The value is the policy,
// or zero to look for the thread's. The host's service uses the same word.
pub const SECCOMP: usize = 0x5343 << 48;
pub const STAGE_STAT: i64 = 1 << 20;
// The exec changes the IDs or capabilities the VFS goes by, which only the
// dispatcher can work out.
pub const STAGE_RIGHTS: i64 = 1 << 21;

// Inode information in words 16..29 of the calling thread's staging
// page. Device, special device, page size, then the INFO fields used by
// stat. Skip INFO's internal word 9. Python needs no storage handles.
pub type Metadata = [u64; 13];

// Shared mappings without the host service. The VFS's page cache holds the
// pages, the supervisor knows which areas map them, and both see the tables
// below in the window, at these offsets. An object is a cache entry.
//
// Per object two u32s: how many areas map it, and whether any of them could
// ever write. Then one u32: an object lost its last area since the VFS looked.
pub const OBJECTS: usize = 0x157c_0000;
pub const MAX_OBJECTS: usize = crate::limits::memory::CACHED_FILES;
pub const RELEASED: usize = OBJECTS + MAX_OBJECTS * 8;
pub const NOTE_OBJECTS: usize = 18;
// Beside it, whether a NOTE_SIGNAL_WAKE is on its way.
pub const SIGNAL_WOKEN: usize = RELEASED + 4;

// Sets one of these two flags, or clears it, and says what it was. Whoever
// sets a clear one posts its notice, so the kernel holds one at most: a
// process group that ends at once would fill its queue otherwise. The reader
// clears it before it looks, so what comes later has a notice of its own.
pub fn flag(address: usize, set: bool) -> bool {
    use core::sync::atomic::{AtomicU32, Ordering::SeqCst};
    unsafe { &*(address as *const AtomicU32) }.swap(set as u32, SeqCst) != 0
}
// Requests for a page: thread, address, object, page in the object, pages of
// the area before and after it, and access in the kernel's bits. The record
// is void once its thread is zero, as after any shared area changed.
pub const PAGE_INS: usize = 0x157d_0000;
pub const MAX_PAGE_INS: usize = crate::limits::processes::THREADS; // A thread has one call at a time
pub type PageIn = [usize; 8];
// A call the VFS could not copy for: the address, and bit 47 for a write.
pub const COPY_FAULT: usize = 0x4346 << 48;
pub const COPY_WRITE: usize = 1 << 47;
// A fault or call that needs a page: the record's index.
pub const PAGE_IN: usize = 0x5047 << 48;
// The VFS has no such page: the file ends before it, or memory is full.
pub const NO_PAGE: usize = 0x4e50 << 48;
// A signalfd read under SNAPSHOT; its mask sits in word 16 of the staging page.
pub const SIGNALFD: usize = 1 << 43;
// A pidfd_send_signal under SNAPSHOT; low 32 bits hold the target group ID.
pub const PIDFD_SIGNAL: usize = 1 << 42;
// Pending signal masks per process group, published by the supervisor for
// signalfd readiness in the VFS: [group_id, pending_bits] per group slot.
pub const SIGNALS: usize = 0x157c_1000;
pub const MAX_SIGNALS: usize = crate::limits::processes::PROCESSES;
pub type SignalMask = [u64; 2];
// What tasks are called in PID namespaces other than the first, kept by the
// supervisor: how many records have been used, then at 16 bytes the records:
// the kernel's number, the namespace, the number there, and whether that is
// the task's own namespace rather than one around it.
pub const PIDS: usize = 0x157e_0000;
pub const MAX_PIDS: usize = crate::limits::processes::PID_RECORDS;
pub type Pid = [u32; 4];
// The masks that ppoll, pselect6 and epoll_pwait put in place of a thread's
// own while they wait in the VFS: how many slots were ever used, then from
// offset 16 pairs of a thread and its mask. The VFS fills a slot when the wait
// starts and voids it, with thread zero, when the wait is over. If a signal
// ends it the supervisor does, which then restores the thread's own mask.
pub const WAIT_MASKS: usize = 0x157f_0000;
pub const MAX_WAIT_MASKS: usize = crate::limits::processes::THREADS; // A thread has one call at a time
pub const NOTE_WAIT_MASK: usize = 0x104; // The thread's new mask may let a pending signal through.

// The slot of a thread, or a free one for thread zero.
pub fn wait_mask(window: usize, tid: usize) -> Option<&'static [core::sync::atomic::AtomicU64; 2]> {
    use core::sync::atomic::Ordering::{Acquire, Release};
    let base = window + WAIT_MASKS;
    let used = unsafe { &*(base as *const core::sync::atomic::AtomicU64) };
    let n = (used.load(Acquire) as usize).min(MAX_WAIT_MASKS);
    let slots = unsafe { core::slice::from_raw_parts((base + 16) as *const [core::sync::atomic::AtomicU64; 2], MAX_WAIT_MASKS) };
    if let Some(slot) = slots[..n].iter().find(|s| s[0].load(Acquire) == tid as u64) { return Some(slot) }
    if tid != 0 || n == MAX_WAIT_MASKS { return None }
    used.store(n as u64 + 1, Release); // Only the VFS takes slots.
    Some(&slots[n])
}
// In word 14 of a staged shared mapping: its descriptor may write.
pub const MAP_WRITABLE: i64 = 1;

// Each table ends before the next begins (SPEC.md lists the window).
const _: () = assert!(SIGNAL_WOKEN + 4 <= SIGNALS && SIGNALS + MAX_SIGNALS * size_of::<SignalMask>() <= PAGE_INS
    && PAGE_INS + MAX_PAGE_INS * size_of::<PageIn>() <= PIDS
    && PIDS + 16 + MAX_PIDS * size_of::<Pid>() <= WAIT_MASKS
    && WAIT_MASKS + 16 + MAX_WAIT_MASKS * 16 <= 0x1580_0000);
