// Private messages between the two EL0 servers, never interpreted by EL1.
pub const NOTE_DELEGATE: usize = 13;
pub const NOTE_UID: usize = 14;
pub const NOTE_GID: usize = 15;
pub const NOTE_JOB: usize = 16;
// The VFS's pseudoterminals: a thread may go on with a call that
// job control questioned, and signals for a process group or a process.
pub const NOTE_PASS: usize = 17;
pub const NOTE_SIGNAL_GROUP: usize = 0x101;
pub const NOTE_SIGNAL: usize = 0x102;
// With BACKGROUND: the call is on a pseudoterminal, so it restarts.
pub const PTY: usize = 1 << 44;
pub const BACKGROUND: usize = 1 << 47; // Console snapshot awaiting a job-control check.
pub const SYNTHETIC: usize = 1 << 46;
pub const ENTROPY: usize = 1 << 45;
pub const VALUE: usize = (1 << 48) - 1;
pub const READY: usize = 0x5244 << 48;
pub const SNAPSHOT: usize = 0x4644 << 48;
pub const INTERRUPTED: usize = 0x5349 << 48;
pub const STAGE_STAT: i64 = 1 << 20;

// Inode information in words 16..29 of the calling thread's staging
// page. Device, special device, page size, then the INFO fields used by
// stat. Skip INFO's internal word 9. Python needs no storage handles.
pub type Metadata = [u64; 13];
