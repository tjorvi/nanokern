// Every size in the guest that was chosen rather than given: how many of
// each thing there can be, what one costs, and what a program sees when they
// run out. linux/service/limits.py has those of the Python service. Sizes
// that Linux's ABI or the hardware fixes stay beside the code they belong to.
//
// Memory is of two kinds.
// - "RAM" is part of the guest's 256 MiB, taken at startup whether used or
//   not. With the values here the VFS takes 27 MB and the supervisor 7 MB.
// - "Window" is an address range in the runner's host memory window. macOS
//   commits its pages when they are first touched, so an unused entry is
//   free, but the room is fixed: "at most" gives what fits before the next
//   table (SPEC.md, the grant's layout). Raising a limit past that means
//   moving a table, and an assertion in linux/handoff.rs or
//   linux/vfs/vfs.rs stops the build until it is done.
//
// Time is what the table's size adds to a call even when the table is nearly
// empty, because the call looks through all of it. Where none is given the
// calls tried showed none above the noise, about 10 %. For scale, getpid
// takes 1.4 µs, a one-byte write and read on a pipe 10 µs together, and fork,
// exit and wait 130 µs. Measured on 2026-12-16 on Apple silicon by building
// with each limit at a quarter to four times its value.
#![allow(dead_code)]

// The kernel's own objects, for native programs and servers.
pub mod native {
    // Each binding costs one pointer per task. No bindings above this count.
    // 1022 shared 16-byte records per page. Binding creation fails on exhaustion.
    pub const MEMBER_SETS: usize = 2;
    // Each indexed selector stores a 32-byte mask. Calls above 255 miss
    // the mask. Scalar hooks have no mask or membership set. Both use
    // immutable slab links, O(1) prepend and fork, O(depth) lookup.
    // Slab exhaustion refuses installation without changing the chain.
    pub const SELECTOR_WORDS:usize = 4;
    // Four plain register-delimited windows per indexed rule. 24 bytes (padded)
    // per link and up to four comparisons on a copy. Everything else
    // goes to the EL0 broker, including complex or indirect arguments.
    pub const FLAT_WINDOWS: usize = 4;
    // Two 8 KiB arrays per page. Allocate at first insertion, keep until drop.
    // A failed insertion or out-of-range key falls through to the normal route.
    // Lookup uses two loads. Snapshot and exec scan a populated array.
    // Last release scans partially occupied pages for the free sibling.
    pub const ROUTE_KEYS: usize = 1024;
    // One opaque machine word per pending call. No payload on ordinary calls.
    pub const ROUTE_PAYLOAD: usize = 14;
    // Host hello test only. One watchdog, one stage string, and one requested
    // vCPU exit per sample. Stop a stuck probe at the deadline (status 124).
    // Normal workloads have no timer. Mirrored in Diagnostics.swift.
    pub const HELLO_SAMPLE_SECONDS: usize = 2;
    pub const HELLO_TIMEOUT_SECONDS: usize = 6;
    // Maximum vCPUs supported by the kernel and runner (--cpus). RAM: 16 KiB
    // EL1 stack per vCPU (256 KiB total at 0x4014_0000) and 128 KiB per vCPU
    // in the already-reserved 32 MiB GICv3 redistributor window. Exceeding
    // this fails runner startup.
    pub const MAX_CPUS: usize = 16;
    // Optional host coordinator. One 8-byte demand word touches one 16 KiB
    // guest page on first publish. One socket per VM, about 40 samples/sec
    // without guest interrupts. Two matching samples filter short bursts.
    // A dropped request costs another sample. If requests stop for a second,
    // the runner's one-shot timer restores all configured CPUs.
    // Mirrored in tools/share_cpus.py and src/runner/macos/Capacity.swift.
    pub const CAPACITY_SAMPLE_MS: usize = 25;
    pub const CAPACITY_SAMPLES: usize = 2;
    pub const CAPACITY_LEASE_MS: usize = 1000;
    // Maximum delay before waking a CPU just for a replying server.
    // Costs one flag and at most one extra interrupt per long handoff.
    // Short callers return to the server without waking another CPU.
    pub const HANDOFF_US: usize = 5;
    // Aim for one round in ROUND_MS. The ceiling also bounds the time
    // between checks while others wait. At the floor, longer queues take
    // longer to drain. One word per CPU and an interrupt per full turn.
    // No preemption timer is needed when no other work is queued.
    pub const MAX_US: usize = 2000;
    pub const MIN_US: usize = 1000;
    pub const ROUND_MS: usize = 16;
    // Keep CPU-private writers off each other's Apple silicon cache lines.
    // Costs at most 127 bytes padding per CPU and per yield histogram.
    // No objects are allocated on demand. MAX_CPUS bounds both arrays.
    #[repr(C, align(128))]
    pub struct PerCpu<T>(pub T);
    // A datagram between native processes, and how many wait in an inbox.
    // They live in the tail of each process's bookkeeping slot.
    pub const MESSAGE_BYTES: usize = 256;
    pub const MESSAGES: usize = 8;
    // RAM: about 256 bytes each. Linux pipes are ipc::CHANNELS.
    pub const PIPES: usize = 16;
    pub const PIPE_BYTES: usize = 256;
    // One-way notices waiting for each EL0 server: forks, execs and exits
    // among them. All processes can exit at once, so the last EXIT_NOTICES
    // are kept for that: no fork succeeds (EAGAIN) while only they are left.
    // Boot services share the existing 320 KiB notice area. Dynamic
    // mailboxes use slab slots, plus up to eleven 16 KiB pages on demand
    // for notices. Constant-time enqueue. Overflow reports LOST.
    pub const SERVER_NOTICES: usize = 4096;
    pub const ENDPOINTS: usize = 2; // supervisor and VFS only
    pub const INSTANCE_PERSONALITY: u8 = 5; // Catalog ABI for an instantiable EL0 server.
    pub const EXIT_NOTICES: usize = super::processes::PROCESSES;
    // Answers of the VFS's that the kernel gives again by itself: that there
    // is no such file, or that it is no symlink. RAM: 128 bytes each, 128 KiB.
    // Time: a system call in place of a turn of the VFS, about 1 us alone and
    // up to 20 with four callers at once. One that hashes to another's place
    // takes it, and any name that comes or goes drops all of them. In a build
    // of Redis (1.1 million lookups, 1,714 changes) this many answer 65%;
    // in a simulation, four times as many in sets of four answered 71%.
    pub const ANSWERS: usize = 1024;
    // The most a server copies to or from a caller at once. The kernel does
    // not take interrupts during a copy, so more means longer delays.
    pub const TRANSFER_BYTES: usize = 256 * 1024;
}

pub mod processes {
    // Per-call ceiling for getrandom and random device reads. Longer calls
    // return a short count. No allocation per request, at most 1024 turns
    // at the current batch and turn sizes for one getrandom.
    pub const RANDOM_MAX: usize = (32 << 20) - 1;
    // One private staging buffer in the supervisor. One copy trap per
    // batch. On a bad range retry in the original 64-byte units so a valid
    // prefix can still be returned. Larger requests reuse the same buffer.
    pub const RANDOM_BATCH: usize = 4096;
    // Check the mailbox after 32 KiB of a getrandom call. Further chunks
    // cost one requeue apiece. Progress fits in the existing handoff word.
    pub const RANDOM_TURN: usize = 32 * 1024;
    // RAM: 2.6 KB each, of which 2 KB is the descriptor table
    // (files::DESCRIPTORS) and 256 bytes the resource limits. Window: 10 KiB each, at most 1024. fork returns
    // -EAGAIN past it. In the VFS a thread with its own working directory
    // (unshare CLONE_FS) counts as one more, and running out there ends the
    // VFS, and so the guest.
    pub const PROCESSES: usize = 1024;
    // Cgroups tracked in the supervisor for pids.max, memory.max and freeze.
    // RAM: 48 bytes each (12 KiB total). Time: fork and OOM walk ancestors
    // up to the root. Excess cgroups inherit their parent's limits.
    pub const CGROUPS: usize = 256;
    // RAM: 190 bytes each. Window: 64 bytes each, at most 1024. clone
    // returns -EAGAIN. Under the dispatcher dispatcher::TASKS is reached first.
    pub const THREADS: usize = 1024;
    // Besides the first. RAM: 43 bytes each.
    pub const PID_NAMESPACES: usize = 256;
    // Below the first. RAM: 4 bytes for each of dispatcher::TASKS. The
    // notice of a new task has room for three numbers.
    pub const PID_NAMESPACE_DEPTH: usize = 3;
    // One per task for each namespace it is in below the first. Window: 16
    // bytes each, at most 4095. Only records in use are looked at.
    pub const PID_RECORDS: usize = 4095;
    // Calls blocked in wait4 or waitid. RAM: 64 bytes each. -EAGAIN.
    pub const WAITING_PARENTS: usize = 256;
    // Parents held up by vfork. RAM: 85 bytes each. -EAGAIN.
    pub const VFORKS: usize = 64;
    // Signal actions other than the default, of all processes together; a
    // Go program sets about 60. RAM: 48 bytes each. Time: 0.7 ns each per
    // sigaction (1.4 µs now) and 4 ns each per fork (9 µs now). -ENOMEM, and
    // -EAGAIN from fork.
    pub const SIGNAL_ACTIONS: usize = 2048;
    // Pending signals with a siginfo. RAM: 43 bytes each. Past it a signal
    // still arrives, without its sender or value.
    pub const PENDING_SIGNALS: usize = 512;
    // Threads blocked on a futex. RAM: 32 bytes each. A wake looks through
    // those in use. More than THREADS, so it does not run out.
    pub const FUTEX_WAITERS: usize = 3072;
    // With the host service only: futexes Python may hold a waiter of. RAM:
    // 16 bytes each. Past it every wake goes to Python too.
    pub const FUTEXES_FORWARDED: usize = 1024;
    // An exec's arguments and environment; Linux allows 2 MiB. RAM: this
    // plus 32 KiB, once. -E2BIG.
    pub const ARGUMENT_BYTES: usize = 128 * 1024;
    // A stack's size. Its pages come from the window's private part when
    // first touched, at 3 µs a page, so a larger limit costs nothing until
    // it is used. With none left the access ends the process.
    pub const STACK_PAGES: usize = 512;
}

// Process trees under guest.py (linux/supervisor/delegate.rs).
pub mod dispatcher {
    // RAM: 170 bytes each. -EAGAIN from the bind.
    pub const TREES: usize = 32;
    // Processes, threads and their notices not yet delivered, of all trees,
    // and zombies until they are collected.
    // RAM: 4.3 KB each, nearly all EXEC_RECORD_BYTES. Time, per call of the
    // supervisor's that checks for a dispatcher: 1.4 ns each (1.5 µs now),
    // and 11 ns each per fork (11 µs now). -EAGAIN from fork and clone.
    pub const TASKS: usize = 1024;
    // Calls waiting for Python. RAM: 363 bytes each. -EAGAIN.
    pub const CALLS: usize = 256;
    // What /proc/<pid>/cmdline and environ show, for each of TASKS. Longer
    // ones are cut short.
    pub const EXEC_RECORD_BYTES: usize = 4096;
}

// seccomp filters without the host service (linux/supervisor/seccomp.rs).
// Each call of a process with one goes to the supervisor first.
pub mod seccomp {
    // Programs of all filters, which containers with the same one share;
    // containerd's default profile has a few hundred instructions. RAM: 8
    // bytes each. -ENOMEM, after those no thread has any more are gone.
    pub const INSTRUCTIONS: usize = 65536;
    // Filters, each on top of the ones its process already had. RAM: 12
    // bytes each. -ENOMEM, as above.
    pub const POLICIES: usize = 256;
}

pub mod memory {
    // Areas of all processes together; a Go program has 50 to 100 and a fork
    // copies them. RAM: 32 bytes each. A process's own are looked through
    // one by one, so time grows with its areas, not with this. -ENOMEM.
    pub const MAPPINGS: usize = 16384;
    // Different files mapped, for /proc/<pid>/maps. RAM: 1 KB each. Time:
    // 1 ns each per mmap of a file (1 µs now). -ENOMEM.
    pub const MAPPED_FILES: usize = 1024;
    // Files with pages in the cache: mapped, shared or being run. RAM: 6 KB
    // each, nearly all FILE_EXTENTS. Window: 1 KiB each, at most 511 (limited
    // by handoff::OBJECTS before SIGNALS). -ENOMEM from mmap and exec.
    pub const CACHED_FILES: usize = 384;
    // Pieces a cached file may lie in. RAM: 12 bytes for each of
    // CACHED_FILES. Time: reads look through the entries, and four times the
    // extents, which spreads them out, adds 0.8 µs. -ENOMEM when the cache
    // is too broken up.
    pub const FILE_EXTENTS: usize = 512;
    // Pages (16 KiB) that a shared mapping of a file, or of no file, gets at
    // once, and that a later fault brings in. Higher takes fewer faults and
    // more reading and zeroing of pages that may never be used. A fault's
    // pages also have to fit in one reply.
    pub const FIRST_FILE_PAGES: u64 = 64;
    pub const FIRST_ANONYMOUS_PAGES: u64 = 256;
    pub const FAULT_PAGES: u32 = 16;
    // A mapped file is read from its volume in at most about this many parts,
    // of FAULT_PAGES or more, so that one touched all over stays within
    // FILE_EXTENTS. That begins to matter at 64 MiB; a program of 256 MiB
    // is read 1 MiB at a time. Window: more of the cache for pages that may
    // never be used. No runtime refusal.
    pub const LARGE_FILE_PARTS: u64 = 256;
    // Private memory asked for in pieces of up to this many pages (16 KiB
    // each) comes at once; more comes page by page when first touched, at 3 µs
    // a page. Memory: what a program asks for and never touches is free.
    // Time: touching all of a large piece takes 10 % longer than if it had
    // come at once, and 0 to 64 pages here made no difference to programs.
    pub const EAGER_PAGES: usize = 4;
    // How long freed private pages stay mapped for quick reuse. Unused ones
    // leave the runner's footprint after one to two of these. Reusing one
    // later costs a fault in macOS, about 1.3 µs. Time: one timer interrupt
    // each while any are warm, none after. Memory: macOS can reclaim warm
    // pages but counts them as in use. No refusal.
    pub const WARM_MS: usize = 300;
    // A PROT_NONE mapping this long gets no pages until mprotect opens part
    // of it. Shorter ones get all of theirs at once.
    pub const RESERVED_BYTES: usize = 64 << 20;
}

pub mod files {
    // Per process, and what RLIMIT_NOFILE says. RAM: 2 bytes for each of
    // PROCESSES, so 2 MiB in all now. Window: the same again, at most 1024.
    // -EMFILE.
    pub const DESCRIPTORS: usize = 1024;
    // Open descriptions of all processes. RAM: 117 bytes each. Window:
    // 4.25 KiB each, at most 9637. Opening takes the first free one, so
    // time grows with those open. With the host service only the first 1024
    // are used. -ENFILE.
    pub const DESCRIPTIONS: usize = 8192;
    // Files open inside a volume; an open description holds one. RAM: 32
    // bytes each across both volumes plus one usize per volume. Open scans
    // to the first hole, pin checks through the highest live slot. -ENFILE.
    pub const STORAGE_HANDLES: usize = 8192;
    // Open directories whose path is kept, for calls relative to them.
    // Window: 4 KiB each, at most 1024. Past it a directory still opens, but
    // calls relative to it fail with -ENOTDIR; one in /proc or /sys does not
    // open (-ENFILE).
    pub const DIRECTORIES: usize = 1024;
    // Extended attribute name and value/list bounds (Linux XATTR_NAME_MAX and
    // XATTR_SIZE_MAX). Stored in SQLite and transferred through the VFS's
    // 128 KiB scratch buffer (no extra static RAM). Time: one SQLite lookup
    // per call. -ERANGE for oversized names, -E2BIG for oversized values.
    // Sectors the block driver keeps after a write covered them only in
    // part (guest/block.rs, KEPT: change both), so the next such write need
    // not read them first. RAM: 520 bytes each in every program with the
    // driver. Time: a lookup of each partial edge per write. SQLite's log
    // and the image header need two or three; past it the oldest goes, and
    // a write that needs it reads it again, as without any.
    pub const PARTIAL_SECTORS: usize = 16;
    // Contiguous dirty write buffer inside the 4 MiB virtio-blk DMA window
    // (guest/block.rs, WRITE_BUF: change both). Holds a full 3.25 MiB DiskFS
    // data stripe; the remaining 128 KiB of the DMA window serves reads so
    // non-overlapping reads do not flush pending writes. Host memory: 4 MiB
    // outside guest RAM. Past it, or on a non-contiguous write or flush, the
    // pending run submits as one virtio-blk write.
    pub const BLOCK_WRITE_BUFFER: usize = 248 * 16384;
    // SQL statements each volume's connection compiles once and keeps
    // (diskfs/sqlite.c, STATEMENTS: change both). The VFS has about 55, all
    // fixed text. RAM: 16 bytes a slot, and each kept statement a few KiB of
    // SQLite's heap (`use_heap`). Time: one compile per statement per mount
    // instead of one per run. Past it, an operation needing a statement not
    // yet kept fails with -EIO.
    pub const STATEMENTS: usize = 128;
    pub const XATTR_NAME: usize = 255;
    pub const XATTR_VALUE: usize = 65536;
    // A page for each thread with a call that Python or the supervisor
    // finishes. RAM: 41 bytes each. Window: 16 KiB each, at most 4096. Time,
    // per VFS call of a thread without one, which is any outside the
    // dispatcher: 0.3 ns each (1 µs now, a fifth of a pipe write). -EAGAIN.
    pub const STAGING_SLOTS: usize = 4096;
    // Directory.swift shares nine pages per VM (header + BUF_MAX), one
    // synchronous exit per operation. Larger transfers split in the VFS.
    // Per export, store one parent and <=255 name bytes per inode, O(depth)
    // reopen, ENFILE when full. Each open handle costs one host fd up to
    // STORAGE_HANDLES or the host fd limit. Mounts must fit the startup page.
    // GitVolume indexes the entire tree (one inode and name per entry,
    // including the root) and fails startup on overflow. Startup time and
    // temporary disk scale with unique blob bytes plus tree metadata. One
    // fd per snapshot, one node reference and offset per open handle.
    pub const HOST_NODES: usize = 65536;
    // GitVolume.swift: per writable branch, buffer only changed files in
    // host RAM. The first partial write copies the retained bytes. Truncation
    // and final unlink reclaim space. Growth past this limit returns ENOSPC.
    pub const GIT_EDIT_BYTES: usize = 256 << 20;
    pub const HOST_PAGES: usize = 9;
    // One buffer per VFS, also the largest payload in Directory.swift.
    // Copies take linear time. Longer file I/O loops over chunks.
    pub const TRANSFER_BYTES: usize = 128 * 1024;
    // Tail of each 512-byte mount record. Comparison costs O(path length).
    // Longer startup targets are rejected, runtime mounts get ENAMETOOLONG.
    pub const MOUNT_PATH: usize = 480;
    // Of all mount namespaces together; a copy of a namespace copies its
    // mounts. Also how many tmpfs and overlays there can be. RAM: 78 bytes
    // each. Window: 512 bytes each, at most 3840. -ENOMEM.
    pub const MOUNTS: usize = 3840;
    // RAM: 6 bytes each. Window: 64 bytes each, at most 1024. -ENOSPC.
    pub const MOUNT_NAMESPACES: usize = 256;
    // Layers of all overlays, counting each directory merged from several.
    // RAM: 56 bytes each, 3.7 MB now. -ENOMEM.
    pub const OVERLAY_LAYERS: usize = 65536;
    // Record locks and flocks held, and calls waiting for one. RAM: 56 and
    // 64 bytes each. Changing a lock goes through all that are held.
    // -ENOLCK.
    pub const LOCKS: usize = 256;
    pub const LOCK_WAITS: usize = 64;
    // inotify instances; Linux allows 128 a user, and kubelet, containerd
    // and kube-proxy hold several each. Window: NOTIFIER_BYTES each, at most
    // 128, which is also the width of a bit mask. -EMFILE.
    pub const NOTIFIERS: usize = 128;
    // Events queued per instance, 16 bytes and the name each. Then
    // IN_Q_OVERFLOW.
    pub const NOTIFIER_BYTES: usize = 8192;
    // RAM: 32 bytes each. While there is any watch, every change to a file
    // goes through the whole table twice (not measured). -ENOSPC.
    pub const WATCHES: usize = 512;
    // Reads waiting for an event. RAM: 32 bytes each. -ENOMEM.
    pub const NOTIFIER_READERS: usize = 64;
    // Open files in /proc, /sys, /dev and cgroups. RAM: 640 bytes each.
    // -ENFILE.
    pub const SYNTHETIC_FILES: usize = 2048;
    // One such file's contents, which take cache pages while it is open.
    // -EFBIG.
    pub const SYNTHETIC_BYTES: usize = 4 << 20;
    // Different files and directories of those mounted elsewhere, as a
    // container's /dev/null is. RAM: 516 bytes each. -ENOMEM.
    pub const SYNTHETIC_MOUNTS: usize = 512;
    // timerfds. RAM: 24 bytes each. Every call that waits looks through
    // them. -ENFILE.
    pub const TIMERS: usize = 256;
    // Pseudoterminals. RAM: 13 KB each, nearly all of it these two buffers.
    // A program that writes more than the output holds waits for the reader.
    // -ENOSPC.
    pub const TERMINALS: usize = 64;
    pub const TERMINAL_INPUT: usize = 4096;
    pub const TERMINAL_OUTPUT: usize = 8192;
    // /dev/kmsg. RAM: LOG_BYTES, and 16 bytes a record. The oldest go first.
    pub const LOG_BYTES: usize = 65536;
    pub const LOG_RECORDS: usize = 512;
}

// Pipes, Unix sockets and epoll, which are Python's with the host service.
pub mod ipc {
    // One for a pipe and two for a connected socket pair. RAM: 40 bytes
    // each. At most 65534. Creating one takes the first free. -ENFILE.
    pub const CHANNELS: usize = 4096;
    // What a pipe or one direction of a socket holds. A Linux Unix socket
    // holds about 200 KiB.
    pub const CHANNEL_BYTES: usize = 65536;
    // What they hold all together, in parts of 16 KiB. Window: this much, at
    // the end of the grant. When it is used up writers wait as if their
    // channel were full, so 512 channels with a byte each stop the rest.
    pub const CHANNEL_MEMORY: usize = 8 << 20;
    // RAM: 25 KB each, nearly all EPOLL_INTERESTS. Time, per close of any
    // pipe, socket or the like: 6 ns each (0.4 µs now). -ENFILE.
    pub const EPOLLS: usize = 64;
    // Per instance. RAM: 24 bytes for each of EPOLLS. A wait looks through
    // those in use. -ENOSPC.
    pub const EPOLL_INTERESTS: usize = 1024;
    // Epoll instances inside each other, as on Linux. -ELOOP.
    pub const EPOLL_DEPTH: usize = 5;
    // Pieces a readv, writev, sendmsg or recvmsg uses of its list; Linux
    // takes 1024. The rest is left out: a short count on a stream, but a
    // message sent is cut. Stack: 16 bytes each.
    pub const BUFFERS_PER_CALL: usize = 64;
    // A Linux broker retains one immutable copy of indirect buffer bounds
    // per live thread. At 64 iovecs and a 56-byte msghdr this reserves
    // about 1.1 MiB for 1024 slots, backed one page at a time on demand.
    // First inspection copies the capped array once. Further checks
    // scan at most BUFFERS_PER_CALL pairs. At THREADS the supervisor
    // cannot admit another thread or allocate a further slot.
    pub const WINDOW_SLOTS: usize = super::processes::THREADS;
    // Calls blocked in the VFS. A thread has one, so this cannot run out.
    // The separate network worker reserves another Call and key per thread.
    // Pending work is retried until stable. A full table returns EAGAIN.
    // Each change to a channel tries every waiting call again, so time grows
    // with how many wait.
    // Network requests use the same bound per worker. A pending policy
    // question costs another 56 bytes per slot including alignment.
    // The worker reserves 176 KiB of zero-fill. One scan per wake,
    // EAGAIN if all slots are busy.
    pub const WAITING_CALLS: usize = super::processes::THREADS;
    // How long a ppoll, pselect6 or epoll_pwait with no timeout waits when a
    // signal is pending that its mask might let through. The supervisor ends
    // the wait within microseconds if so. Time: a call takes this long if
    // the signal is for another thread. Past it the call returns 0 and the
    // signal stays pending for the next one.
    pub const MASKED_POLL_NS: i128 = 1_000_000;
    // Counting connections not yet accepted. RAM: 392 bytes each. Time, per
    // close of one: 1.6 ns each (3.3 µs now). At most 65534. -ENFILE.
    pub const UNIX_SOCKETS: usize = 2048;
    // Messages on their way with descriptors or credentials. RAM: 568 bytes
    // each. -ETOOMANYREFS.
    pub const UNIX_CONTROLS: usize = 512;
    // The most listen's backlog counts for, as on Linux.
    pub const UNIX_BACKLOG: usize = 4096;
}

// TCP and UDP without the host service.
pub mod net {
    // The network worker also tracks dirty sockets in three bytes per socket,
    // one entry per slot. Each changed socket is published once per batch.
    // An atomic status word per socket adds 8 KiB at 1024 sockets.
    // Poll reads a word through the mailbox, failing with HUP|ERR after
    // owner death. Only observed workers signal changes to the VFS.
    // Upper bound of a worker's private lazy packet region. The runner
    // reserves 66 MiB per worker, backed only on first use. The packet
    // layout is checked at compile time. Exhausted backing faults the worker.
    pub const PACKET_END: usize = 0x9e20_0000;
    // VFS origin records: 40 bytes per retained process image plus 4 bytes
    // per group and 8 per file description. A dispatcher also keeps one
    // 8-byte service identity per group slot until exit. Capturing a link
    // takes O(1) after looking up the description, query or last drop O(depth).
    // Exhaustion makes affected origin queries fail with ENOMEM, never a
    // partial lineage. Existing socket I/O does not require a policy query.
    // The scope of a local network adds a u32 to each thread override,
    // descriptor table and Unix socket. Comparison remains constant time.
    pub const ORIGINS: usize = 8 * super::processes::PROCESSES;
    // Counting connections not yet accepted and closed ones with bytes left.
    // RAM: 6.8 KB each, nearly all DATAGRAMS. Window: two BUFFER_BYTES each,
    // at most 1399. Time, per connect, accept and close together: 10 ns
    // each (10 µs of 37 now). -ENOBUFS.
    pub const SOCKETS: usize = 1024;
    // Each way. Also the largest datagram. A sender that fills it waits.
    pub const BUFFER_BYTES: usize = 32768;
    // Datagrams a UDP socket holds each way. RAM: 96 bytes for each of
    // SOCKETS, TCP ones too. The rest are dropped.
    pub const DATAGRAMS: usize = 64;
    // The most listen's backlog counts for; Linux has 4096. Connecting past
    // it waits. Each connection in it is one of SOCKETS.
    pub const BACKLOG: usize = 64;
    // Addresses and routes of links that are up, in all network namespaces,
    // and namespaces that forward. One with a loopback and a veth pair has
    // seven or so. RAM: 64 bytes each plus 64 for atomic replacement
    // staging (256 KiB per table, faulted on first use). A packet outside
    // loopback makes about four scans of the used records per hop. Past it
    // a change over netlink is -ENOBUFS, and no later ones count until
    // enough links are gone.
    pub const RECORDS: usize = 4096;
    // Connections and exchanges of datagrams whose addresses nftables rules
    // changed or were asked about. RAM: 120 bytes each. Time, per packet
    // once there are any: a look through those in use (491 MB/s without,
    // 439 with them all in use). Asking about a new one takes 120–160 µs.
    // Connections have at most SOCKETS of them, so there is always room: the
    // oldest datagram one goes, and its next datagram asks again.
    pub const FLOWS: usize = 2*SOCKETS;
    // One message sent to netfilter; iptables-restore sends a table as one.
    // It is in the page cache until the dispatcher has read it. -EMSGSIZE,
    // or -ENOBUFS without that many free pages in a row.
    pub const NETFILTER_BYTES: usize = 4 << 20;
    // Netlink sockets with more answers than CHANNEL_BYTES holds, which wait
    // in the page cache. RAM: 32 bytes each. The answers are lost, which the
    // send says with -ENOBUFS.
    pub const ANSWERS: usize = 32;
    // How many namespaces a packet may go through, as the TTL of 64 that
    // smoltcp gives it would allow. Costs nothing but the time of a loop in
    // the routes. The packet is lost.
    pub const HOPS: usize = 64;
}

// The HTTP service (http/window.rs). Its window is memory of its own, outside
// the guest's RAM and the host memory window, and macOS commits its pages
// when they are first touched.
pub mod http {
    // Exchanges in progress: a request and its response, not a connection.
    // At most 64, the bits of a word. pnpm asks for up to 64 at a time.
    // Window: REQUEST_BYTES and RESPONSE_BYTES each. A host thread each
    // while in use. The next one waits for a slot.
    pub const SLOTS: usize = 64;
    // How far a sender gets ahead of the receiver. Powers of two. A sender
    // that fills one waits.
    pub const REQUEST_BYTES: usize = 64 * 1024;
    pub const RESPONSE_BYTES: usize = 128 * 1024;
    // A request's or a response's method, URL or status, and headers. Host
    // memory while it is read. It has to fit in a ring. The exchange is reset.
    pub const HEAD_BYTES: usize = 32 * 1024;
    // Headers in one of them. The exchange is reset.
    pub const HEADERS: usize = 256;
}

// The translator between Linux programs and the HTTP service
// (linux/gateway), a Linux program itself. Past HEAD_BYTES and HEADERS above
// it answers 431.
pub mod gateway {
    // Connections at a time, idle ones too. Each TLS connection also holds
    // a rustls server on the host. Excess opens are refused. A thread and a descriptor each,
    // and two of net::SOCKETS, so at most half of those. The next one waits
    // to be accepted.
    pub const CONNECTIONS: usize = 480;
    // TLS record input per exchange. One plaintext record (16 KiB) per
    // active call, linear copy cost. Larger buffers go in separate calls.
    pub const TLS_BYTES: usize = 16 * 1024;
    // Keep a slot for TLS work while all other slots stream HTTP bodies.
    // No extra memory. HTTP waits when the remaining slots are taken.
    pub const TLS_SLOTS: usize = 1;
    // Their threads' stacks, of which only what they touch takes memory: 60 KB
    // or so with TLS. Running out ends the gateway, and so the VM.
    pub const STACK_BYTES: usize = 256 * 1024;
    // Read from or written to a connection at once. Memory: twice this for
    // each connection.
    pub const COPY_BYTES: usize = 32 * 1024;
    // A connection with no request for this long is closed.
    pub const IDLE_SECONDS: u64 = 600;
    // Names with a certificate at hand. 2 KB each. Making one takes about
    // 0.1 ms, and past this many all are made anew.
    pub const CERTIFICATES: usize = 1024;
    // How soon a client that hung up is noticed while its server says
    // nothing. Time: one poll for each such request this often.
    pub const ATTENTION_MS: u64 = 200;
}

// Numbers each part of the system keeps about itself, for the runner to read
// (SPEC.md, Metrics). None of it is ever read by the guest.
pub mod metrics {
    // nanostat suppresses the contention percentage below 10 ms of runner
    // demand, where sampling skew can dominate. No guest storage or work.
    // The runner reads process usage once and one Mach counter per vCPU
    // per sample. At most MAX_CPUS port names and baselines on the host.
    pub const MIN_DEMAND_NS: usize = 10_000_000;
    // A native program's region, which the runner grants it. Window-like:
    // the runner's memory, outside guest RAM, committed as it is touched. A
    // counter takes 48 bytes and a histogram 584, so a region holds about 220
    // histograms. Past that, new entries are not kept; existing ones carry on.
    pub const PAGES: usize = 8;
    // Native programs with a region. The runner refuses a catalog with more.
    pub const REGIONS: usize = 32;
    // Thread groups whose time the kernel accounts for one by one. Each takes
    // a 48-byte counter in the kernel's 64 KiB region (__metrics in
    // kernel/kernel.ld) and 32 bytes of its lookup table (__accounts), both
    // set aside whether used or not; a switch costs one probe of that table.
    // Past it, groups share cpu.other. The same region also holds 16 histograms
    // of the EL1 lock (kernel/sched/accounts.rs: wait and hold per site), 584
    // bytes each; recording them costs every trap two counter reads and two
    // histogram updates.
    pub const GROUPS: usize = 1024;
    const _: () = assert!(256 + (GROUPS + 8) * 48 + 16 * 584 <= 0x1_0000);
}

// NanoFS (nanofs/mod.rs): single-file mmap-backed filesystem mapped directly
// into files.nano's address space. All storage lives in the host image file;
// zero guest RAM cache is reserved.
pub mod nanofs {
    // Startup volumes. Each reserves a table of STORAGE_HANDLES (128 KiB)
    // plus superblock state in VFS RAM. Sync visits each mounted volume.
    // The runner rejects excess images or more than the 32 GiB IPA window
    // (one L2 entry per 32 MiB). Only the first lends pages to programs.
    pub const VOLUMES: usize = 16;
    // Bytes stored inline inside each 128-byte InodeSlot (tiny files and short
    // symlinks). Zero extra pages; larger writes promote to the 4 KiB page pool.
    pub const INLINE_MAX: usize = 40;
    // Linked 4 KiB directory pages before promoting a directory to a 512-bucket
    // hash table (1 page = ~80 entries). Keeps linear scans <= 4 KiB; promotion
    // costs one 4 KiB table page plus re-bucketed leaf pages.
    pub const DIR_PROMOTE_PAGES: usize = 1;
    // Maximum contiguous 4 KiB pages coalesced into one direct guest-to-NanoFS
    // transfer (256 KiB = native::TRANSFER_BYTES). Larger I/O loops in chunks.
    pub const DIRECT_IO_PAGES: usize = 64;
    // Cross-VM / host inotify event ring carved out of the unused tail of the
    // 128 KiB shared-memory RPC window (zero extra RAM). 16 slots x 320 bytes
    // (32-byte header + up to 255-byte name) = 5,120 bytes; overflow increments
    // the ring overflow counter so files.nano raises IN_Q_OVERFLOW.
    pub const EVT_RING_SLOTS: usize = 16;
    pub const EVT_REC_SIZE: usize = 320;
    // In-image checkpoints stored inline in the unused tail (bytes 256..4096)
    // of the 4 KiB ping-pong superblock page (zero extra RAM/disk). 30 entries
    // x 128 bytes (id, trigger, UTC timestamp, watermarks, undo head, 86-byte
    // metadata label). Past 30, oldest entry is dropped (or compact first).
    pub const MAX_CHECKPOINTS: usize = 30;
    pub const CKPT_META_MAX: usize = 86;
    // Saved 128-byte InodeSlots per 4 KiB CoW undo page (128-byte header +
    // 31 * 128 = 4096). Allocated only when FLAG_COW is enabled and a
    // pre-checkpoint inode is mutated for the first time since the checkpoint.
    pub const UNDO_PER_PAGE: usize = 31;
    // The runner reads ahead in an image: once PREFETCH_PAGES of the 16 KiB
    // pages in a stretch of PREFETCH_BYTES are in macOS's cache, it reads the
    // rest of the stretch, as each fault on a page that is not there stalls a
    // vCPU for some 40 us. Memory: at most eight times what the guest used,
    // in file cache, which macOS can drop: 80 MB for a pnpm install of 1,237
    // packages. Reading whole images cost 460 MB there and made eight busy
    // VMs 20 % slower. It pauses while macOS calls its
    // memory pressure critical. A warning is common on a busy Mac, and does
    // not outweigh this little.
    pub const PREFETCH_BYTES: usize = 256 << 10;
    pub const PREFETCH_PAGES: usize = 2;
    // It looks for such stretches after every so many page faults. Starting
    // Node takes up to 4,500, that install 25,000. Time: about 30 ms of a
    // host core per GiB of data in the image for each look. Fewer finds
    // stretches sooner and looks more often.
    pub const PREFETCH_FAULTS: usize = 500;
    // It then rests this many times as long as the look and its reads took,
    // so it uses at most a twentieth of a core. With 3, looking alone made
    // eight busy VMs on a 3 GiB image 11 % slower; with 20 they lose 1 to
    // 5 %, and the install gains 9 % where it gained 11.
    pub const PREFETCH_SHARE: usize = 20;
    // How often it checks the count of faults: at first and after a look, and
    // at most, after doubling each time too few came. A check costs a few
    // microseconds. A longer pause reads later.
    pub const PREFETCH_POLL_MS: usize = 20;
    pub const PREFETCH_IDLE_MS: usize = 200;
}

// Host nanoagent bridge. Each live HTTP slot can hold one frame in each
// direction. Linear copy, reject oversized frames and time out stalled peers.
pub mod agent {
    // One OS random read and twice this many hex digits per Codex or Bedrock launch.
    // If randomness is unavailable, fail before starting the VM.
    pub const PLACEHOLDER_BYTES: usize = 32;
    pub const FRAME_BYTES: u64 = 256 * 1024;
    pub const IO_SECONDS: u64 = 330;
    // Per stdio spawner, allocate one VM and mailbox pair on demand. Reject
    // excess launches. Event selection scans at most this many mailboxes.
    pub const SESSIONS: usize = 32;
    // One ASCII label per session. Linear validation and comparison.
    // Reject longer names before starting a VM.
    pub const SESSION_NAME_BYTES: usize = 64;
    // Linear JSON scan, reject larger tasks, catalogs, calls and replies.
    pub const MESSAGE_BYTES: usize = 64 * 1024;
    // Per direction and pending call table per VM. Up to 512 KiB serialized
    // per queue plus object overhead. Reject excess sends, backpressure events.
    pub const BACKLOG: usize = 8;
    // One timer per parent poll or guest task request. Return idle on expiry.
    pub const WAIT_SECONDS: u64 = 20;
    // Hold one reply channel per call, then return a guest MCP error.
    pub const REPLY_SECONDS: u64 = 300;
    // One lifetime timer per VM. Kill the group and discard its overlay on expiry.
    pub const VM_SECONDS: u64 = 3600;
    // One timer per launch or AWS profile lookup. Cancel a stalled request or handshake.
    pub const START_SECONDS: u64 = 30;
    // One disposable installer VM at a time. On transient download errors
    // discard staging and wait 1 then 2 seconds. Fail after the last retry.
    pub const CLI_RETRIES: usize = 2;
    // One loopback listener and timer per login. Close on timeout without saving.
    pub const LOGIN_SECONDS: u64 = 300;
    // One timer and open lock file per contending Codex launch. Retry once
    // per interval for up to one token request timeout, then fail closed.
    pub const GRANT_RETRY_MS: u64 = 25;
    // Check expiry per Codex launch or signed Bedrock request. Bedrock caches one
    // credential set per VM. Within this window serialize refresh or fail closed.
    pub const REFRESH_EARLY_SECONDS: u64 = 300;
    // Fallback expiry for a Claude grant without expires_in. One timestamp per grant.
    pub const CLAUDE_TTL_SECONDS: u64 = 28800;
}
