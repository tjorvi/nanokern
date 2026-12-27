# Architecture

Where nano is heading, and the principles that decide where code belongs. [SPEC.md](SPEC.md) describes what exists today, and [TODO.md](TODO.md) lists known gaps.

## Philosophy

**Optional functionality is opt-in.** Anything we might want to make optional belongs in a self-contained module. Include it by registering its handlers in the syscall chain or attaching it to the relevant hooks elsewhere. Leave it out by omitting the module. Keep its state and policy inside the module, with no disable flags or checks scattered through the kernel.

**The EL1 kernel has no Linux personality.** It provides mechanism: scheduling, address spaces and page tables, traps, time, and communication between processes. It does not know what a Linux system call means. Linux is something a process runs *under*. It is not something the kernel *is*.

**Communication is asynchronous by default.** A sender that needs a result can wait for a reply. The receiver gets a single-use token and can keep processing messages, reply in any order, or pass the request along its chain. One-way notifications need no reply. Linux presents a synchronous syscall to the calling thread while the supervisor remains free to serve other threads.

**Keep immediate replies cheap.** When a receiver is ready, hand execution directly to it and deliver the request in registers. A combined reply and receive can hand execution straight back. The common path needs no message allocation, run queue insertion or search for the next runnable process.

**A personality attaches to a process through hooks.** Each process has a chain of syscall handlers, which fork, clone, and spawn pass to children, and the chain can keep per-process data. A trap passes through the chain like a request through an HTTP server's ingress chain:
- Some handlers are middleware, such as profiling or tracing. They look at the call and pass it on.
- Others are endpoints that answer the calls they recognise and pass on the rest.

"Linux mode" just means a process runs with a chain that ends in the Linux personality. Syscall handling can then be split into independent modules. Each hooks into the chain and handles only the calls it owns.

**Linux belongs in EL0.** The target split is:

| Layer | Responsibility |
| --- | --- |
| Host | The runner allocates backing memory. Optional programs provide services the guest can plug in: HTTP, files or raw networking. None is there by default (see [Services from the host](#services-from-the-host)). |
| EL1 microkernel | Message passing, scheduling, address spaces, traps, time and other general services for agents and applications running in the microVM. |
| EL0 Rust | The Linux core, including the supervisor, ELF loader, memory management and guest VFS. The VFS handles guest path resolution, open and creation semantics. |
| EL0 Python | The rest of the Linux personality. Most of the existing host Python service moves here, reusing its handlers and state inside the guest. |

**Migration runs from host Python to guest Python, then selectively to guest Rust.** Keep existing EL0 Rust functionality in Rust. Use profiling to prioritize performance-critical guest Python code for migration to Rust. Move coherent modules with their state behind explicit interfaces.

**We deliberately delegate backing memory allocation to the host runner.** The Linux personality decides which virtual ranges a process can use, their permissions, and which mappings share memory. The runner supplies the backing memory on demand and returns unused memory to macOS. EL1 installs and protects mappings and keeps its own page pool for kernel bookkeeping, page tables, and native apps. This division lets Linux workloads grow beyond the guest RAM pool. Moving Linux memory policy to Rust at EL0 preserves the runner's role as allocator.

**Guest Python is the fallback for a bound process tree.** The Rust supervisor and VFS bootstrap CPython without a host service. A guest Python parent (`src/nanolin/ext/guest.py`) then binds a child and its descendants with BIND_SERVICE. The Rust supervisor forwards unmatched calls to the shared dispatcher in `src/nanolin/ext/main.py`. New portable handlers belong in `dispatch`. Declare their argument counts and bounded memory transfers in `src/nanolin/core/supervisor/delegate.rs`. Calls that require runtime-specific operations go to `guest_backend` or `host_backend`. The guest backend uses the Rust VFS. Unsupported calls return ENOSYS. **There will be no Linux service on the host.** The mode with `--no-linux-service` is to become the only one. Build nothing new on the host mode; it goes once its remaining uses (images, legacy overlays and the tests on them) have moved.

**Requests and lifecycle.** Ordered fork, thread, exec and exit notices let Python track inherited state and discard work for replaced images. The Rust module `src/nanolin/core/supervisor/delegate.rs` holds the blocked callers and mediates replies. Python can defer a reply and wait for another request or a deadline. A signal can interrupt a sleep or child wait while its token is still live, so Python can finish output copies before Rust builds the signal frame. Revocation instead discards the work. The VFS keeps descriptor tables and readiness queues. It forwards a completed wait without giving up the request that woke it. Python decides the restart policy on interruption. Python owns timers and selects waitable children. Rust retains the live signal and process records needed for delivery, adoption and unbound callers, and commits changes when Python replies. This lets handlers run inside the VM while their interpreter still depends only on Rust. Host mounts and host networking stay outside this path.

**Nothing moves into EL1 for speed without a measurement.** The kernel's profiler (`NANO_PROFILE`, `SIGUSR1`; see [SPEC.md](SPEC.md#processes)) provides the numbers. Prefer a fix that keeps Linux out of EL1 altogether, such as a vDSO, to an EL1 shortcut. If a Linux handler does need to run at EL1 for speed, it stays part of the Linux personality: it is a module in the Linux chain, never part of the kernel core.

## Layout

The tree is split by system, and each system by subsystem. A directory names who owns the code, so the principles above decide where a file goes.

| System | Directory | Runs as | Subsystems |
| --- | --- | --- | --- |
| Kernel core | `src/nanokern/kernel/` | EL1 | `machine/` (GIC, device slots, page tables), `sched/` (ready queues, selective waits, messages, pipes), `chain/` (the call chain, profiler, supervisor and EL0 server endpoints), `personality/` (native and Linux trap decoding) |
| Server ABI | `src/nanokern/abi/` | EL1 and EL0 | `ipc.rs` and `events.rs`: the call numbers and wait kinds the kernel and EL0 servers share. It depends on nothing. |
| Limits | `src/nanokern/limits.rs` | EL1 and EL0 | Every chosen size and count, with its costs. The kernel uses only `limits::native`; the other groups are Linux's. `src/nanolin/ext/limits.py` is the Python service's. |
| Native runtime | `src/nanokern/guest/` | EL0 | `user.rs` (native app calls), `server.rs` (the EL0 server side of `src/nanokern/abi/`), `block.rs` (virtio-blk driver) |
| Linux personality (`nanolin`) | `src/nanolin/` | EL0 and host | `core/` (`routes.rs`, `handoff.rs`, `supervisor/` Rust EL0 server, `vfs/` EL0 file server, `vdso/`), `ext/` (programmable Python dispatcher and host/guest entry points) |
| Storage (`nanofs`) | `src/nanofs/` | EL0 and host | `mod.rs` (zero-cache mmap NANOFS01 engine + in-memory tmpfs), `pack.py` (image packer), `coord/` (multi-VM coordinator, NFSv3 server, `nanofs-tool` checkpoints/OCI layers/compaction) |
| Host service boundary (`nanogate`) | `src/nanogate/` | EL0 and macOS | `window.rs` (shared-memory ring, both sides), `lib.rs` (provider SDK), `fake.rs` (test provider), `tls.rs` (host TLS endpoint), `gateway/` (guest HTTP translator). `src/nanokern/guest/http.rs` is the native owner's side. |
| Egress provider (`borderguard`) | `src/borderguard/` | macOS | `crates/` (`borderguard-engine` + `borderguard-host`, supporting layered named policies), `catalog/`, `provider/` (`nano-borderguard` gluing Borderguard to `nanogate`) |
| Observability (`nanostat`) | `src/nanostat/` | macOS | zero-exit host reader for guest & host metrics regions |
| Runner | `src/runner/macos/` | macOS | the Hypervisor.framework VM, host memory, interrupts, NanoFS mapping, host service windows and the Linux service channel |

The Python extension layer (`src/nanolin/ext/`) is organised the same way: `main.py` keeps the runner protocol, the thread and group records and dispatch, and each package owns one area: `abi.py`, `mm/`, `process/` (loading, signals, timers, futexes, lifecycle, credentials, seccomp, namespaces), `fs/`, `net/`, `ipc/` and `dev/`. A subsystem that needs the service's records reads them through its `service` reference, which `main.py` sets.

Linux code never goes in `src/nanokern/kernel/`. Python handlers live in `src/nanolin/ext/` and run in the guest through `guest.py`. When porting a handler to Rust, put it in `src/nanolin/core/supervisor/` or `src/nanolin/core/vfs/` and route its calls through `src/nanolin/core/routes.rs`. Storage stays in `src/nanofs/`, which knows nothing of Linux: the VFS links it as a library.

## Where things stand

Steps 1–4 have landed. The kernel core has no Linux personality: every process has a personality (`src/nanokern/kernel/chain/calls.rs`), chosen by its catalog record and inherited by its threads and children. The personality decodes the process's traps into calls and gives the handler chain they pass through.

- The native personality (`src/nanokern/kernel/personality/native.rs`) runs nano's own apps.
- The Linux personality (`src/nanokern/kernel/personality/linux.rs`) decodes Linux's ABI. Its chain is the profiler, an optional host filter, an EL1 endpoint for sched_yield, the generic copy-on-write endpoint, the EL0 server endpoint, and the host supervisor endpoint.
- Installing seccomp subscribes the group to the host filter. Python checks the calling thread’s policy against the original syscall and arguments. A denial completes the call immediately. An allow resumes the same call at the next handler, preserving its PID binding, guest descriptors and mount namespace. Filtered calls pay a host round trip for that decision, including calls that later reach the host endpoint. Unsubscribed groups skip it. Without the service the same subscription takes the call to the EL0 supervisor (`src/nanolin/core/supervisor/seccomp.rs`), which holds the programs and runs them.
- The EL0 endpoint (`src/nanokern/kernel/chain/server.rs`) switches to the private Rust server only for calls registered in `src/nanolin/core/routes.rs`. The server (`src/nanolin/core/supervisor/main.rs`) answers getpid using the namespace-local PID supplied by Python. The sleep module handles nanosleep through a selective wait on the caller’s token. The futex module holds private futex waiters (see [Threads and futex](#threads-and-futex)).
- The host endpoint (`src/nanokern/kernel/chain/supervisor.rs`) forwards remaining calls to Python. Both endpoints use the same completion machinery. Python still owns address-space policy, PID namespaces, seccomp, and signals.
- With `--no-linux-service` a second Linux personality (`LINUX_EL0`) ends its chain at the EL0 server, which loads executables from runner memory or the VFS's volumes, dynamically linked ones with their loader from a volume, and answers a minimal set of calls without host Python. It forks with the same copy-on-write FORK operation the host's service uses, and EL1 tells it of each exit with its status, as the runner tells Python (the lifecycle's `server_exits`). It keeps signals itself with two Linux-free primitives: a server SVC that reads and replaces a blocked caller's saved registers and FP state, as Python does through the bookkeeping page, and a nudge SVC that sets a thread's check flag, as the runner's check reply does for Python. A check wakes waits in either server; the VFS forwards a call it was holding to the EL0 server as interrupted, so restart rules live in one place, and posts it a notice for SIGPIPE. The guest VFS runs ahead of it, serving `--nanofs` and `--guest-tmpfs` volumes (see [SPEC.md](SPEC.md#linux-without-the-host-service)). It shows which parts of Linux work without the service. Each piece that moves to EL0 should work in this mode too.
- Thread groups are plain kernel mechanism: threads sharing one address space.
- Handlers keep per-call data in hook words on each process.

What the old `linux` flag did, and where each job went:

| What the flag did | Where it went |
| --- | --- |
| Picked the syscall ABI: `svc #imm` for native apps, `svc #0` with the number in x8 for Linux | Each personality's decoder |
| Decided what a fault does: kill a native app, or send FAULTED to the service, which raises a signal | The chain: a fault is the pseudo call FAULTED, which each personality handles |
| Tied the process to an outside service: `released` and `inherit` notifications, copyout and nudge matching, starting a Linux image with a CHECK, and the address-space operations that come back (install, fork, exec, kill) | A *supervised* personality and the generic supervisor protocol |
| Thread groups: `group`, `zombie`, `exit_linux` | `exit_thread` and friends, for every process |

What remains:
- The profiler's report names slots by Linux call number, so it only suits the Linux chain.
- The runner supports one private EL0 server and one host service. The Rust server is a persistent event loop. It can retain multiple requests and receives a notification when a caller disappears. Host readiness events still go through Python.
- EL1 (`src/nanokern/kernel/machine/frames.rs`) owns the host memory window's private part. It hands out pages for MAP operations, demand fills, first touches of reserved pages and copy-on-write splits, counts them across fork, and frees them on unmap and teardown, whichever supervisor asked. It is mechanism, like the page tables, with nothing Linux-specific in it. The runner (`src/runner/macos/HostMemory.swift`) only backs the window with macOS memory, gives freed pages back to macOS when the kernel says, and stages the bytes Python loads. Python (`src/nanolin/ext/mm/shared.py`) still manages the window's top part for shared mappings and System V segments.

In a `kind` node run, clock_gettime made 3.8M of 6.0M calls. The Linux loader now maps a vDSO (`src/nanolin/core/vdso/`) that answers clock_gettime and gettimeofday at EL0 using the virtual counter. Explicit syscalls still go to the supervisor. Copy-on-write fault handling is page-table mechanism rather than Linux, so it stays in the kernel. So is giving a reserved page its memory on the first touch: system calls' copies and fork have to see reserved pages too, and only the page tables know them all. Before it, `kubectl` spent 1.3 of its 1.5 seconds clearing 4 GiB it never touched.

Lookups that find nothing are the next such case. A build of Redis makes 1.1 million file lookups, nine in ten answered "not a symlink" or "no such file", and a hundred of the questions make up 72% of those. With four processes asking, most of each lookup was waiting for the one VFS. EL1 now repeats those answers (`src/nanokern/kernel/chain/answers.rs`), but does not know what they mean: the VFS supplies the bytes to match and the number to return, and says when to forget them. Which calls, for whom and until when is decided in `src/nanolin/core/vfs/resolve.rs`. With four processes a lookup went from 7–21 µs to 1–2, and the build of Redis from 21.2 s to 20.5. Builds of esbuild and ripgrep, which look up far less, did not change.

## Plan

In order:

1. **Generic EL1, no change in behaviour.** *(Done.)*
   - Every process gets its own chain, inherited by fork, clone, and spawn, with storage for per-process hook data such as the profiler's start time, the pending request, and the call number.
   - `linux::Service` becomes a generic supervisor endpoint.
   - Thread groups lose their Linux names.
   - The `linux` flag goes. A catalog entry chooses which chain a process launches with.
   - The time endpoints move into a Linux chain module, out of the kernel core.
   - The existing tests cover this step.
2. **vDSO.** *(Done.)*
   - The Linux personality maps a small vDSO into each process and points to it in the auxiliary vector (`AT_SYSINFO_EHDR`).
   - The kernel only allows EL0 to read the virtual counter (CNTKCTL_EL1).
   - clock_gettime and gettimeofday then never trap. glibc, musl, and Go all use a vDSO when one is offered.
   - The EL1 time endpoints are removed.
3. **An EL0 Linux supervisor in Rust.** *(Done, with getpid as the first call.)* It sits in the chain before the Python endpoint, answers the calls it implements, and passes the rest on, so Python keeps working while pieces move across. The kernel needs three new mechanisms:
   - delivering a forwarded call to an EL0 server and getting its reply back;
   - letting that server reach its client's memory;
   - letting it send the address-space operations Python sends today.
4. **Asynchronous EL0 supervision.** *(Done.)* The server can defer replies, copy data using a live token, and resume a caller directly. Pending requests live on the callers’ bookkeeping slots. The syscall chain owns forwarding and cancellation.
   - The scheduler supports one selective wait per blocked thread (`src/nanokern/kernel/sched/waits.rs`). A handler chooses a set of notification kinds and a wake function. TIMER is an edge at the deadline; CHECK and MESSAGE are conditions, so a wait registered while one holds wakes at once. The first matching notification removes the wait, and exit always removes it. A server wait delivers the original request with the notification and deadline, so the server can keep receiving other calls. Native sleep and native message receive, with or without a timeout, are waits too. Private futex waits are server waits on TIMER and CHECK and needed no new kind. Readiness waits should join as further kinds when they move to EL0, not before.
   - A timer and a supervisor check are separate message kinds. Python still owns pending signals, masks and dispositions. When a check wakes nanosleep, EL0 forwards the remaining duration to Python for a decision. Normal expiry stays in the guest.
5. **Complete the Linux core in EL0.** Keep the existing Rust implementations and cover the remaining gaps in these areas.
   - virtual memory policy (mmap, brk, mprotect, munmap), requesting backing pages from the runner;
   - threads and futex (456k calls in the `kind` run; private waits and wakes run in EL0, the rest still reaches Python);
   - sleeps (nanosleep runs in EL0, clock_nanosleep still reaches Python);
   - signals;
   - process lifecycle and credentials.

6. **Run the rest of the personality in guest Python.** Port the remaining host handlers, including job control and synthetic filesystems. Expose host mounts and external networking through narrow backend interfaces.
7. **Optimize measured hot paths.** Move performance-critical guest Python modules into EL0 Rust over time. The calls every program makes at start and exit (wait4, prlimit64, rseq, set_robust_list) are done: the supervisor's process table decides who collects a child, and Python, which keeps waitid for its pidfds and zombies for procfs, hears of it by notice and gives way when a wait4 was quicker.

### Services from the host

**By default nothing leaves the VM.** The guest has no way out until a program on the Mac provides a service. nanokern defines the kinds of service and the runner connects a provider to the process that owns it. No kind is more built in than another:

| Service | What crosses | A provider |
| --- | --- | --- |
| HTTP | requests and responses | Borderguard |
| Files | filesystem operations below one directory | `--mount` via `src/runner/macos/Directory.swift` |
| Raw network *(when something needs it)* | packets | host networking |

Raw networking beside a filtering HTTP provider is a way around the filter, so the runner should refuse the two together unless told otherwise.

**Directory mounts** use the storage operations in `src/nanolin/core/vfs/ops.rs`. The VFS owns path resolution, including symlinks, and sends one synchronous request at a time through `directory.rs`. The runner selects an export by ID and resolves names relative to its open root. The provider sees filesystem operations and open handles. Linux requests and memory copies to and from applications stay in EL0.

**HTTP is a service.** Native programs exchange structured requests and responses. For Linux programs the translator in `src/nanogate/gateway/` accepts connections. Unless passthrough applies, it sends TLS records to the per-VM host endpoint in `src/nanogate/tls.rs`. The host retains the CA key, site keys and server TLS state. It returns plaintext to the guest HTTP parser, which submits structured requests for policy evaluation. The TLS endpoint itself has no upstream connection.

**The trust broker has two roles.** At guest startup, nanogate advertises a public CA and trust policy through `src/nanokern/guest/trust.rs`. The broker calls the consumer once in the same process and retains nothing. Nanolin's launcher in `src/nanolin/guest/trust.rs` sets client environment variables. The EL0 VFS in `src/nanolin/core/vfs/trust.rs` owns the sealed tree and presents it as a fallback layer across root changes. On the host, Borderguard's broker in `borderguard-host/src/upstream.rs` replaces placeholders in approved outbound HTTPS headers for authorized destinations. The two roles share no key material. Neither requires an EL1 operation.

A provider judges the request it receives and sends that same request itself, so a guest that lies about a request only gets a different request judged. Real credentials exist only in the provider. The guest has placeholders.

**One shared window, and events without data.** The service's owner and the provider map the same memory (`src/nanogate/window.rs`). Each active exchange has a slot of its own with a ring of bytes each way. Slots share nothing, so a slow reader holds up only itself and no exchange can use another's room. A full ring is the flow control, and a request that finds no free slot waits in the guest. The ends of a body are explicit: one that was cut short never looks complete. Nothing is retried behind the program's back.

An event says only that something changed, and is sent only if the other side said it was going to sleep. The runner turns the guest's doorbell into a byte on a socket pair, and a byte from the provider into an interrupt. It never looks at the data. The socket pair closes when either side dies, which ends every exchange.

**The window is hostile to both sides.** The provider holds secrets and the guest can write to the window at any time. Each side keeps its own positions privately, checks every count it reads, and copies a request out before judging it. The window holds nothing but HTTP.

**Borderguard decides, records and holds tokens. nanokern moves the requests.** Borderguard's policy engine is a Rust library. Its gate, audit log and token handling are a second one, `borderguard-host`, in Borderguard's own tree beside their conformance tests. The provider in `src/borderguard/provider/` joins those to the HTTP service, and does little else. nanokern builds and runs without it, and anyone can write another provider.

In order:

1. *(Done)* The window, the runner's part and a fake provider, with stress tests.
2. *(Done)* `borderguard-host` and its provider.
3. *(Done)* The translator, with which Claude's CLI and `pnpm install` of a large project run unchanged.
4. The file service, and then the removal of the host mode.

### Pluggable filesystems

Filesystem implementations opt in by registering with the Linux VFS. Mounts select an implementation. The VFS resolves paths one component at a time, follows symlinks and crosses mounts. Each filesystem looks up a name relative to a directory and returns a handle that subsequent operations can reuse. The interface leaves execution placement and message transport to the implementation.

**A DiskFS volume is one sparse host file.** The image contains metadata, recovery journals and file contents, including while mounted. The storage backend only needs to address byte ranges in that image. DiskFS owns the layout and SQLite's view of it.

Start DiskFS in a separate EL0 worker that owns SQLite and the volume. SQLite can make synchronous calls while the worker waits for storage completions from the runner. The Linux supervisor remains free to serve unrelated requests. The optional Linux `--disk-el0` mount registers a VFS adapter in `src/nanolin/ext/fs/worker.py`. The private worker in `diskfs/` owns SQLite, directory entries, inodes, allocation and the position of each open regular file. Python still routes Linux syscalls, resolves mount crossings and symlinks, manages descriptor numbers and shares descriptions across dup and fork. It also owns the shared mapping window. One worker handle lives as long as its description, and a shared mapping pins its own handle.

The private `--disk-el0` client crosses the host for every operation. Native datagrams transfer control and a separate 128 KiB shared window transfers payloads. Storage uses virtio-blk. Ordinary `--disk` mounts continue to use Python and share the same image format and SQLite VFS.

Outside that private driver mode, every Linux app runs with a VFS endpoint in EL0 that owns descriptor numbers, working and root directories, the mount table and mount namespaces, path resolution, guest-file locks, inotify and a page cache for guest mappings. `--nanofs` and `--guest-tmpfs` add mounts it serves itself. Runtime tmpfs mounts also live in EL0. Ordinary file I/O on these volumes makes no Python round trip. DiskFS still uses virtio-blk, and the runner still supplies memory.

**Mounts compose in the EL0 VFS.** A layer names a backend and a directory in it. Overlay lookup, directory merging, whiteouts and copy-up belong to the mount table. They use filesystem operations and have no dependency on a backend's storage layout. A writable layer and its work directory must be on the same filesystem. Lower layers can be on other filesystems. Startup flags and Linux mount options describe the same view. Keep the layers in shared storage so adding depth does not enlarge every descriptor or require a stack buffer for every layer.

**Python-backed mounts should expose filesystem operations.** EL0 interprets the Linux request, selects the mount, and supplies an operation on a backend ID or an open handle. A terminal operation uses the caller's existing reply path. Python stores open objects under numbers reserved by EL0. If EL0 needs an intermediate answer, for example to read a lower file for copy-up, the thread's staging page holds the operation and its result across a restart. The server remains available to other callers. An operation involving only guest layers never takes this path.

This migration currently covers ordinary HostFS and image file operations. The syscall transport still carries the original call for signal handling and other service bookkeeping. Compatibility paths including /proc, synthetic devices, some descriptor operations and older Python mounts still use syscall forwarding. See TODO.md for the remaining work.

The mount table lives in EL0 because every path walk depends on it: a chroot, pivot_root or private namespace that only Python knew about could not apply to guest mounts, and a host symlink into a guest mount could not be followed. The VFS is the only writer. Python reads the table from the grant to walk host paths; when its walk reaches a guest mount it hands the rest back with a redirect and a restart, so each side resolves only what it stores.

inotify lives in EL0 for the same reason: guest file changes never reach Python, so only the VFS can raise their events. Python keeps watches on host paths and posts their events to the VFS, which owns the instance, its queue and its blocking reads. Poll and epoll still run in Python, so the VFS tells Python by host message when an instance it waits on gets events. When readiness waits move to EL0, that message goes away.

Local IPC belongs in the VFS too, since it owns the descriptors. Without the service the VFS serves pipes, Unix sockets, poll, select and epoll (`src/nanolin/core/vfs/ipc.rs`) from one object, the channel: a ring of bytes or messages with counts of its readers and writers. A pipe is one channel and a connected pair of sockets two, so each new kind of IPC is a way of naming or connecting channels, not new storage, and readiness and blocking come from the same counts and the same list of waiting calls for every kind. `src/nanolin/core/vfs/unix.rs` adds what is particular to sockets: names, accept queues, credentials and descriptors in messages. Those are references to open file descriptions kept beside a channel, so passing one needs no other server. An eventfd has no bytes to keep, only a count in its description and the shared waits. FIFOs should be built on channels as well, and Python's pipes and Unix sockets can move onto it, now that signals and fork work in EL0.

The experimental standalone Linux personality can run TCP and UDP in
a separate EL0 process. [withnetwork](src/nanolin/core/withnetwork.c)
installs an indexed service for its descendants. The supplied smoltcp
image starts on demand. Its [adapter](src/nanolin/core/vfs/worker.rs)
uses the same public request, transfer, reply and readiness operations as
a guest listener. A restricted personality exposes these operations to the
image. The build still shares the Linux adapter's source and crate with
the VFS.

The VFS owns file descriptions and publishes opaque keys to the inherited
selector. It reports flag changes and last close to the owner. The worker
keeps sockets, waiters, packet buffers and status words private. EL1 checks
the live request and copies within register bounds declared by Nanolin.
The EL0 supervisor checks indirect Linux data structures. The kernel
interprets neither socket addresses nor iovecs. The same mechanism lets
[withhostname](src/nanolin/core/withhostname.c) answer calls for a subtree
with no networking image.

Each worker supports private loopback on its own. The installer can exec
[withnetns](src/nanolin/core/withnetns) to manage that worker. The Python
guest dispatcher starts the application beneath it and publishes routes
and rule changes through the [VFS](src/nanolin/core/vfs/management.rs).
The VFS checks the inherited binding, scopes namespace IDs to the manager
and tracks the process and executable ancestry of socket creators,
connectors and acceptors. Descendants inherit access to the worker.

With rules active, the worker keeps the original ticket and asks the
dispatcher about a new flow. It can still serve other sockets. A verdict
resumes that ticket and the worker applies the translation to subsequent
packets. The dispatcher never relays the payload. The same composition
runs the [Kubernetes node test](tests/run-k8s.py). See the
[coverage and measurements](tests/el0-network/README.md).

The log behind `/dev/kmsg` and the pseudoterminals (`src/nanolin/core/vfs/kmsg.rs`, `src/nanolin/core/vfs/pty.rs`) are further kinds of description there, so they share those waits and wakeups. The VFS decides which process group a terminal's signal is for, and the supervisor, which owns signals, delivers it. The kernel only carries the notice between the two servers and gives it no meaning.

Shared mappings without the service use the VFS's page-cache pages, because reads and writes go through the same pages (`src/nanolin/core/vfs/shared.rs`). The supervisor owns address spaces, so it keeps the areas and asks the VFS for a page a fault needs. The two share a small table in the window rather than a message for every mapping.

Namespaces are split by who owns the object they name: the VFS has mounts, the supervisor process numbers (`src/nanolin/core/supervisor/pids.rs`), and the dispatcher the rest, along with the handles that tie them together. The dispatcher's procfs, devices, sysfs and cgroups are mounts in the VFS like any other, so bind mounts, pivot_root and path walks need no special cases. Cgroup limits are only stored; enforcing them belongs where the resource is, pages in the kernel's frame accounting and processes in the supervisor, without Linux's names for them in EL1.

Revisit placement once we can measure the cost of the extra handoff against the benefit of keeping the supervisor responsive during I/O. Compare cached lookups and reads, image unpacking and unrelated syscall latency under load. DiskFS can move into the supervisor if that works better without changing the filesystem interface.

### Threads and futex

The first part of "threads and futex" moves private futex waits and wakes into the EL0 server (`src/nanolin/core/supervisor/futex.rs`). In the `kind` profile futex is the most frequent call, at a p50 of 171 µs through Python.

- **What moves.** FUTEX_WAIT, FUTEX_WAKE, their bitset forms, FUTEX_REQUEUE and FUTEX_CMP_REQUEUE with FUTEX_PRIVATE_FLAG, from groups the server is bound to. musl hands a condition variable to the next waiter with a private requeue onto the mutex. Non-private ops, CLOCK_REALTIME deadlines and unreadable words go to Python. Python keeps its own queue for those.
- **Wait queues.** The server keys a waiter by thread group and user address, and keeps the caller's token and the bitset in arrival order in a fixed table in its own data region. A requeue moves a waiter to the end, as Linux appends it to the target's queue. It reads the futex word with the token READ, compares, queues the token and registers a selective wait. The server handles one message at a time, so the check and the queueing are atomic against every wake that reaches it. A full table sends the wait to Python.
- **Timeouts and signals.** A waiter waits for TIMER|CHECK, or CHECK alone without a timeout. TIMER drops it and returns ETIMEDOUT. CHECK drops it and forwards the call with continuation 1. Python then answers the restart code if a signal is deliverable and zero otherwise. Futex callers must tolerate spurious wakes anyway, so Python never queues a checked wait again. A caller that dies is revoked, and the server drops tokens that are no longer live.
- **Wakes that start in Python.** Python wakes private-key waiters for thread exit's clear_child_tid, and non-private wakes and requeues of private memory. Waiters in EL0 are invisible to it. Python therefore attaches a *notice* to the reply it is sending anyway: a completion operation the kernel posts, one-way, to the EL0 server's mailbox. It names a group, an address, a count and a bitset, and the server wakes that many of its waiters there. A requeue in Python asks for all of them, which makes the requeued waiters wake spuriously instead. The kernel keeps a small ring of notices. If it overflows, the server wakes every waiter. That is legal because the wakes are spurious. A notice needs nothing back, so the server still never blocks on Python. It is the mailbox path that the views below need too. Python's wake result counts only its own waiters.
- **Wakes that start in EL0.** Python can hold waiters on a private key for a bound group only because the server sent it the wait: a non-private wait, a failed read, a full table, or a requeue moving such waiters. The server records each such (group, address) before forwarding. A private wake there that finds too few waiters of its own forwards to Python with continuation 1 + the number it woke. Python wakes the rest and returns the sum. A private requeue there works the same way: the server compares the word once, wakes and moves its own waiters, and forwards 1 + woken + moved × 2³². Python wakes and moves the rest of both counts without comparing again. Counts stay exact, but across the two sides the oldest waiter is not necessarily woken first. The record is conservative and is never cleared. If its table fills, every short private wake goes to Python.
- **Shared futexes.** MAP_SHARED and System V words stay in Python, keyed by physical address. A private waiter in EL0 is keyed by its group even on shared memory, as on Linux, where a private and a shared futex on the same word are different futexes.

While both halves run, state they share is the main risk. Signals touch threads, futex, sleeps, and process exit. A unit of migration should be a module that owns its state outright, with explicit interfaces wherever calls cross between modules.

### Views over state owned elsewhere

`/proc` reports state that several modules own. Where it reads another module's state, it should ask that module rather than read its internals. Once a module moves to EL0, Python's `/proc` code can query the EL0 server. When `/proc` itself moves to EL0, those queries become local calls. `/proc` reads come from tools and monitoring, such as `ps`, kubelet and container runtimes, and are rare next to futex or nanosleep. An extra hop per read is acceptable. A loop that would cost one hop per thread should use a batched query instead.

- A query needs a path from Python into the EL0 server's mailbox. Today Python can only post one-way notices there, attached to a reply (see [Threads and futex](#threads-and-futex)). A query also needs an answer back.
- **The server never blocks on Python.** It must not wait for a forwarded call while Python waits for its answer. Replies stay asynchronous, so a query can't deadlock against a forwarded call.
- A view assembled from several owners is not an atomic snapshot. Linux `/proc` isn't either.

This is the direction, not current work. For now, Python reads a wait snapshot that the kernel publishes on each thread's bookkeeping page. A thread that waits in EL0 before its first request to Python shows as running. The query path replaces this snapshot when that gap, or the coupling to the page layout, starts to matter.

### The machine: interrupts, vCPUs and devices

Interrupt delivery, vCPUs and device queues are machine mechanism, not Linux, so they belong in the EL1 core. Drivers for particular devices do not.

- **Interrupts** *(done)*. Hypervisor.framework's GICv3 delivers the virtual timer inside the guest. The runner raises one shared interrupt for Linux replies and another for host datagrams, and the kernel exits to the runner only to poll the source that interrupted. Before the GIC, every timer interrupt cost about four exits. With Go's 20 µs sleeps that was half the cost of each sleep.
- **Multiple vCPUs** *(implemented, `--cpus N` up to 16, and up to the host's performance cores unless `--oversubscribe` is given)*. Each vCPU runs on its own runner thread with its own `MPIDR_EL1` affinity, synchronized `CNTVOFF_EL2`, GICv3 redistributor, 16 KiB EL1 stack (`0x4014_0000`), and per-CPU scheduler state (`machine/smp.rs`). Each CPU rotates eligible yielders on its own FIFO. Changes of ownership, wakeups, private services and allocation use a shared lock with WFE for contention. Only its holder may visit a remote CPU. Optional moves can decline a busy destination. A local switch can use saved machine state but cannot touch shared process metadata. Each acquisition records its wait and hold time by site (`lock.spin.*` and `lock.hold.*`, shown by `nanostat`). An idle vCPU is woken only for ready work that no other vCPU is already on its way to take; waking idle vCPUs and shooting down sibling threads on `exit_group`/`execve` use GICv3 SGI 0, and page-table edits broadcast inner-shareable TLB invalidations (`tlbi aside1is` / `tlbi vmalle1is`). `--cpus > 1` applies to native and default in-guest Linux mode (rejected with `--host-linux-service`).
- **Sharing CPUs across VMs** *(opt-in)*. The [host coordinator](tools/share_cpus.py) chooses how many vCPUs per VM may dispatch work. EL1 owns [queue migration and parking](src/nanokern/kernel/sched/capacity.rs). A shrinking VM drains retiring queues under the scheduler lock. Each departing vCPU saves its own running thread before the kernel acknowledges the change. CPUs remain online for interrupts and the guest topology stays fixed. A shared word reports demand without a VM exit. Ordinary runs use the same scheduler at full width. See [sharing CPUs](docs/elastic-scheduling.md).
- **Private services**. A single receiver owns each endpoint's mutable state and may move between vCPUs. Long requests can rejoin the mailbox at the tail with an opaque continuation. EL1 supplies the queue and revocable token. The EL0 supervisor decides when to pause a large `getrandom` and how to resume it. No other receiver touches the generator or its staging buffer.
- **virtio** *(first block device implemented)*. The runner can grant a native catalog app a register page, a private DMA window and SPI 34. EL1 maps those pages and delivers the interrupt through a selective wait. The EL0 driver in `src/nanokern/guest/block.rs` negotiates modern virtio-mmio and submits reads, writes and flushes to a split virtqueue. The runner handles the queue asynchronously against one locked image. More devices, scatter/gather and multiple outstanding requests can follow when there is a workload for them.

The kernel image may use 512 KiB and native apps live at 0x20000000, so neither SMP nor drivers are boxed in by the old 32 KiB limit.

### Observability, read from outside

nanokern should say where its time goes while it runs, without anyone stopping it or attaching a tool. A `pnpm install` that took 52 s against Docker's 12 s showed what is missing. The call profile said at once that linkat, renameat and openat took 100–180 µs each, 170,000 times. It could not say why: the time was inside the guest VFS, past the call boundary. Finding the answer took a throwaway vCPU sampler. It showed that compiling SQL took about 40% of the VFS's time, because `diskfs/namespace.h` prepares its statements again on every operation. It also showed that the guest sat idle a fifth of the time, most likely waiting on one-at-a-time block requests, which nothing could confirm. Numbers kept at the boundaries the system already has would have answered both at a glance.

**Principles.**
- **Measure at the boundaries.** Calls pass through a chain, servers receive and reply, devices take requests, and providers answer exchanges. Each boundary keeps counts and latencies by itself, so a server gets numbers for each of its operations without writing code for them. A component adds its own facts only where the boundaries cannot see, such as SQLite statements prepared and reused.
- **The numbers add up.** Each slice of vCPU time belongs to one process and one state: running at EL0, the kernel working for it, or idle waiting on something named (a device, the host service, a timer, nothing at all). Time that the accounts cannot place shows up as a gap, and that gap is where a sampler would look.
- **The guest only writes.** Each writer keeps its numbers in RAM it owns, and the runner reads that RAM directly, as it reads the call profile today. Reading costs the guest nothing and needs no exit.
- **Facts, not payload.** Metrics name operations and count them. They hold no paths, URLs or data, so a snapshot is safe to paste into a bug report.
- **Readable from outside only, for now.** The host already sees all of the VM, so a view of it from the host adds no trust. Readable from inside, other processes' activity and host latencies become something a guest process can observe, so that needs a design of its own: scoping by namespace, permissions, and which Linux files (`/proc/<pid>/stat`, `/proc/pressure`) to fill in.

**Regions.** Each writer has a region: the kernel, each native program (the VFS, the supervisor, a driver) and, later, the guest Python dispatcher. The runner owns the native programs' regions, grants each one through the catalog like any other window, and writes its header with the owner's name, so the runner itself is the directory and the kernel keeps no list. The kernel prepares its own region in its RAM. The runner keeps numbers of its own in the same format in host memory: exits by reason, and the block device's time on the host side. A provider can do the same in the window it already shares with the runner. A guest view and the host's views then line up in one report.

**Format.** A region is self-describing. Its entries each have a name, a kind (counter, gauge or histogram), a unit and value words. A writer registers names once and then only updates values. Histograms keep the call profile's log buckets. The call profile keeps its layout, and the runner presents it as one more region, named from the runner's call names, so EL1 holds no names. Counters only grow; readers compare two snapshots for rates. A reader may see a value mid-update. For a counter that only skews one event. A histogram can carry a sequence number if a torn read ever matters. Every region's size goes in `src/nanokern/limits.rs`, with what it costs: the guest has 256 MiB, and the call profile alone takes 272 KiB.

**Readers.** `NANO_PROFILE` generalizes to snapshots of every region, written on a signal, at an interval or at exit. A `nanostat` script prints one snapshot as tables, the difference between two as rates, and successive interval snapshots as a live view like `top`. A machine-readable form (JSON lines) lets runs be compared, for instance before and after a fix. The runner reads regions as untrusted input: it checks every bound, follows no guest pointer outside the declared regions, and limits the length and characters of names.

**Cost.** A counter is one add, and a histogram entry is two reads of the virtual counter plus a few stores. Even that is not free: with the call profile, the cheapest round trip (getppid to the supervisor, measured from Python) costs about 3,730 ns against 3,665 ns without it, so about 60 ns or 1.6%. Most of that is likely cache misses on the 544-byte slots. Each boundary therefore takes one timestamp, which ends one interval and starts the next. The slots a hot path touches are few and lie together, and labels never take open-ended values such as paths. The budget: the cheapest round trip and a loop of file calls, with the numbers kept and without them, within 2% of each other. As built, the round trip costs about 55 ns more (3,775 against 3,720 ns, 1.5%) and the file loop no measurable amount. The kernel's accounting first cost 110 ns on its own, until each thread kept a pointer to its counter and switches within a group stopped reading the clock. `tests/metrics` checks that the numbers are there and add up; the comparison against a build without them is still made by hand. The kernel lock's per-site wait and hold histograms cost nothing measurable. Timing what the lock's holder does (`lock.in.*`: scheduling, translation tables, copies, FP and the rest) costs about 2% more, so only a kernel built with `NANO_LOCK_PHASES=1 ./boot` keeps it.

**Order.** Built so far, as SPEC.md describes under Metrics:
1. The format, the regions, snapshots and `nanostat`, with the call profile presented as a region.
2. Time accounting in the kernel: CPU per thread group, the kernel's work for it included, and idle by what it waits on.
3. The server loop's numbers: for each operation, time served, and the wait between messages.
4. Devices on both sides: round trips in the guest and on the host, bytes, and exits by reason.

Still to come:
5. Facts from components, starting with the VFS's SQLite statements.
6. Time a message waits in a server's queue before the server takes it, which only the kernel sees, and time in EL0 apart from the kernel's work.

The first four would have answered the `pnpm install` question without an experiment.

**Later, if needed.** Per-request records, in which each hop adds its share to the caller's hook words and the call leaves one record when it completes, cost tens of bytes a call. They would be switched on or sampled, not kept always. A host-driven vCPU sampler stays a last resort for the gap that the accounts leave: the runner forces an exit about a thousand times a second and records the PC, the exception level and the address space, for about a promille of the vCPU. Driven from EL1 it would cost less per sample, but it would add code to the kernel and could not see the parts of the kernel that run with interrupts masked.
