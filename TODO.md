# TODO

Known gaps, roughly in the order worth tackling. [SPEC.md](SPEC.md) describes what exists, and [ARCHITECTURE.md](ARCHITECTURE.md) the direction and the agreed plan for moving Linux out of EL1 and the host. Remove an item here when it lands, and update its SPEC.md wording.

## Next

Workloads in order of difficulty. BusyBox (including `ps`, `top`, `free`, `df`, and `--install`), bash, make, Lua, Perl, Python (including `asyncio`), git, GNU coreutils, gcc (compiling and running its output), Node (timers, `fs`, `child_process`, worker threads, signals, `net`, `http`, and `fetch`), curl (including HTTPS), Python sockets, `http.server`, and `asyncio` streams, SQLite databases shared between processes (rollback and WAL journals), Python's `multiprocessing` (fork, spawn, and forkserver, with locks, values, queues, pools, managers, and `shared_memory`), `tmux` (detached and interactive split panes), `redis-server` (including COW `BGSAVE` and RDB reload), and Go (`go run` compiling and running goroutines, `net/http`, `os/exec`, and `net.Interfaces`) already run from an Alpine root. Alpine 3.22 and Ubuntu 24.04 (glibc) also boot directly from OCI/Docker images using composable mounts and stackable overlays (`--image`, `--mount`, `--overlay`, `--overlay-image`, with `:ro`/`:rw`). Interactive Bash can run Vim, GCC, and less with job control, and guest programs can allocate Unix98 PTYs through `/dev/ptmx` and `/dev/pts`.

## Nix

The `nixos/nix` image runs `nix-build` as root with build users and fetches from the binary cache. `mnt`, `uts`, `ipc`, `net`, `user`, `pid`, and `cgroup` namespaces are implemented, and OCI runtimes (`crun` and `runc`, with default `cgroupfs`) run containers inside the guest.

- **Case-insensitive host volumes.** An overlay on APFS's default case-insensitive volume cannot hold store paths that differ only in case; put the upper directory on a case-sensitive volume.

## Signals

- **Uninterruptible waits.** With the service, `sendfile` and opening a FIFO block without watching for signals. A restarted call starts its full timeout again, where Linux would use `restart_syscall` with the time left, but that only happens when no handler ran.

## Processes

- **Real rusage.** `wait4`, `waitid`, and `getrusage` zero rusage.

## Files and memory

- **Shared file mappings and the host.** A `MAP_SHARED` file mapping meets the file only when the service writes pages back or rereads them around guest calls, so a host process changing the file is not seen, and writes past the end of the file never reach it where Linux would raise SIGBUS.
- **Lazy file mappings and small anonymous mappings.** With the host service, private file mappings and small `MAP_SHARED` mappings (≤ 4 MiB) are read in full when made; large `MAP_SHARED` mappings (> 4 MiB, such as `bbolt`/`etcd`) and private anonymous mappings of 64 MiB or more are demand-paged, while smaller anonymous mappings (such as Go's 4 MiB heap steps) still get every page when made. Without the service, private anonymous memory, read-only `MAP_PRIVATE` file mappings, and aligned read-only ELF text/rodata segments are shared from the VFS page cache and demand-paged on first touch (with `mprotect(PROT_WRITE)` materializing private copies), while writable `MAP_PRIVATE` mappings and writable ELF data segments are still copied up front. `MADV_DONTNEED` keeps file pages rather than rereading the file.
- **mremap needs one area.** Moving or growing a range that `mprotect` or `madvise` split into several areas returns -EFAULT.
- **`io_uring_setup`** returns `-ENOSYS`; libuv and Python's asyncio fall back without it.
- **epoll edges.** Edge-triggered interests on host descriptors rearm on `EAGAIN`, not on new data, so a guest that stops reading early gets no new edge.
- **Resource limits and usage.** Resource limits are stored but not enforced; in guest mode `getrusage` and cgroup `cpu.stat` report real CPU time, while `/proc` still reports zero CPU time.
- **`/proc` gaps.** Most of `/proc` is read-only (writable entries are `/proc/<pid>/comm`, `oom_score_adj`, `uid_map`, `gid_map`, `setgroups`, and selected `/proc/sys/{net,kernel,vm,fs}` tunables, with the host and domain name). There is no `pagemap` or dynamic `/sys/class/net`.

## Guest VFS

- **Missing file types and calls on guest mounts.** `splice` and mixed guest/host `sendfile`/`copy_file_range` fail so callers fall back to read and write; `O_TMPFILE` and guest-to-guest regular-file `sendfile`/`copy_file_range` are supported on DiskFS, EL0 tmpfs, and overlays.
- **Guest descriptors stay in the VFS.** With the host service, passing one over a Unix socket (`SCM_RIGHTS`) and `execveat` on one are not supported.
- **Interpreters behind host links.** Exec of a program whose ELF interpreter lies on a guest mount, reached through a host symlink, returns `-ENOENT`.
- **inotify limits.** 32 instances, 512 watches on guest files, and 8 KiB of queued events per instance; a full queue reports `IN_Q_OVERFLOW`. `readlink` of `/proc/self/fd` does not name an EL0 instance.
- **Overlay limits.** Support merged directories as writable uppers, rename of merged directories, and copying up special files. Host layer handles are path based. Reclaim handles and obsolete whiteouts, and test concurrent changes to the layers. Deep stacks share 65,536 entries. Long mixed walks and bulk copies need contiguous VFS cache pages. Batch host layer probes for deep misses.
- **Finish the filesystem interface.** HostFS and images use backend operations for ordinary I/O. Some paths still use Linux forwarding, including synthetic paths, descriptor control and locking, mappings, and exec. Retire the legacy Python overlay implementations when the private `--disk-el0` mode can use the guest VFS. Startup `--tmpfs` and `--disk` are the legacy Python mounts. Use `--guest-tmpfs` and `--nanofs` for EL0 volumes. Runtime tmpfs mounts share 256 MiB of data pages and the worker's SQLite heap.
- **Leaks.** Python never frees backends of unmounted filesystems or namespaces nobody uses any more.
- **Writeback has no timer.** The VFS commits a guest disk's running transaction at the first request after it is 5 s old, so an idle guest keeps uncommitted changes until its next file call. A fault or signal that ends the initial process stops the VM without the clean commit its exit makes. fdatasync tracks 64 changed inodes per transaction before it commits for every file, and `sync_file_range` and `RWF_DSYNC` are not durable.

## NanoFS durability

- **Harden `--nanofs-durable`.** The private-image runner publishes clones on sync. Test host power interruption and failed barriers at each publication step, characterize disk pressure from retained clones and cover additional Linux sync flags. Keep shared-image durability separate.
- **Benchmark durability separately.** Compare buffered writes, one sync per batch and one sync per file. Include parent directory sync after rename where required. Report barrier latency and state the host guarantee. Keep NanoFS write results marked with an asterisk while guest sync skips host flushes.

## nanofs branches and atomic file operations

See [the research note and experiment plan](docs/nanofs-transactions.md). Start with a failing two-VM test for mixed versions, then measure the cost of preventing them.

- **Branch from any retained CoW checkpoint.** Start a new run from an older checkpoint without discarding its descendants. Give checkpoints stable IDs and parents. Start with offline checkout using undo and redo logs through the common ancestor. Keep pages and inode versions needed by other branches safe from reuse. Make layer export, pruning and compaction respect ancestry.
- **Switch a live mount between checkpoints.** Keep processes running while the workspace changes atomically. Define what happens to open files, working directories, mappings and watches using ordinary Unix replacement and unlink semantics where possible. Test that an old descriptor never aliases a recycled inode.
- **Give each VM or host mount a choice of view.** Let participants share a writable branch, work on independent branches or pin a read-only checkpoint while another VM keeps writing. Explore materializing an inode table per active branch over shared CoW pages. Preserve local guest reads and scope host file handles, caches and change notifications to the right view.
- **Offer whole-file operations in the EL0 VFS.** Let language runtimes request `readFile` and `writeFile` directly. Read one consistent version or publish a complete replacement in one step. Check policy against the resolved operation and measure the cost against open/read or write/close. Define replacement semantics for symlinks, hard links and metadata.
- **Explore atomic transactions on one nanofs branch.** Expose a VFS operation to read a consistent set of files and conditionally publish a batch of changes. Stage writes privately, validate the base version and publish once or return a conflict without partial effects. Include ordinary writers in conflict detection. Test concurrent VM and host readers, aborts, out-of-space failures and notification ordering. Specify crash durability separately. Reject unsupported backends and cross-mount batches.
- **Run an unmodified build and its tests in a private view.** Freeze the result, review the complete diff against policy and conditionally publish exactly what was approved. Race approval against host edits and late writes from child processes. Measure time, storage retained by pinned views and impact on direct reads.

## OCI images without a store

An OCI image is a directory on disk. The aim is to run it, change it and write a new one, with no daemon, no store and no save or load step.

- **Run an image without the host service.** `--image` and `--overlay-image` read an OCI layout, a Docker save directory or either as a `.tar`, but need `--host-linux-service`, which is being retired and allows one vCPU. `tools/nanofs pack` takes only a root directory. Either let `pack` accept an image, reusing the layer and whiteout handling in `src/nanolin/ext/fs/image.py`, or mount layouts in the guest VFS. Packing looks smaller but adds a conversion step. Only the mount runs straight from disk.
- **Say so in the README.** `tools/nanofs oci` and `overlay` already write layouts and checkpoint diffs as layers, but the README lists them under offline tools without saying that no store is involved. Lead with "An image is a directory. Run it, change it, write a new one." once running works without the host service.
- **Optional store adapters.** Support for containerd, Docker or registry stores should read and write the same layout directories, so that no store is ever required.

## Networking

- **Netlink lacks multicast notifications.** `AF_NETLINK` (`NETLINK_ROUTE`) handles link/address/route creation, modification, deletion, and queries (`veth`, `bridge`, `dummy`, `IFLA_NET_NS_FD`/`PID`), but does not broadcast multicast change notifications to subscribed listeners.
- **Netfilter is mostly not enforced by the host service.** `iptables-legacy` and `ip6tables-legacy` store and list rules (`src/nanolin/ext/net/netfilter.py`), but only nat DNAT is applied, once per connect or send, from a subset of matches. There is no filtering, SNAT/MASQUERADE, REDIRECT, marking, or conntrack, counters stay zero, and replies to a translated UDP send come from the real backend. nftables, `iptables-nft`, nfacct, conntrack, and nfqueue over `NETLINK_NETFILTER` (`src/nanolin/ext/net/nfnetlink.py`) are bookkeeping too, except that nat chains' DNAT is applied the same way (`src/nanolin/ext/net/nftables.py`). Both walks run once per connect or send, with no source address, so nothing that depends on the source, an interface, or conntrack state is decided.
- **Missing socket calls and options.** There is no IP_PKTINFO control message, multicast membership, or IP raw/ICMP socket.
- **Unix socket paths bind by absolute host path.** macOS's `bindat` and `connectat` are not reachable from Python, so a resolved path is used whole: it must fit in 103 bytes, and a symlink swapped into it between resolution and bind is followed. Binding through a parent descriptor, as other path calls do, would close that gap.
- **Blocking connect** ends with `-EINTR` on any signal, where Linux restarts it under SA_RESTART.

## Linux without the service

`--no-linux-service` runs static and dynamically linked programs, threads, child processes and signals included, with no host Python service; Alpine's CPython runs scripts in the guest, subprocess (timeouts and kills too) and BusyBox's shell included. They can use files on `--nanofs` and `--guest-tmpfs` volumes, either of which can be the root `/`, live on those volumes (`./diskfs/pack` fills an image) and execve each other there, and they get memory back from munmap and a shrinking brk. CPython now also runs the Python dispatcher for a process tree (`src/nanolin/ext/guest.py`, `tests/python-service.py`). Next, roughly in order:

- **Guest Python dispatcher.** BIND_SERVICE sends unmatched calls to the shared guest dispatcher. It now covers credentials, capabilities, namespaces, route netlink, cgroup v2 (`pids.max`, `memory.max` with OOM kill, and `cgroup.freeze`), subreapers and parent-death signals, System V message queues and semaphores, sleeps, interval and POSIX timers, signal actions and masks, waits and process groups. It receives completed VFS waits and interruptions, handles duplication, descriptor flags, path access checks and guest metadata, and serves interactive Bash with Ctrl-C (`./examples/guest-shell`). Keep open and creation semantics, readiness queues, data transfers, signal delivery and the shared process table in EL0 Rust. Rust checks guest IDs and supplementary groups for filesystem access and UIDs for signal delivery, inherits `setgid` directories on creation, and handles `pidfd_open`, `pidfd_send_signal`, `pidfd_getfd`, and exit `poll`/`epoll` in EL0; `execve` honors `S_ISUID`/`S_ISGID` (respecting `PR_SET_NO_NEW_PRIVS`) and file capabilities. Add per-thread capability checks, and port the remaining host handlers that need supervisor or descriptor support. Retire the general host dispatcher once those paths work in the guest. Host mounts, their access policy and external networking stay in host Python.

- **More on channels.** Alpine's CPython runs scripts from a root image (`examples/build-python`, `tests/python-el0.py`), asyncio included, on the VFS's channels (`src/nanolin/core/vfs/ipc.rs`), which carry pipes, named FIFOs (`open_fifo`), and Unix sockets (`src/nanolin/core/vfs/unix.rs`, `tests/python-unix.py`, including `SO_PEERPIDFD`). A channel holds 64 KiB, less than a Linux Unix socket's buffer, so a program that writes more than that before it reads blocks where Linux would not.
- **Networking past loopback.** TCP, UDP, and ICMPv4/ICMPv6 ping sockets run in the VFS (`src/nanolin/core/vfs/net.rs`, `src/nanolin/core/vfs/inet.rs`, `tests/python-inet.py`), enough for Redis, Python's HTTP server, and `SIOCGIFCONF`/interface ioctls. Each network namespace has its own loopback and ports, and route netlink configures links, addresses and routes (`src/nanolin/core/vfs/networks.rs`, `src/nanolin/ext/net/guest_netlink.py`, `tests/python-networks.py`), and packets cross veth pairs, bridges and forwarding namespaces by them (`src/nanolin/core/vfs/topology.rs`). The standard `bridge` and `ptp` network plugins connect containers, with IPv4 and IPv6 (`tests/python-containers.py`), masquerading included, and kube-proxy 1.31.2 puts services in front of pods (`tests/python-control.py`). nftables rules decide about connections and first datagrams (`src/nanolin/ext/net/guest_nat.py`), not packets: replies are not filtered, REDIRECT and rate limits do nothing, a rule added later does not end a connection, and flows of datagrams have no timeout. iptables-legacy has no sockets to talk to. Next is an external device with a timer to drive the stack. Without a timer, what is lost while a link is down waits for the next change of one. The 1024 sockets have fixed 64 KiB buffer pairs, and a process has at most 1024 descriptors, which a Kubernetes node may exhaust.
- **Share one loader.** The EL0 loader in `src/nanolin/core/supervisor/load.rs` and Python's `src/nanolin/ext/process/loader.py` now duplicate ELF loading and stack layout. Python's should go once EL0 can read files from Python mounts.
- **The rest of signals.** Signals work (`src/nanolin/core/supervisor/signal.rs`), but interval and POSIX timers require the guest Python dispatcher. Virtual and profiling timers use elapsed time. ppoll, pselect6 and epoll_pwait ignore their temporary masks. Real-time signals do not queue. A restarted wait starts its full timeout again. A vfork parent cannot be killed while it waits, and a lost exit notice leaves its parent waiting for good. The interactive console still needs complete termios output handling.
- **Containers.** Namespaces (`src/nanolin/core/supervisor/pids.rs`, `src/nanolin/core/vfs/namespaces.rs`, `tests/python-namespaces.py`) and cgroups (`src/nanolin/ext/fs/guest_cgroups.py`, `tests/python-cgroups.py`) work in our own tests. runc 1.1.13 runs containers, and containerd 1.7.18 imports an image and runs it through its shim (`tests/python-containers.py`), each with a loopback of its own, and runc containers talk over the networks that plugins make. etcd 3.5.15 runs, on a tmpfs and on a guest disk (`tests/python-etcd.py`), and so does a Kubernetes 1.31.2 control plane with kubectl and kube-proxy (`tests/python-control.py`). A kubelet joins it as a node and runs pods through containerd, with probes, secrets and CoreDNS, and a deployment behind a service (`tests/python-node.py`). A pod takes about 4 s to start, which nobody has looked into. seccomp filters are enforced (`src/nanolin/core/supervisor/seccomp.rs`), without listeners, and every call of a filtered process makes a trip to the supervisor, 2.6 µs. `pids.max`, `memory.max` (with `memory.oom.group`), `cgroup.freeze`, and `cpu.stat` CPU time accounting are implemented in the supervisor (`src/nanolin/core/supervisor/cgroup.rs`, `tests/python-cgroups.py`). Cgroup device programs are accepted and never run.
- **Shared memory.** A file can be mapped after it is truncated without SIGBUS for the pages already there. Only 256 objects can be mapped at once, and System V segments are missing.
- **Limits that cost time or fail badly** (`src/nanokern/limits.rs`). A VFS call outside the dispatcher looks through all 4096 staging slots for the caller's, about 1 µs, where `Vfs::slot` hashes; supervisor calls look through the dispatcher's 1024 tasks, closing a Unix socket through all of them, and a TCP connection through all TCP sockets. The VFS panics when its 1024 process tables, which threads with their own working directory share, run out. A sendmsg of more than 64 buffers sends a message cut short.
- **Timers.** Setting a timerfd restarts the relative timeouts of calls that are already waiting, since the VFS has no timer of its own.
- **More of the filesystem.** Bound processes have procfs with memory maps and the writable entries listed above, `/proc/net` with the guest's sockets, `/dev/kmsg` and Unix98 PTYs. Connect the Rust wait records to procfs, so a blocked process shows as S, complete magic link handling, apply the console's output modes (the runner's terminal always turns a newline into CR LF, even in raw mode). A mapped file that is renamed shows as deleted in `maps`.

## Service internals

- **Blocking reads, writes, and polls hold a Python worker thread** until they return or a signal ends them. The pool has 512 workers (spawned lazily), so extreme concurrency could still exhaust it.
- **Slow image unpacking.** containerd unpacks layers into `DiskFS` at roughly 400 KB/s, so a first `CreateContainer` for a large image outlives kubelet's CRI timeout and every retry starts over; unpacking ahead with `ctr run` works around it.
- **The service saturates under load.** With a `kind` node running, the kernel profile shows getpid at a p50 of about 0.7 ms against 65 µs when idle, so calls mostly wait in the service's queue. In about five minutes the node made 614k nanosleep calls (Go's runtime spinning), 456k futex, 266k epoll_pwait, and 162k read. clock_gettime, answered at EL1, made 3.8M calls in the same run, which the service could not absorb; the vDSO now answers it in the caller's EL0.
- **Memory replies apply asynchronously.** A thread's `munmap` can free pages while Python is still copying for a sibling thread's call on the same range.

## Borrowed test suites

Hard workloads drive the design, but they test only the paths they take. A small file grown with `ftruncate` and then written crashed the VM, although pnpm and Kubernetes ran. Nothing here has been tried yet. In rough order:

- **fsx on NanoFS.** Random reads, writes, truncates and mmaps on one file, checked against a model. Keep sizes near 40 bytes (`INLINE_MAX`) and 4 KiB, and run private and `--nanofs-shared` images.
- **Differential fuzzing against Linux.** Run the same random file operations on NanoFS and real Linux and compare results and errors. Extend to mmap, pipes and epoll later.
- **pjdfstest.** POSIX rules for rename, unlink, permissions and error codes.
- **gVisor's syscall tests.** Written for another Linux reimplementation, so they test what programs can see. They build with Bazel.
- **A chosen subset of LTP's syscall tests.** Many need root, loop devices or particular kernel options.
- **musl's libc-test and selected kernel selftests**, such as futex, seccomp and clone3.

Fetch pinned versions rather than vendoring them, and check each licence (LTP is GPL). Keep a list of expected failures with reasons for each suite, so that CI catches regressions and the list serves as a compatibility table. There is no CI yet.

## Machine

- **CPU features are fixed, not probed.** `AT_HWCAP` is a constant list that every Apple silicon guest supports, so newer features go unreported. EL0 reads of ID registers trap and raise SIGILL, where Linux emulates them and sets `HWCAP_CPUID`.
- **One vCPU by default and 256 MiB of guest RAM.** `--cpus` configures up to 16 vCPUs for native programs and in-guest Linux. The optional [CPU coordinator](docs/elastic-scheduling.md) can limit how many run at once. The host Linux service still requires one vCPU. RAM holds the catalog, page tables, bookkeeping, and native apps. Linux images and anonymous memory use the 8 GiB host window.
- **Native app limits:** 16 kernel pipes of 256 bytes each, and eight 256-byte messages per inbox.
