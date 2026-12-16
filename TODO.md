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
- **Lazy file mappings and small anonymous mappings.** Private file mappings and small `MAP_SHARED` mappings (≤ 4 MiB) are read in full when made. Large `MAP_SHARED` mappings (> 4 MiB, such as `bbolt`/`etcd`) and private anonymous mappings of 64 MiB or more are demand-paged, but smaller anonymous mappings (such as Go's 4 MiB heap steps) still get every page when made. Without the service private anonymous memory comes when touched, but private file mappings and programs are still copied in full: exec of a 55 MB program takes 0.1 s, and each process has its own copy of the text. `MADV_DONTNEED` keeps file pages rather than rereading the file.
- **mremap needs one area.** Moving or growing a range that `mprotect` or `madvise` split into several areas returns -EFAULT.
- **`io_uring_setup`** returns `-ENOSYS`; libuv and Python's asyncio fall back without it.
- **epoll edges.** Edge-triggered interests on host descriptors rearm on `EAGAIN`, not on new data, so a guest that stops reading early gets no new edge.
- **Resource limits and usage.** Limits are stored but not enforced, and `getrusage` and `/proc` report zero CPU time.
- **`/proc` gaps.** Most of `/proc` is read-only (writable entries are `/proc/<pid>/comm`, `oom_score_adj`, `uid_map`, `gid_map`, `setgroups`, and selected `/proc/sys/{net,kernel,vm,fs}` tunables, with the host and domain name). There is no `pagemap` or dynamic `/sys/class/net`.

## Guest VFS

- **Missing file types and calls on guest mounts.** DiskFS and EL0 tmpfs mounts have no extended attributes or `O_TMPFILE`, and `sendfile`, `splice`, and `copy_file_range` with a guest descriptor fail so callers fall back to read and write.
- **Guest descriptors stay in the VFS.** With the host service, passing one over a Unix socket (`SCM_RIGHTS`) and `execveat` on one are not supported.
- **Interpreters behind host links.** Exec of a program whose ELF interpreter lies on a guest mount, reached through a host symlink, returns `-ENOENT`.
- **inotify limits.** 32 instances, 512 watches on guest files, and 8 KiB of queued events per instance; a full queue reports `IN_Q_OVERFLOW`. `readlink` of `/proc/self/fd` does not name an EL0 instance.
- **Overlay limits.** Support merged directories as writable uppers, rename of merged directories, and copying up special files. Host layer handles are path based. Reclaim handles and obsolete whiteouts, and test concurrent changes to the layers. Deep stacks share 65,536 entries. Long mixed walks and bulk copies need contiguous VFS cache pages. Batch host layer probes for deep misses.
- **Finish the filesystem interface.** HostFS and images use backend operations for ordinary I/O. Some paths still use Linux forwarding, including synthetic paths, descriptor control and locking, mappings, and exec. Retire the legacy Python overlay implementations when the private `--disk-el0` mode can use the guest VFS. Startup `--tmpfs` and `--disk` are the legacy Python mounts. Use `--guest-tmpfs` and `--guest-disk` for EL0 volumes. Runtime tmpfs mounts share 256 MiB of data pages and the worker's SQLite heap.
- **Leaks.** Python never frees backends of unmounted filesystems or namespaces nobody uses any more.
- **Writeback has no timer.** The VFS commits a guest disk's running transaction at the first request after it is 5 s old, so an idle guest keeps uncommitted changes until its next file call. A fault or signal that ends the initial process stops the VM without the clean commit its exit makes. fdatasync tracks 64 changed inodes per transaction before it commits for every file, and `sync_file_range` and `RWF_DSYNC` are not durable.

## Networking

- **Netlink lacks multicast notifications.** `AF_NETLINK` (`NETLINK_ROUTE`) handles link/address/route creation, modification, deletion, and queries (`veth`, `bridge`, `dummy`, `IFLA_NET_NS_FD`/`PID`), but does not broadcast multicast change notifications to subscribed listeners.
- **Netfilter is mostly not enforced.** `iptables-legacy` and `ip6tables-legacy` store and list rules (`linux/service/net/netfilter.py`), but only nat DNAT is applied, once per connect or send, from a subset of matches. There is no filtering, SNAT/MASQUERADE, REDIRECT, marking, or conntrack, counters stay zero, and replies to a translated UDP send come from the real backend. nftables, `iptables-nft`, nfacct, conntrack, and nfqueue over `NETLINK_NETFILTER` (`linux/service/net/nfnetlink.py`) are bookkeeping too, except that nat chains' DNAT is applied the same way (`linux/service/net/nftables.py`). Both walks run once per connect or send, with no source address, so nothing that depends on the source, an interface, or conntrack state is decided.
- **Missing socket calls and options.** There is no IP_PKTINFO control message, multicast membership, or IP raw/ICMP socket.
- **Unix socket paths bind by absolute host path.** macOS's `bindat` and `connectat` are not reachable from Python, so a resolved path is used whole: it must fit in 103 bytes, and a symlink swapped into it between resolution and bind is followed. Binding through a parent descriptor, as other path calls do, would close that gap.
- **Blocking connect** ends with `-EINTR` on any signal, where Linux restarts it under SA_RESTART.

## Linux without the service

`--no-linux-service` runs static and dynamically linked programs, threads, child processes and signals included, with no host Python service; Alpine's CPython runs scripts in the guest, subprocess (timeouts and kills too) and BusyBox's shell included. They can use files on `--guest-disk` and `--guest-tmpfs` volumes, either of which can be the root `/`, live on those volumes (`./diskfs/pack` fills an image) and execve each other there, and they get memory back from munmap and a shrinking brk. CPython now also runs the Python dispatcher for a process tree (`linux/service/guest.py`, `tests/python-service.py`). Next, roughly in order:

- **Guest Python dispatcher.** BIND_SERVICE sends unmatched calls to the shared guest dispatcher. It now covers credentials, capabilities, namespaces, route netlink, cgroup v2 without enforcement, subreapers and parent-death signals, System V message queues and semaphores, sleeps, interval and POSIX timers, signal actions and masks, waits and process groups. It receives completed VFS waits and interruptions, handles duplication, descriptor flags, path access checks and guest metadata, and serves interactive Bash with Ctrl-C (`./examples/guest-shell`). Keep open and creation semantics, readiness queues, data transfers, signal delivery and the shared process table in EL0 Rust. Rust checks guest IDs and supplementary groups for filesystem access and UIDs for signal delivery. Add per-thread capability checks, set-ID exec transitions and setgid directory inheritance. Port the remaining host handlers that need supervisor or descriptor support, including seccomp, signalfd, pidfds and extended attributes. Retire the general host dispatcher once those paths work in the guest. Host mounts, their access policy and external networking stay in host Python.

- **More on channels.** Alpine's CPython runs scripts from a root image (`examples/build-python`, `tests/python-el0.py`), asyncio included, on the VFS's channels (`linux/vfs/ipc.rs`). They carry pipes and Unix sockets (`linux/vfs/unix.rs`, `tests/python-unix.py`), and should next carry named FIFOs (a channel on an inode). A channel holds 64 KiB, less than a Linux Unix socket's buffer, so a program that writes more than that before it reads blocks where Linux would not. SO_PEERPIDFD is missing. musl's realloc also falls back to copying without mremap.
- **Networking past loopback.** TCP and UDP run on smoltcp over a loopback link (`linux/vfs/net.rs`, `linux/vfs/inet.rs`, `tests/python-inet.py`), enough for Redis and Python's HTTP server. Each network namespace has its own loopback and ports, and route netlink configures links, addresses and routes (`linux/vfs/networks.rs`, `linux/service/net/guest_netlink.py`, `tests/python-networks.py`), and packets cross veth pairs, bridges and forwarding namespaces by them (`linux/vfs/topology.rs`). The standard `bridge` and `ptp` network plugins connect containers, with IPv4 and IPv6 (`tests/python-containers.py`), but not with `ipMasq`, which needs iptables. Next are NAT, with conntrack, and filtering, for that and for service addresses, then an external device with a timer to drive the stack. smoltcp has neither of the first two. Without a timer, what is lost while a link is down waits for the next change of one. The 1024 sockets have fixed 64 KiB buffer pairs, and a process has at most 1024 descriptors, which a Kubernetes node may exhaust. IP_PKTINFO, ICMP sockets and SIOCGIFCONF are missing.
- **Share one loader.** The EL0 loader in `linux/supervisor/load.rs` and Python's `linux/service/process/loader.py` now duplicate ELF loading and stack layout. Python's should go once EL0 can read files from Python mounts.
- **The rest of signals.** Signals work (`linux/supervisor/signal.rs`), but interval and POSIX timers require the guest Python dispatcher. Virtual and profiling timers use elapsed time. ppoll, pselect6 and epoll_pwait ignore their temporary masks. Real-time signals do not queue. A restarted wait starts its full timeout again. A vfork parent cannot be killed while it waits, and a lost exit notice leaves its parent waiting for good. The interactive console still needs complete termios output handling.
- **Containers.** Namespaces (`linux/supervisor/pids.rs`, `linux/vfs/namespaces.rs`, `tests/python-namespaces.py`) and cgroups (`linux/service/fs/guest_cgroups.py`, `tests/python-cgroups.py`) work in our own tests. runc 1.1.13 runs containers, and containerd 1.7.18 imports an image and runs it through its shim (`tests/python-containers.py`), each with a loopback of its own, and runc containers talk over the networks that plugins make. etcd 3.5.15 runs, on a tmpfs and on a guest disk (`tests/python-etcd.py`), and so does a Kubernetes 1.31.2 control plane with kubectl (`tests/python-control.py`); no kubelet yet. Enforce at least `pids.max` and `memory.max`, account processor time, and freeze groups. Cgroup device programs are accepted and never run.
- **Shared memory.** A file can be mapped after it is truncated without SIGBUS for the pages already there. Only 256 objects can be mapped at once, and System V segments are missing.
- **Limits that cost time or fail badly** (`limits.rs`). A VFS call outside the dispatcher looks through all 4096 staging slots for the caller's, about 1 µs, where `Vfs::slot` hashes; supervisor calls look through the dispatcher's 1024 tasks, closing a Unix socket through all of them, and a TCP connection through all TCP sockets. The VFS panics when its 1024 process tables, which threads with their own working directory share, run out. A sendmsg of more than 64 buffers sends a message cut short.
- **Timers.** Setting a timerfd restarts the relative timeouts of calls that are already waiting, since the VFS has no timer of its own.
- **More of the filesystem.** Bound processes have procfs with memory maps and the writable entries listed above, `/proc/net` with the guest's sockets, `/dev/kmsg` and Unix98 PTYs. Connect the Rust wait records to procfs, so a blocked process shows as S, complete magic link handling, apply the console's output modes (the runner's terminal always turns a newline into CR LF, even in raw mode). A mapped file that is renamed shows as deleted in `maps`.

## Service internals

- **Blocking reads, writes, and polls hold a Python worker thread** until they return or a signal ends them. The pool has 512 workers (spawned lazily), so extreme concurrency could still exhaust it.
- **Slow image unpacking.** containerd unpacks layers into `DiskFS` at roughly 400 KB/s, so a first `CreateContainer` for a large image outlives kubelet's CRI timeout and every retry starts over; unpacking ahead with `ctr run` works around it.
- **The service saturates under load.** With a `kind` node running, the kernel profile shows getpid at a p50 of about 0.7 ms against 65 µs when idle, so calls mostly wait in the service's queue. In about five minutes the node made 614k nanosleep calls (Go's runtime spinning), 456k futex, 266k epoll_pwait, and 162k read. clock_gettime, answered at EL1, made 3.8M calls in the same run, which the service could not absorb; the vDSO now answers it in the caller's EL0.
- **Memory replies apply asynchronously.** A thread's `munmap` can free pages while Python is still copying for a sibling thread's call on the same range.

## Machine

- **CPU features are fixed, not probed.** `AT_HWCAP` is a constant list that every Apple silicon guest supports, so newer features go unreported. EL0 reads of ID registers trap and raise SIGILL, where Linux emulates them and sets `HWCAP_CPUID`.
- **One vCPU and 256 MiB of guest RAM.** RAM holds the catalog, page tables, bookkeeping, and native apps. Linux images and anonymous memory use the 8 GiB host window.
- **Native app limits:** 16 kernel pipes of 256 bytes each, and eight 256-byte messages per inbox.
