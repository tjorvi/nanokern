# TODO

Known gaps, roughly in the order worth tackling. [SPEC.md](SPEC.md) describes what exists, and [ARCHITECTURE.md](ARCHITECTURE.md) the direction and the agreed plan for moving Linux out of EL1 and the host. Remove an item here when it lands, and update its SPEC.md wording.

## Next

Workloads in order of difficulty. BusyBox (including `ps`, `top`, `free`, `df`, and `--install`), bash, make, Lua, Perl, Python (including `asyncio`), git, GNU coreutils, gcc (compiling and running its output), Node (timers, `fs`, `child_process`, worker threads, signals, `net`, `http`, and `fetch`), curl (including HTTPS), Python sockets, `http.server`, and `asyncio` streams, SQLite databases shared between processes (rollback and WAL journals), Python's `multiprocessing` (fork, spawn, and forkserver, with locks, values, queues, pools, managers, and `shared_memory`), `tmux` (detached and interactive split panes), `redis-server` (including COW `BGSAVE` and RDB reload), and Go (`go run` compiling and running goroutines, `net/http`, `os/exec`, and `net.Interfaces`) already run from an Alpine root. Alpine 3.22 and Ubuntu 24.04 (glibc) also boot directly from OCI/Docker images using composable mounts and stackable overlays (`--image`, `--mount`, `--overlay`, `--overlay-image`, with `:ro`/`:rw`). Interactive Bash can run Vim, GCC, and less with job control, and guest programs can allocate Unix98 PTYs through `/dev/ptmx` and `/dev/pts`.

## Nix

The `nixos/nix` image runs `nix-build` as root with build users and fetches from the binary cache. `mnt`, `uts`, `ipc`, `net`, `user`, `pid`, and `cgroup` namespaces are implemented, and OCI runtimes (`crun` and `runc`, with default `cgroupfs`) run containers inside the guest.

- **Case-insensitive host volumes.** An overlay on APFS's default case-insensitive volume cannot hold store paths that differ only in case; put the upper directory on a case-sensitive volume.

## Signals

- **Uninterruptible waits.** `sendfile` and opening a FIFO block without watching for signals. A restarted call starts its full timeout again, where Linux would use `restart_syscall` with the time left, but that only happens when no handler ran.

## Processes

- **Real rusage.** `wait4`, `waitid`, and `getrusage` zero rusage.

## Files and memory

- **Shared file mappings and the host.** A `MAP_SHARED` file mapping meets the file only when the service writes pages back or rereads them around guest calls, so a host process changing the file is not seen, and writes past the end of the file never reach it where Linux would raise SIGBUS.
- **Lazy file mappings and small anonymous mappings.** Private file mappings and small `MAP_SHARED` mappings (≤ 4 MiB) are read in full when made. Large `MAP_SHARED` mappings (> 4 MiB, such as `bbolt`/`etcd`) and private anonymous mappings of 64 MiB or more are demand-paged, but smaller anonymous mappings (such as Go's 4 MiB heap steps) still get every page when made. `MADV_DONTNEED` keeps file pages rather than rereading the file.
- **mremap needs one area.** Moving or growing a range that `mprotect` or `madvise` split into several areas returns -EFAULT.
- **`io_uring_setup`** returns `-ENOSYS`; libuv and Python's asyncio fall back without it.
- **epoll edges.** Edge-triggered interests on host descriptors rearm on `EAGAIN`, not on new data, so a guest that stops reading early gets no new edge.
- **Resource limits and usage.** Limits are stored but not enforced, and `getrusage` and `/proc` report zero CPU time.
- **`/proc` gaps.** Most of `/proc` is read-only (writable entries are `/proc/<pid>/oom_score_adj`, `uid_map`, `gid_map`, `setgroups`, and selected `/proc/sys/{net,kernel,vm,fs}` tunables). There is no `pagemap` or dynamic `/sys/class/net`.

## Guest VFS

- **Missing file types and calls on guest mounts.** DiskFS and EL0 tmpfs mounts have no extended attributes, `O_TMPFILE`, device nodes, FIFOs, or Unix socket inodes, and `sendfile`, `splice`, and `copy_file_range` with a guest descriptor fail so callers fall back to read and write.
- **Guest descriptors stay in the VFS.** Passing one over a Unix socket (`SCM_RIGHTS`) and `execveat` on one are not supported.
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

`--no-linux-service` runs static hello, checksum and snprintf programs with no Python, and static programs can use files on `--guest-disk` and `--guest-tmpfs` volumes. Next, roughly in order:

- **Share one loader.** The EL0 loader in `linux/supervisor/standalone.rs` and Python's `linux/service/process/loader.py` now duplicate ELF loading and stack layout. Python's should go once EL0 can read files from Python mounts.
- **vDSO, PIE and clone.** Map the vDSO and support ET_DYN, then threads with CLONE_VM, which need SPAWN and the reserved child ID.
- **Memory.** Window pages are never reused or returned, munmap leaks them, and brk never shrinks. Move `HostMemory`'s allocator behind a call the server can make, so the runner still allocates and reclaims memory.
- **Forwards from shared modules.** The futex and sleep modules forward unusual cases (shared futexes, unreadable words, CLOCK_REALTIME deadlines) to the next handler, which kills the caller in this mode.
- **The server's code page is nearly full.** It has about 1.7 KiB left of its 16 KiB page at 0x20000000, and the completion page at 0x20004000 blocks growth. Move the completion page or give the code a second region.
- **More of the filesystem.** The VFS runs in this mode but serves only its own volumes. Still missing: a root filesystem (a guest disk at `/`), loading the program itself from a volume rather than the runner's window, file-backed mmap, `/proc` and `/dev`, and console input on descriptor 0. The VFS's process notices (fork, exec, exit) come from Python, so they stay unsent here until the server takes over the lifecycle.

## Service internals

- **Blocking reads, writes, and polls hold a Python worker thread** until they return or a signal ends them. The pool has 512 workers (spawned lazily), so extreme concurrency could still exhaust it.
- **Slow image unpacking.** containerd unpacks layers into `DiskFS` at roughly 400 KB/s, so a first `CreateContainer` for a large image outlives kubelet's CRI timeout and every retry starts over; unpacking ahead with `ctr run` works around it.
- **The service saturates under load.** With a `kind` node running, the kernel profile shows getpid at a p50 of about 0.7 ms against 65 µs when idle, so calls mostly wait in the service's queue. In about five minutes the node made 614k nanosleep calls (Go's runtime spinning), 456k futex, 266k epoll_pwait, and 162k read. clock_gettime, answered at EL1, made 3.8M calls in the same run, which the service could not absorb; the vDSO now answers it in the caller's EL0.
- **Memory replies apply asynchronously.** A thread's `munmap` can free pages while Python is still copying for a sibling thread's call on the same range.

## Machine

- **CPU features are fixed, not probed.** `AT_HWCAP` is a constant list that every Apple silicon guest supports, so newer features go unreported. EL0 reads of ID registers trap and raise SIGILL, where Linux emulates them and sets `HWCAP_CPUID`.
- **One vCPU and 32 MiB of guest RAM.** RAM holds the catalog, page tables, bookkeeping, and native apps. Linux images and anonymous memory use the 8 GiB host window.
- **Native app limits:** 16 kernel pipes of 256 bytes each, and eight 256-byte messages per inbox.
