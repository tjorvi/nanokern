# TODO

Known gaps, roughly in the order worth tackling. [SPEC.md](SPEC.md) describes what exists. Remove an item here when it lands, and update its SPEC.md wording.

## Next

Workloads in order of difficulty. BusyBox (including `ps`, `top`, `free`, `df`, and `--install`), bash, make, Lua, Perl, Python (including `asyncio`), git, GNU coreutils, gcc (compiling and running its output), Node (timers, `fs`, `child_process`, worker threads, signals, `net`, `http`, and `fetch`), curl (including HTTPS), Python sockets, `http.server`, and `asyncio` streams, SQLite databases shared between processes (rollback and WAL journals), Python's `multiprocessing` (fork, spawn, and forkserver, with locks, values, queues, pools, managers, and `shared_memory`), `tmux` (detached and interactive split panes), `redis-server` (including COW `BGSAVE` and RDB reload), and Go (`go run` compiling and running goroutines, `net/http`, `os/exec`, and `net.Interfaces`) already run from an Alpine root. Alpine 3.22 and Ubuntu 24.04 (glibc) also boot directly from OCI/Docker images using composable mounts and stackable overlays (`--image`, `--mount`, `--overlay`, `--overlay-image`, with `:ro`/`:rw`). Interactive Bash can run Vim, GCC, and less with job control, and guest programs can allocate Unix98 PTYs through `/dev/ptmx` and `/dev/pts`.

## Nix

The `nixos/nix` image runs `nix-build` as root with build users and fetches from the binary cache. Its sandbox and syscall filter need what is missing here, so set `sandbox = false` and `filter-syscalls = false`.

- **seccomp.** `seccomp` and `prctl(PR_SET_SECCOMP)` are missing, so there is no BPF filter to run guest calls through.
- **Namespaces.** `unshare`, `setns`, `pivot_root`, `mount`, and `clone`'s `CLONE_NEW*` flags are missing, which Nix's sandbox, and anything like systemd, needs.
- **Case-insensitive host volumes.** An overlay on APFS's default case-insensitive volume cannot hold store paths that differ only in case; put the upper directory on a case-sensitive volume.

## Signals

- **Interval timers.** `setitimer` and `getitimer` are missing, so `alarm` never fires.
- **Signal queueing and waiting calls.** Each signal is pending at most once, so real-time signals do not queue. `rt_sigqueueinfo`, `signalfd`, and `timerfd` are missing.
- **Uninterruptible waits.** `sendfile` and opening a FIFO block without watching for signals. A restarted call starts its full timeout again, where Linux would use `restart_syscall` with the time left, but that only happens when no handler ran.
- **Parent-death signal timing.** `PR_SET_PDEATHSIG` fires when the whole parent process exits. Linux fires it when the parent thread exits.

## Processes

- **exec from a non-leader thread.** It returns `-ENOSYS`. Linux makes the caller take over the leader's PID.
- **exec running out of window memory.** If the host window cannot hold the new image, the call returns `-ENOMEM`, but Python has already reset the process's signal actions, areas, and close-on-exec descriptors. Either check capacity before committing or end the process, as Linux does past the point of no return.
- **vfork** runs as fork: the parent does not wait for the child's exec or exit.
- **waitid** and real rusage are not implemented. Only `wait4` exists, and it zeroes rusage.

## Files and memory

- **Shared file mappings and the host.** A `MAP_SHARED` file mapping meets the file only when the service writes pages back or rereads them around guest calls, so a host process changing the file is not seen, and writes past the end of the file never reach it where Linux would raise SIGBUS. `memfd_create` is missing.
- **System V semaphores and message queues.** `semget`, `semop`, `msgget`, and the other System V IPC calls are missing, as are POSIX message queues (`mq_open`). `shmctl` supports only IPC_STAT, IPC_SET, IPC_RMID, SHM_LOCK, and SHM_UNLOCK, so `ipcs` cannot list segments.
- **Lazy file mappings.** Every file mapping is read in full when it is made, up to 256 MiB, and `MADV_DONTNEED` keeps its pages rather than rereading the file.
- **`membarrier`** returns `-ENOSYS`; musl's loader falls back without it. So do `mremap`, which V8 and musl's `realloc` fall back from, and `io_uring_setup` and `pidfd_open`, which libuv and Python's asyncio fall back from.
- **epoll edges and nesting.** Edge-triggered interests on host descriptors rearm on `EAGAIN`, not on new data, so a guest that stops reading early gets no new edge. An epoll inside another epoll or `ppoll` answers when asked, but changes inside it do not end the outer wait. `capset` is missing.
- **Resource limits and usage.** Limits are stored but not enforced, and `getrusage` and `/proc` report zero CPU time.
- **`/proc` gaps.** It is read-only, so writes under `/proc/sys` and to files such as `oom_score_adj` fail. There is no `pagemap`, `auxv`, `locks`, `/proc/net`, or `/sys`. `maps` shows no file offsets or inodes, `fd` links to deleted files lack ` (deleted)`, and exited children awaiting `wait4` have no directory, so `ps` shows no zombies.
- **No stack guard gap.** Only the trampoline page separates the stack's reservation from the mmap area below, so a frame larger than 16 KiB could skip past it into a mapping.
- **Pass-through holes in overlays and guest mounts.** Support punching "holes" in an overlay or guest mount so reads and writes under a given subpath bypass that layer/mount and go straight to the underlying filesystem.
- **`linkat` with `AT_EMPTY_PATH`** returns `-ENOENT`, so a descriptor cannot be given a name.

## Networking

- **Netlink is a snapshot.** `AF_NETLINK` (`NETLINK_ROUTE`) answers `RTM_GETLINK` and `RTM_GETADDR` dumps with fixed link types and MTUs, has no routes (`RTM_GETROUTE`), and never sends multicast change notifications.
- **Missing socket calls and options.** `sendmmsg` and `recvmmsg` return `-ENOSYS`. There is no SCM_CREDENTIALS, IP_PKTINFO control message, multicast membership, or IP raw/ICMP socket. Socket ioctls such as `SIOCGIFCONF` return `-ENOTTY`, and `/proc/net` does not exist.
- **Unix socket paths bind by absolute host path.** macOS's `bindat` and `connectat` are not reachable from Python, so a resolved path is used whole: it must fit in 103 bytes, and a symlink swapped into it between resolution and bind is followed. Binding through a parent descriptor, as other path calls do, would close that gap.
- **Blocking connect** ends with `-EINTR` on any signal, where Linux restarts it under SA_RESTART.

## Service internals

- **Blocking reads, writes, and polls hold a Python worker thread** until they return or a signal ends them. The pool has 64 workers, so long pipelines or many blocked readers could exhaust it.
- **Memory replies apply asynchronously.** A thread's `munmap` can free pages while Python is still copying for a sibling thread's call on the same range.
- **Late map replies leak.** A reply with map operations that arrives after its group's address space is gone leaves those host pages allocated until the runner exits.

## Machine

- **CPU features are fixed, not probed.** `AT_HWCAP` is a constant list that every Apple silicon guest supports, so newer features go unreported. EL0 reads of ID registers trap and raise SIGILL, where Linux emulates them and sets `HWCAP_CPUID`.
- **No real vDSO.** Only the signal return trampoline page exists, with no `AT_SYSINFO_EHDR`. `clock_gettime` always takes a full trip to the Python service.
- **One vCPU and 32 MiB of guest RAM.** RAM holds the catalog, page tables, bookkeeping, and native apps. Linux images and anonymous memory use the 8 GiB host window.
- **Native app limits:** 16 kernel pipes of 256 bytes each, and eight 256-byte messages per inbox.
