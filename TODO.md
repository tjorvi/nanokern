# TODO

Known gaps, roughly in the order worth tackling. [SPEC.md](SPEC.md) describes what exists. Remove an item here when it lands, and update its SPEC.md wording.

## Next

- **Signal delivery.** Signals are recorded but never delivered. `rt_sigaction`, `rt_sigprocmask`, and `sigaltstack` only store state. Needed:
  - Delivery on return from a syscall or tick: a signal frame on the user or alternate stack, then `rt_sigreturn`.
  - `kill` and `tgkill` with real signals. Today `kill` only handles signal 0.
  - SIGCHLD on child exit.
  - SIGPIPE on writes to a pipe with no reader.
  - SIGSEGV to a handler instead of an immediate fault.
  - Default actions: terminate, ignore, stop.
  - `rt_sigsuspend` and `pause`.
  - `-EINTR` from blocking calls: sleeps, futex waits, `wait4`, blocking reads, `ppoll`.
  - `ppoll` honouring its signal mask.

  This unblocks BusyBox `sh` job control, `trap`, and the `wait` builtin with background jobs. `cmd & wait` currently hangs.
- **Exit status for signals.** Once kill works, report signal deaths. The kernel's release status already leaves room above 256 (see `wait_status` in host/linux_service.py).

## Processes

- **Copy-on-write fork.** Fork copies every page eagerly, both pool pages and host window pages. Sharing read-only image pages, at least, would cut fork cost and RAM use.
- **exec from a non-leader thread.** It returns `-ENOSYS`. Linux makes the caller take over the leader's PID.
- **exec running out of window memory.** If the host window cannot hold the new image, the call returns `-ENOMEM`, but Python has already reset the process's signal actions, areas, and close-on-exec descriptors. Either check capacity before committing or end the process, as Linux does past the point of no return.
- **Orphans.** When a parent exits, its children are never reaped and their statuses are dropped. Consider reparenting them to PID 1.
- **vfork** runs as fork: the parent does not wait for the child's exec or exit.
- **waitid**, `WUNTRACED`, `WCONTINUED`, and real rusage are not implemented. Only `wait4` exists, and it zeroes rusage.

## Files and memory

- **File-backed `mmap`.** Only anonymous mappings exist, and file requests return `-EBADF`. Dynamically linked programs and larger runtimes need this.
- **Dynamic and position-independent executables.** `PT_INTERP`, `PT_DYNAMIC`, and `ET_DYN` are rejected, both by the catalog loader and by exec (`-ELIBBAD`).
- **`/proc`.** Nothing exists, so BusyBox `df` and `ps` fail, and there is no `/proc/self/exe`.
- **Creating links.** There is no `symlinkat`, `linkat`, or `mknodat`, so `busybox --install -s` and `ln` do not work in the guest.
- **`statx`** returns `-ENOSYS`. musl falls back to `newfstatat`, but other runtimes may not.
- **Auxiliary vector.** Only `AT_PAGESZ` and `AT_RANDOM` are passed. `AT_PHDR`, `AT_PHNUM`, `AT_ENTRY`, `AT_HWCAP`, and `AT_EXECFN` are missing, and musl needs `AT_PHDR` to find `PT_TLS`.
- **Environment for catalog launches.** The initial process always gets an empty envp.
- **prctl (167)** returns `-ENOSYS`, which Go calls at startup.

## Service internals

- **Blocking reads hold a Python worker thread** until they return. The pool has 64 workers, so long pipelines or many blocked readers could exhaust it. A read blocked on the runner's stdin keeps its worker even after its group exits.
- **Memory replies apply asynchronously.** A thread's `munmap` can free pages while Python is still copying for a sibling thread's call on the same range.
- **Late map replies leak.** A reply with map operations that arrives after its group's address space is gone leaves those host pages allocated until the runner exits.
- **Sleeps and futex waits** cannot be interrupted, which ties in with signal delivery.

## Machine

- **One vCPU and 32 MiB of guest RAM.** RAM holds the catalog, page tables, and processes loaded from the catalog. Images loaded by exec and anonymous memory use the 8 GiB host window.
- **Native app limits:** 16 kernel pipes of 256 bytes each, and eight 256-byte messages per inbox.
