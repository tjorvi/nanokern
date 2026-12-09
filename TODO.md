# TODO

Known gaps, roughly in the order worth tackling. [SPEC.md](SPEC.md) describes what exists. Remove an item here when it lands, and update its SPEC.md wording.

## Next

- **Job control.** Stop signals (SIGSTOP, SIGTSTP, SIGTTIN, SIGTTOU) are ignored and SIGCONT does nothing. Stopping needs the kernel to park a thread group, plus `WUNTRACED` and `WCONTINUED` in wait4. There is no terminal, so no foreground process group either.
- **Signal queueing and waiting calls.** Each signal is pending at most once, so real-time signals do not queue. `rt_sigtimedwait`, `rt_sigqueueinfo`, `pselect6`, and `signalfd` are missing.
- **Uninterruptible waits.** `sendfile` and opening a FIFO block without watching for signals. A restarted call starts its full timeout again, where Linux would use `restart_syscall` with the time left, but that only happens when no handler ran.
- **PID 1** has no protection from default actions: a stray SIGTERM ends the VM.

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

- **Blocking reads, writes, and polls hold a Python worker thread** until they return or a signal ends them. The pool has 64 workers, so long pipelines or many blocked readers could exhaust it.
- **Memory replies apply asynchronously.** A thread's `munmap` can free pages while Python is still copying for a sibling thread's call on the same range.
- **Late map replies leak.** A reply with map operations that arrives after its group's address space is gone leaves those host pages allocated until the runner exits.

## Machine

- **One vCPU and 32 MiB of guest RAM.** RAM holds the catalog, page tables, and processes loaded from the catalog. Images loaded by exec and anonymous memory use the 8 GiB host window.
- **Native app limits:** 16 kernel pipes of 256 bytes each, and eight 256-byte messages per inbox.
