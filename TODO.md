# TODO

Known gaps, roughly in the order worth tackling. [SPEC.md](SPEC.md) describes what exists. Remove an item here when it lands, and update its SPEC.md wording.

## Next

- **`/proc`.** Nothing exists, so BusyBox `df` and `ps` fail, and there is no `/proc/self/exe`, which `busybox --install` reads.

## Signals

- **Job control.** Stop signals (SIGSTOP, SIGTSTP, SIGTTIN, SIGTTOU) are ignored and SIGCONT does nothing. Stopping needs the kernel to park a thread group, plus `WUNTRACED` and `WCONTINUED` in wait4. There is no terminal, so no foreground process group either.
- **Signal queueing and waiting calls.** Each signal is pending at most once, so real-time signals do not queue. `rt_sigtimedwait`, `rt_sigqueueinfo`, `pselect6`, and `signalfd` are missing.
- **Uninterruptible waits.** `sendfile` and opening a FIFO block without watching for signals. A restarted call starts its full timeout again, where Linux would use `restart_syscall` with the time left, but that only happens when no handler ran.
- **Parent-death signal timing.** `PR_SET_PDEATHSIG` fires when the whole parent process exits. Linux fires it when the parent thread exits.

## Processes

- **Copy-on-write fork.** Fork copies every page eagerly, both pool pages and host window pages. Sharing read-only image pages, at least, would cut fork cost and RAM use.
- **exec from a non-leader thread.** It returns `-ENOSYS`. Linux makes the caller take over the leader's PID.
- **exec running out of window memory.** If the host window cannot hold the new image, the call returns `-ENOMEM`, but Python has already reset the process's signal actions, areas, and close-on-exec descriptors. Either check capacity before committing or end the process, as Linux does past the point of no return.
- **vfork** runs as fork: the parent does not wait for the child's exec or exit.
- **waitid**, `WUNTRACED`, `WCONTINUED`, and real rusage are not implemented. Only `wait4` exists, and it zeroes rusage.

## Files and memory

- **Shared writable file mappings.** `MAP_SHARED` with `PROT_WRITE` on a file returns `-ENODEV`, because file mappings are private copies read at `mmap` time. Writes through the file are not seen by an existing mapping either.
- **Lazy file mappings.** Every file mapping is read in full when it is made, up to 256 MiB, and `MADV_DONTNEED` keeps its pages rather than rereading the file.
- **`membarrier`** returns `-ENOSYS`; musl's loader falls back without it.
- **Environment for catalog launches.** The initial process always gets an empty envp, and its thread name starts empty.
- **`linkat` with `AT_EMPTY_PATH`** returns `-ENOENT`, so a descriptor cannot be given a name.

## Service internals

- **Blocking reads, writes, and polls hold a Python worker thread** until they return or a signal ends them. The pool has 64 workers, so long pipelines or many blocked readers could exhaust it.
- **Memory replies apply asynchronously.** A thread's `munmap` can free pages while Python is still copying for a sibling thread's call on the same range.
- **Late map replies leak.** A reply with map operations that arrives after its group's address space is gone leaves those host pages allocated until the runner exits.

## Machine

- **CPU features are fixed, not probed.** `AT_HWCAP` is a constant list that every Apple silicon guest supports, so newer features go unreported. EL0 reads of ID registers trap and raise SIGILL, where Linux emulates them and sets `HWCAP_CPUID`.
- **No real vDSO.** Only the signal return trampoline page exists, with no `AT_SYSINFO_EHDR`. `clock_gettime` always takes a full trip to the Python service.
- **One vCPU and 32 MiB of guest RAM.** RAM holds the catalog, page tables, bookkeeping, and native apps. Linux images and anonymous memory use the 8 GiB host window.
- **Native app limits:** 16 kernel pipes of 256 bytes each, and eight 256-byte messages per inbox.
