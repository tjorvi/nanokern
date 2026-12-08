# Machine

One AArch64 vCPU boots in EL1h with interrupts masked. The runner supplies 32 MiB of zeroed guest RAM starting at physical address 0x40000000. It copies the flat kernel image to the first 32 KiB and enters at byte zero. The kernel enables stage-1 address translation with 4 KiB pages before entering EL0.

| Address | Use |
| --- | --- |
| 0x40000000 | Kernel entry (EL1 identity mapping) |
| 0x40008000–0x4000CFFF | Current process's private code and data (EL0 virtual addresses) |
| 0x4000D000–0x4000DFFF | Current process's private, non-executable stack |
| 0x4000E000–0x4000EFFF | EL1 stack growing down from 0x4000F000 |
| 0x4000F000 | 4 KiB EL1 console buffer |
| 0x40100000–0x40103FFF | Stage-1 translation tables |
| 0x40200000–0x41FFFFFF | EL1 app catalog followed by process storage |

The catalog starts with a little-endian u64 total size including the header. Each consecutive record contains a little-endian u32 UTF-8 name length, a little-endian u32 image length, the name bytes, and the image bytes, without padding. The first entry is the initial process. The runner rejects empty or duplicate names, invalid image sizes, and catalogs that leave insufficient room for the first process.

## Processes

Apps are flat binaries linked at 0x40008000 with the entry at byte zero. Launch copies the named image into a fresh zeroed 24 KiB region, sets SP_EL0 to 0x4000E000, initializes general registers to zero (except x0 when passing a pipe), and enters EL0. The first 20 KiB allow reads, writes, and instruction fetches. Each live process also has one kernel-only bookkeeping page. Available RAM bounds both the catalog and the depth of nested launches.

A FIFO ready queue shares the single vCPU among runnable processes. On each timer tick the kernel moves the running process to the back and resumes the process at the front. With an empty queue it continues the current process. Switching saves and restores the general registers, user stack pointer, PC, processor state (including condition flags), and user thread pointer (TPIDR_EL0). FP/SIMD access traps. The kernel switches the six user page mappings and invalidates stale translations. EL0 cannot access kernel memory, other processes' backing memory, or MMIO.

A synchronous launch blocks the caller until its child exits or faults. The kernel then puts the caller back on the ready queue with the result in x0. A spawn enqueues the child and leaves the caller runnable. Spawned children can outlive their immediate parent. A detached child releases its slot on exit. A waitable child retains its slot and status until its parent collects the result. If the parent exits first, live children become detached and completed children release their slots. Child IDs increase monotonically within a boot, including when storage slots are reused. As before, the initial process's exit ends the VM, including any remaining workers.

| Instruction | Arguments | Result |
| --- | --- | --- |
| `svc #0` | x0 = byte address, x1 = length | Logs a range within the current process. Returns 0 on success or 1 on invalid range. |
| `svc #1` | x0 = exit status | Ends this process. A waiting caller receives the low eight bits. The initial process's status becomes the VM exit status. |
| `svc #2` | x0 = name address, x1 = byte length | Runs the named app synchronously. Returns its exit status (0–255), 256 for an unhandled child exception, or usize::MAX for an invalid name range, unknown name, or insufficient process storage. |
| `svc #3` | x0 = name address, x1 = byte length | Spawns the named app asynchronously. Returns 0 when queued, or usize::MAX for the same launch errors as above. |
| `svc #4` | x0 = milliseconds | Sleeps until the virtual counter deadline. Returns 0 on wake. Zero returns immediately. An unrepresentable deadline returns usize::MAX. |
| `svc #5` | x0 = name address, x1 = byte length | Spawns a waitable child. Returns its positive ID, or usize::MAX on error. |
| `svc #6` | x0 = child ID | Collects an owned child's exit status (0–255, or 256 for a fault). Blocks if the child is still running. Returns usize::MAX for an unknown, detached, foreign, or already collected child. |
| `svc #7` | none | Creates a pipe. Returns the read handle. The write handle is the read handle plus one. |
| `svc #8` | x0 = name address, x1 = byte length, x2 = owned write handle | Spawns a waitable child and transfers the writer to it in x0 at entry. Returns the child ID. A failed spawn leaves the writer with the caller. |
| `svc #9` | x0 = read handle, x1 = destination, x2 = length | Reads up to the requested length. Returns the byte count. |
| `svc #10` | x0 = write handle, x1 = source, x2 = length | Writes up to the requested length. Returns the byte count. |
| `svc #11` | x0 = owned endpoint handle | Closes the endpoint. Returns zero. |

An unsupported syscall also terminates the calling process as a fault. An unhandled initial-process fault ends the VM with status 1. Names are matched byte for byte.

## Pipes

The kernel supports 16 simultaneous pipes, each with a 256-byte FIFO buffer and one owner per end. The creator owns both ends initially. Only the explicit writer transfer at spawn conveys ownership. Pipe syscalls return usize::MAX on error, including invalid or foreign handles. Handle numbers are never reused during a boot.

A nonempty read blocks on an empty pipe while the writer is open. Once the writer closes, reads drain any buffered data and then return zero for EOF. A nonempty write blocks while the buffer is full and fails if the reader closes. A transfer can return a short count as soon as any bytes can move. A zero-length transfer on an owned endpoint returns zero immediately. Process exit or fault closes all owned ends, waking a blocked peer just like an explicit close. When both ends close, the kernel can reuse the pipe slot.

## Timer interrupts

EL1 programs the Arm virtual timer (CNTV_TVAL_EL0 and CNTV_CTL_EL0) for a 10 ms tick using CNTFRQ_EL0. Hypervisor.framework reports timer expiry to the runner, which asserts the virtual IRQ line. EL0 runs with IRQs enabled. Exception entry masks IRQs so the kernel can finish a syscall or context switch atomically with respect to scheduling. The lower-EL IRQ vector saves the interrupted frame. On each tick the handler enqueues sleepers whose deadlines have passed, rearms the timer and writes a 32-bit acknowledgement to 0x10000008 so the runner lowers the line and unmasks timer notifications. The ready queue then determines which process runs. Exception return resumes the selected process at its saved PC.

If every process is blocked, EL1 enables IRQs and executes `wfi`. When Hypervisor.framework traps this instruction, the runner sleeps until the virtual timer deadline. An IRQ arriving before or during the wait returns through the EL1h IRQ vector. The kernel checks the sleep queue again with IRQs masked. Waking makes a process eligible to run on the first tick at or after its deadline.

## Host console

The kernel copies bytes to the console buffer, orders the writes, then stores a 32-bit byte count (0–4096) at 0x10000004. The runner writes that many bytes to stdout before resuming. The byte console at 0x10000000 and the byte exit register at 0x10000001 also remain available to EL1.
