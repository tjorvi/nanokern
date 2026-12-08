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

The catalog starts with a little-endian u64 total size including the header. Each consecutive record contains a little-endian u32 UTF-8 name length, a little-endian u32 image length, a little-endian u32 Linux entry address (zero for a native app), the name bytes, and the image bytes, without padding. The first entry is the initial process. The runner rejects empty or duplicate names, invalid image sizes, and catalogs that leave insufficient room for the first process.

## Processes

Native apps are flat binaries linked at 0x40008000 with the entry at byte zero. Launch copies the named image into a fresh zeroed 24 KiB region, sets SP_EL0 to 0x4000E000, initializes general registers to zero (except x0 when passing a pipe), and enters EL0. The first 20 KiB allow reads, writes, and instruction fetches. Each live process also has one kernel-only bookkeeping page. Available RAM bounds both the catalog and the depth of nested launches.

A FIFO ready queue shares the single vCPU among runnable processes. On each timer tick the kernel moves the running process to the back and resumes the process at the front. With an empty queue it continues the current process. Switching saves and restores the general registers, user stack pointer, PC, processor state (including condition flags), and user thread pointer (TPIDR_EL0). EL0 may use floating-point and Advanced SIMD instructions. Each new process starts with zeroed V0–V31, FPCR and FPSR. On a switch to a different process the scheduler saves and restores all 128 bits of each vector register and both FP control and status registers. EL1 Rust uses the soft-float target. The kernel switches the six user page mappings and invalidates stale translations. EL0 cannot access kernel memory, other processes' backing memory, or MMIO.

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
| `svc #12` | x0 = destination PID, x1 = bytes, x2 = length | Send one message. Returns 0 on acceptance, 1 for backpressure, or usize::MAX for invalid input, a dead/unknown PID, or an unavailable host. |
| `svc #13` | x0 = writable 256-byte buffer | Receive the oldest message, waiting if necessary. Returns its length in x0 and sender PID in x1. An invalid buffer returns usize::MAX without consuming a message. |
| `svc #14` | none | Returns the caller's PID. |

An unsupported syscall also terminates the calling process as a fault. An unhandled initial-process fault ends the VM with status 1. Names are matched byte for byte.

## Pipes

The kernel supports 16 simultaneous pipes, each with a 256-byte FIFO buffer and one owner per end. The creator owns both ends initially. Only the explicit writer transfer at spawn conveys ownership. Pipe syscalls return usize::MAX on error, including invalid or foreign handles. Handle numbers are never reused during a boot.

A nonempty read blocks on an empty pipe while the writer is open. Once the writer closes, reads drain any buffered data and then return zero for EOF. A nonempty write blocks while the buffer is full and fails if the reader closes. A transfer can return a short count as soon as any bytes can move. A zero-length transfer on an owned endpoint returns zero immediately. Process exit or fault closes all owned ends, waking a blocked peer just like an explicit close. When both ends close, the kernel can reuse the pipe slot.

## Messages

PID 0 is the host and PID 1 is the boot process. Any live process can send to any live PID, including itself. The kernel stamps the sender. Each process has eight FIFO slots in its private bookkeeping page. One slot holds one message of 0–256 bytes. Sends never wait. Receiving from an empty inbox blocks until delivery makes the caller runnable. Messages sent to a sleeper, pipe waiter, or child waiter remain queued until it calls receive. Exit discards unread messages.

For host messaging, the program launching the runner supplies a connected Unix datagram socket via the inherited file descriptor named by `NANO_MESSAGE_FD`. In either direction a datagram is an eight-byte little-endian guest PID followed by the payload. Outbound the PID identifies the sender, inbound it identifies the destination. Host-originated messages always have sender 0 at EL0. Successful host-bound sends mean the socket accepted the datagram. Without a configured socket, guest-to-host sends return an error.

EL1 reuses the console scratch page at 0x4000F000 while interrupts are masked. A 32-bit store to 0x1000000C sends the PID and payload in the page, using the store value as the payload length. The runner writes the syscall status to the first word. A 32-bit store to 0x10000010 polls input and returns a 64-bit length, destination PID, and payload in the page (usize::MAX length for no packet). A poll value of 1 retries the previous packet. On each timer tick the kernel polls up to eight times. A full guest inbox holds up subsequent host input until that inbox drains or its process exits. Malformed datagrams and destinations that are no longer live are discarded. The wire protocol has no delivery acknowledgement.

## Timer interrupts

EL1 programs the Arm virtual timer (CNTV_TVAL_EL0 and CNTV_CTL_EL0) for a 10 ms tick using CNTFRQ_EL0. Hypervisor.framework reports timer expiry to the runner, which asserts the virtual IRQ line. EL0 runs with IRQs enabled. Exception entry masks IRQs so the kernel can finish a syscall or context switch atomically with respect to scheduling. The lower-EL IRQ vector saves the interrupted frame. On each tick the handler enqueues sleepers whose deadlines have passed, rearms the timer and writes a 32-bit acknowledgement to 0x10000008 so the runner lowers the line and unmasks timer notifications. The ready queue then determines which process runs. Exception return resumes the selected process at its saved PC.

If every process is blocked, EL1 enables IRQs and executes `wfi`. When Hypervisor.framework traps this instruction, the runner sleeps until the virtual timer deadline. An IRQ arriving before or during the wait returns through the EL1h IRQ vector. The kernel checks the sleep queue again with IRQs masked. Waking makes a process eligible to run on the first tick at or after its deadline.

## Host console

The kernel copies bytes to the console buffer, orders the writes, then stores a 32-bit byte count (0–4096) at 0x10000004. The runner writes that many bytes to stdout before resuming. The byte console at 0x10000000 and the byte exit register at 0x10000001 also remain available to EL1.

## Linux executables

At catalog construction, the Swift runner accepts little-endian ELF64 AArch64 ET_EXEC images, validates the program header bounds, copies PT_LOAD file bytes to their guest offsets, and zeros the balance of each segment. Every load segment must fit at 0x40008000–0x4000CFFF and the aligned entry must lie in the file-backed part of an executable segment. PT_INTERP and PT_DYNAMIC are unsupported. Nano's existing page permissions apply to the whole image. Each launch copies the normalized image, starts at the recorded entry with an aligned stack containing zero argc, empty argv/envp, and AT_NULL. This minimal startup state is intended for freestanding Linux programs.

For Linux processes, SVC #0 submits the syscall number from w8 and arguments from x0–x5. EL1 saves the caller's context with a unique pending request ID and schedules the next runnable context. The Swift runner snapshots the request and sends it over a private Unix stream socket to a Python worker process. Each request begins with a little-endian u32 payload length (u32::MAX for a bad address), then the nine scratch-page u64 words and any copied bytes. Each reply is a little-endian u64 request ID and i64 result. Python handles requests on worker threads and implements getpid (172) using the guest PID. Linux write (64) accepts descriptors 1 and 2 and copies at most 4024 validated guest bytes per call, so a large write can return a short count. Unsupported calls return -38. Each call logs its PID, request ID, number, arguments, and result to stderr.

EL1 submits via a 32-bit store to 0x10000014. The scratch page at 0x4000F000 contains nine u64 words (request ID, PID, syscall number, and six arguments) followed by copied input bytes. The store value is the copied byte count or u32::MAX for an invalid buffer. On timer ticks with outstanding requests, a store to 0x10000018 retrieves a completion (u64 request ID and signed 64-bit result, zero ID if none). The kernel matches the request ID to its saved context, writes x0, and enqueues the caller. For exit (93) and exit_group (94) the completion retires the process using the saved exit argument. Ordinary messages continue to queue in the process inbox independently.
