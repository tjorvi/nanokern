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

Apps are flat binaries linked at 0x40008000 with the entry at byte zero. Launch copies the named image into a fresh zeroed 24 KiB region, sets SP_EL0 to 0x4000E000, clears general registers, and enters EL0. The first 20 KiB allow reads, writes, and instruction fetches. Each live process also has one kernel-only bookkeeping page. Available RAM bounds both the catalog and the depth of nested launches.

Only one process runs at a time. On launch the kernel saves the parent’s general registers, user stack pointer, return PC, and processor state. It switches six user page mappings to the child's physical pages and invalidates stale translations. A parent can reuse the same virtual addresses after the child exits. The kernel restores its mappings and registers, writes the result in x0, and resumes at the instruction following the launch. Child storage is reclaimed on return. EL0 cannot access the kernel, physical aliases, catalog, other processes' backing memory, or console MMIO.

| Instruction | Arguments | Result |
| --- | --- | --- |
| `svc #0` | x0 = byte address, x1 = length | Logs a range within the current process. Returns 0 on success or 1 on invalid range. |
| `svc #1` | x0 = exit status | Ends this process. Its caller receives the low eight bits. The initial process's status becomes the VM exit status. |
| `svc #2` | x0 = name address, x1 = byte length | Runs the named app synchronously. Returns its exit status (0–255), 256 for an unhandled child exception, or usize::MAX for an invalid name range, unknown name, or insufficient process storage. |

An unsupported syscall also terminates the calling process as a fault. An unhandled initial-process fault ends the VM with status 1. Names are matched byte for byte.

## Host console

The kernel copies bytes to the console buffer, orders the writes, then stores a 32-bit byte count (0–4096) at 0x10000004. The runner writes that many bytes to stdout before resuming. The byte console at 0x10000000 and the byte exit register at 0x10000001 also remain available to EL1.
