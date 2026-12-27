# Experimental EL0 network routing

Run `./boot` and then `tests/el0-network/run` on Apple silicon. The probe exercises
the standalone guest path, descriptor reuse, blocking, inheritance, TCP and UDP.
It checks direct routing counts with a temporary diagnostic syscall (3900).
The benchmark reports ns per 64-byte echo and MiB/s for the bulk transfer.
The host test stresses the actual membership bitmap and allocator.

The branch is for experiments only. The guest dispatcher internet test fails
with EOPNOTSUPP. The worker lacks policy, full namespace topology and canonical
process and exec provenance. The build always creates both images. Use the
original implementation where those guarantees are needed.

## Kernel size

Apple silicon build with rustc 1.98.1, opt-level=s, one codegen unit.
Intermediate kernels are compile-only controls. Deltas depend on ordering,
inlining and layout. Each stage includes the preceding stage.

| Stage | kernel.bin bytes | Added |
|---|---:|---:|
| Original implementation | 80464 | |
| Third mailbox, personality, tagged forwarding and cross-service notices | 80968 | 504 |
| Per-process bindings, allocation, fork, thread sharing, exec and cleanup | 83160 | 2192 |
| Membership route variant, publication syscall and three rules | 85144 | 1984 |

For the lifecycle control remove the Member variant, match arm, three Member
registrations and SET_MEMBER handler. For the mailbox control also remove
the lifecycle fields and set ownership changes, retaining the endpoint,
personality and accounting edits. The linker maps from the two full builds
account for 3124 bytes of text, 1136 of read-only data, 328 of unwind tables,
88 of initialized data and 4 of alignment. BSS grew by 8 bytes outside the
binary. The image crosses the fifth 16 KiB executable page boundary.

## Before merging

1. Restore the unsplit default, internet-off build and packaging. Gate the
   experiment and its diagnostic syscall. Exercise each mode in CI.
2. Pin socket identity across queued and blocked operations. Define ordering
   for last close, descriptor reuse, generation wrap, fork and exec. Add
   deterministic races, readiness and signal restart tests. Stress notification
   saturation because the third endpoint reduces each ring from 4096 to 2560.
3. Restore dispatcher policy, namespace isolation and process ancestry across
   exec and descriptor transfer. Verify ICMP, compound calls and proc visibility.
4. Slim down worker state, measure resident memory and recheck Unix sockets.
   Run the full default and Kubernetes suites before enabling this by default.
