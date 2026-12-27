# Experimental EL0 network routing

Run `./boot` and then `tests/el0-network/run` on Apple silicon. The probe exercises
the standalone guest path, descriptor reuse, blocking, inheritance, TCP and UDP.
It checks direct routing counts with a temporary diagnostic syscall (3900).
The benchmark reports ns per 64-byte echo and MiB/s for the bulk transfer.
The host test stresses the dense route map and allocator. Set `DEPTH=128`
to benchmark in a child with 128 live ancestors occupying earlier VFS rows.

The branch is for experiments only. The guest dispatcher internet test fails
with EOPNOTSUPP. The worker lacks policy, full namespace topology and canonical
process and exec provenance.

## Opting in

The default build uses a separate worker. Run `NANO_INTERNET=0 ./boot` for a
guest without it. The launcher omits the worker image under `--no-network`.
The loose runner checks for network.nano alongside its executable. The bundle
checks for the embedded network section. Both use the same kernel and VFS.

With `--scoped-network`, the wrapper submits the direct syscall mask and
address families to the EL0 supervisor through guest syscall 3902. The
supervisor validates the selectors, then attaches a fresh mailbox to the
calling group. The caller must be single-threaded and have no previous
binding. It cannot name a target worker or another group. Only the bundled
worker image is supported. The wrapper execs the requested program.
`--ipv4-only` excludes IPv6 and `--via-vfs` leaves the direct fd mask empty.

A fork inherits the endpoint. The VFS rebuilds the child's descriptor map
and republishes surviving descriptors after exec. The first matching call
starts a private worker with its own address space, smoltcp state and sparse
packet buffers. VFS maps one metadata slice per worker. Socket descriptions
identify the slice and retain the original key for last close. A queued
SCM_RIGHTS transfer or pidfd_getfd can import a socket only into a group
using that same initialized worker with the same live key.

Each worker has a dynamically allocated mailbox and a regular process ID.
Only the supervisor and VFS have fixed mailboxes. Worker notice pages are
allocated on demand. The VFS uses a separate metadata window large enough
for all possible guest groups. Each description retains both its worker
window and the local socket index. Last client exit retires the worker once
its in-flight work drains. Reuse clears the metadata and continues the key
sequence. VM-wide mode uses one inherited worker.

The scope probe holds 14 independent listeners on the same address and
port, checks per-worker counters, rejects cross-worker rights and tries
stale rights queued across teardown and reuse. An ordinary Linux handler
then forwards one socket creation and short-circuits the next one.

The native service test replies to two clients in reverse order. The
standalone Linux test stacks five handlers across fork and exec, forwards
a real syscall through every handler, rejects duplicate replies, and kills
a service with a delivered request. Both run with networking disabled.
The zero build also checks EAFNOSUPPORT and working Unix sockets.

## Lazy dense routes

One map per group covers all selected fd calls. A zero entry falls through. EL1
passes an opaque 64-bit value in x15, separately from the continuation tag.
The VFS also supplies that value on fallback. The worker still checks the
socket incarnation. This does not pin the socket through a blocked call.

The map has 1024 entries. First insertion allocates an 8 KiB array. A failed
allocation leaves the normal VFS path available. A group retains its array
after last close and across exec until the binding drops. Lookup takes two
loads. Last drop scans the free halves list. The worker no longer searches
the shared 8 MiB table. Each metadata slice covers two 16 KiB pages.

Host allocator test with 1024 bindings and no fragmentation, including slab
metadata, excluding task records and the shared window:

| Maps populated | EL1 KiB |
|---:|---:|
| 0 | 32 |
| 1 or 2 | 48 |
| 10 | 112 |
| 100 | 832 |
| 1024 | 8224 |

The bitmap allocator used 144 KiB for 1024 bindings. Dense routing adds an
8-byte payload field per task. Reserved space and resident memory differ.
The dense kernel before opt-in was 85032 bytes, 112 bytes smaller than the bitmap build. With process-scoped activation both builds measured 85576 bytes.

Single-vCPU 64-byte echo in ns, medians of six alternating pairs after
one warmup pair. Only the leaf process does timed I/O.

| Ancestors | Bitmap read/write | Dense read/write | Bitmap send/recv | Dense send/recv |
|---:|---:|---:|---:|---:|
| 0 | 4450 | 4425 | 4228.5 | 4268.5 |
| 32 | 4643 | 4448 | 4474.5 | 4230 |
| 128 | 5222 | 4464 | 5026 | 4263.5 |

The improvement includes replacing a linear EL0 scan. This comparison does
not establish a speed advantage over an indexed EL0 table or a sparse map.

## Historical bitmap kernel size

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

1. Gate the diagnostic syscall and exercise both build modes in CI.
2. Pin socket identity across queued and blocked operations. Define ordering
   for last close, descriptor reuse, generation wrap, fork and exec. Add
   deterministic races, readiness and signal restart tests. Stress notification
   saturation with on-demand worker queues and 4096-entry boot rings.
3. Restore dispatcher policy, namespace isolation and process ancestry across
   exec and descriptor transfer. Verify ICMP, compound calls and proc visibility.
4. Slim down worker state, measure resident memory and recheck Unix sockets.
   Run the full default and Kubernetes suites before enabling this by default.
