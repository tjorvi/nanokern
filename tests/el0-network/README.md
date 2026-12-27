# Experimental EL0 network routing

Run `./boot` and then `tests/el0-network/run` on Apple silicon. The probe exercises
the standalone guest path, descriptor reuse, blocking, inheritance, TCP and UDP.
It checks direct routing counts with a temporary diagnostic syscall (3900).
The benchmark reports ns per 64-byte echo and MiB/s for the bulk transfer.
The host test stresses the dense route map and allocator. Set `DEPTH=128`
to benchmark in a child with 128 live ancestors occupying earlier VFS rows.

The branch is for experiments only. The guest dispatcher internet test fails
with EOPNOTSUPP. The worker lacks policy, full namespace topology and canonical
process and exec provenance. On the reference and this version,
the Kubernetes node test fails at `ip link set eth0 up`. BusyBox cannot
open its AF_INET6 datagram socket under the dispatcher. Creating the
dummy link and assigning the address via netlink both succeed.

## Opting in

The default build uses a separate worker. Run `NANO_INTERNET=0 ./boot` for a
guest without it. The launcher omits the worker image under `--no-network`.
The loose runner checks for network.nano alongside its executable. The bundle
checks for the embedded network section. Both use the same kernel and VFS.

With `--scoped-network`, the wrapper uses `nano_install_indexed` (3912).
It submits an eight-byte image name, the address families to claim on
`socket`, and a mask of direct operations. Nanolin validates the mask and
reserves a fresh mailbox. A group must be single-threaded and have a free
descriptor-service slot. Selecting an image always creates a new instance.
`--ipv4-only` excludes IPv6 and `--via-vfs` leaves the direct mask empty.

A fork inherits the endpoint. The VFS rebuilds the child's map on its fork
notice and republishes surviving descriptors after exec. A lookup miss can
reach the provider via VFS. The first matching call starts an independent
EL0 process with private smoltcp state and sparse packet buffers. A
description holds the pair (service identity, opaque key). SCM_RIGHTS
and pidfd_getfd check that the recipient uses the same live service.

Each service has its own mailbox and process. Only the supervisor and VFS
have fixed mailboxes. The worker exports atomic readiness words. VFS can
sample a word and subscribe to change notifications. The final client
retires the worker once in-flight work drains. A new worker can start its
local key sequence afresh because its service identity is never recycled.

The [C provider test](provider.c) exercises the other installation form.
A regular parent opens a listener and its child installs the inherited
handle. No service image is present. It checks readiness, a retained
ticket waking on a timer, dup, fork, changing flags, final close, owner
death and a self-referential iovec that tries to expand the write window.
The [hostname test](hostname.c) exercises exact-size and bounded replies,
including copy-on-write pages, metadata, sibling scope, nested overrides,
fork, exec and the command's exit status. The suite runs both wrapper
orders and checks interrupted TCP I/O with and without SA_RESTART.

The scope probe holds 14 independent listeners on the same address and
port, checks per-worker counters, rejects cross-worker rights and tries
stale rights queued across teardown and reuse. An ordinary Linux handler
then forwards one socket creation and short-circuits the next one.

The native service test replies to two clients in reverse order. The
standalone Linux test stacks five handlers across fork and exec, forwards
a real syscall through every handler, rejects duplicate replies, and kills
a service with a delivered request. Both run with networking disabled.
The zero build also checks EAFNOSUPPORT and working Unix sockets.

## Public service measurements

Apple silicon, Rust 1.98.1. The reference is a clean build of
`37a172db`, which already runs smoltcp in a separate EL0 process with a
private server API. The new worker uses the public service ABI. Both ran
the same compiled probe with VM-wide networking and depth zero. Each row
is the median of six runs per version, alternating order, after one warmup
pair. Each 64-byte echo measures four syscalls, with 1,000 warmup echoes
and 10,000 timed echoes. Bulk moves and checks 128 MiB in 32 KiB chunks.

| vCPUs | Setup | TCP read/write µs | TCP send/recv µs | Unix read/write µs | TCP bulk MiB/s |
|---:|---|---:|---:|---:|---:|
| 1 | Fresh, reference | 4.47 | 4.19 | 3.49 | 1615 |
| 1 | Fresh, public | 4.32 | 4.20 | 3.52 | 1610 |
| 4 | Fresh, reference | 4.61 | 4.40 | 3.60 | 1570.5 |
| 4 | Fresh, public | 4.43 | 4.23 | 3.56 | 1617 |
| 1 | After poll, reference | 6.87 | 6.63 | 3.42 | 1543.5 |
| 1 | After poll, public | 4.35 | 4.17 | 3.47 | 1641.5 |
| 4 | After poll, reference | 6.91 | 6.69 | 3.44 | 1309.5 |
| 4 | After poll, public | 4.44 | 4.25 | 3.50 | 1639 |

The second setup adds one zero-timeout poll of the accepted socket before
timing. The reference kept publishing readiness changes after that call.
The new version samples a status word and subscribes only for a potentially
blocking wait. While any poll, select or epoll wait is pending, the VFS
conservatively keeps active subscriptions. A later update can release
them. The status lookup currently searches live service owners.

One public one-vCPU run after poll took 9.78 µs for TCP read/write. It is
included in the median. These are loopback microbenchmarks with visible
host scheduling noise. Small differences on fresh sockets are inconclusive.
The runner prints the two VM-wide cases separately. To repeat a single
case, run the probe with `bench verify 0` or `bench verify 0 observed`.

In a separate one-vCPU profile, an initial implementation that brokered
every buffer transfer cost about 9.5 µs per TCP read/write echo. Plain
register bounds declared by EL0 and combined reply/receive removed these
intermediate trips. After the nonblocking poll, VFS `serve.other` fell
from 96,199 calls with a permanent subscription to 6 with a sample. All
96,192 data calls reached the worker directly in both profiled cases.

| Image | Reference bytes | Public bytes | Change in loadable bytes |
|---|---:|---:|---:|
| EL1 kernel.bin | 91,120 | 94,448 | +3,328 |
| EL0 linux.bin | 622,744 | 639,840 | +3,368 |
| EL0 files.nano | 523,760 | 540,272 | +1,544 |
| EL0 network.nano | 670,416 | 669,976 | −3,312 |

For the ELF images the last column counts file-backed PT_LOAD bytes,
excluding file layout padding and zero-fill. The supervisor reserves a
separate 1,138,688-byte zero-fill segment for the 1,024 indirect buffer
snapshots, backed only on first access. Each worker has 8 KiB of private
status words. The previous shared 32 KiB-per-worker slice is gone.
The optional `withhostname` guest binary is 19,584 bytes.

## Lazy dense routes

One map per group covers all selected fd calls. A zero entry falls through. EL1
passes an opaque 64-bit key in x10 and a separate tag in x11.
The VFS also supplies that value on fallback. The worker still checks the
socket incarnation. This does not pin the socket through a blocked call.

The map has 1024 entries. First insertion allocates an 8 KiB array. A failed
allocation leaves the normal VFS path available. A group retains its array
after last close and across exec until the binding drops. Lookup takes two
loads. Last drop scans the free halves list. Worker metadata stays private.
A publisher that needs a descriptor's status reads one exported word.

Host allocator test with 1024 bindings and no fragmentation, including slab
metadata and excluding task records, gave these totals.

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
   deterministic close races alongside the readiness and signal tests. Stress notification
   saturation with on-demand worker queues and 4096-entry boot rings.
3. Restore dispatcher policy, namespace isolation and process ancestry across
   exec and descriptor transfer. Verify ICMP, compound calls and proc visibility.
4. Slim down worker state, measure resident memory and recheck Unix sockets.
   Run the full default and Kubernetes suites before enabling this by default.
