# Scheduler workload results

On six vCPUs the large install, build and test used about **one less
host CPU-second** and 24 MiB less peak runner memory. It finished 96 ms
sooner. The smaller project finished in much the same time. A repeated
edit saved about 16 ms. One-vCPU guests lost ground on edits and short
TCP exchanges. A [follow-up on one vCPU](#does-one-vcpu-need-a-different-kernel)
recovered most of that loss by checking whether another CPU is idle.

The main comparison is between `d63a8e6` and the [scheduler checkpoint](scheduler-experiments.md)
on 2026-12-21. It includes the candidate's memory, timer and accounting changes.
The kernel adopted in this comparison is **build S** in the [follow-up](#does-one-vcpu-need-a-different-kernel).
It adds the idle-CPU reply rule to the checkpoint measured in the main tables.
These measurements predate [live CPU limits and shorter service turns](elastic-scheduling.md).
The main runs use the same updated macOS runner, Linux supervisor and VFS for
both kernels. A second series uses each build's own runner. All 460 main
runs and 84 cross-checks passed, including 76 warmup runs. These counts
exclude the separate profiling and policy experiments below.

## From a new workspace to a passing test

Each pair starts from two fresh APFS clones of the same NanoFS image. Host
wall time starts before cloning and ends when the host receives the verified
answer. Each job starts a VM, installs from the frozen offline pnpm store,
edits one of 128 generated TypeScript modules, compiles and runs the program.
The [job](../bench/mac/job.cjs) must return 8449. Both builds used hard links,
including with pnpm's automatic import selection.

Values are medians. Each arrow goes from the reference to the checkpoint. The percentage
is the median change within pairs, so it can differ from the ratio of the
displayed medians. Negative means less time. CPU sums user and system time
over the runner's lifetime, through VM exit. Peak is the runner's macOS
memory footprint. It excludes other processes and the logical size of
the disk image.

| Project | vCPUs | Pairs | Wall (ms) | Paired change | CPU (s) | Peak (MiB) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 70 packages | 1 | 10 | 1,723 → 1,730 | +0.5% | 1.545 → 1.549 | 301 → 290 |
| 70 packages | 4 | 10 | 1,405 → 1,382 | −1.7% | 1.932 → 1.881 | 327 → 277 |
| 70 packages | 6 | 10 | 1,416 → 1,423 | −0.1% | 2.131 → 2.095 | 323 → 304 |
| 1,237 packages | 1 | 5 | 4,287 → 4,281 | −1.5% | 3.473 → 3.412 | 391 → 358 |
| 1,237 packages | 4 | 5 | 3,740 → 3,633 | −3.3% | 5.576 → 4.815 | 431 → 401 |
| 1,237 packages | 6 | 5 | 3,799 → 3,703 | −2.3% | 6.224 → 5.251 | 466 → 443 |

All 45 automatic-install pairs used less peak memory on the candidate.
For the larger project at six vCPUs, each pair saved 15.1–16.2% of host
CPU and 1.6–3.7% of wall time. Median install time fell from 2,880 to
2,781 ms. There is little evidence for a change in clean completion time
on the small project. Four vCPUs gave the lowest median clean times on
both projects. A single vCPU used the least CPU time.

## Repeated work

Each private session installs once, compiles once, then alternates an edit
and its inverse 12 times. Git must report the expected changed paths and
128 search hits. After incremental compilation, the result must alternate
between 8449 and 8128. Discard the first two edits, take the median of
the next ten, then compare three independent pairs of sessions per size.
CPU and peak include setup and all 12 edits.

| vCPUs | Edit (ms) | Paired changes, range | Compile (ms) | Session CPU (s) | Peak (MiB) |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 571 → 615 | +6.1 to +8.5% | 513 → 561 | 8.37 → 8.89 | 331 → 281 |
| 4 | 417 → 398 | −5.0 to −3.9% | 347 → 338 | 10.64 → 10.16 | 324 → 277 |
| 6 | 412 → 396 | −4.5 to −3.1% | 344 → 335 | 10.90 → 10.52 | 343 → 306 |

Git status and search took less time at all three sizes. On one vCPU the
compiler alone took about 48 ms longer. Both kernels printed intermittent
`pthread_getschedparam failed: 1` warnings. The one-vCPU candidate printed
more of them. The timings include that cost.

## Compute, storage and TCP

Ten pairs each, two warmups per kernel. Guest elapsed milliseconds from
[load.c](../bench/mac/load.c) and [fsbench.c](../bench/fs/fsbench.c).
The interval is the second-smallest through second-largest paired percentage
change. Percentiles are medians of per-run percentiles.

| Stage | vCPUs | Current (ms) | Candidate (ms) | Paired change | Interval |
| --- | ---: | ---: | ---: | ---: | ---: |
| Render, one thread per vCPU | 1 | 820.6 | 818.5 | −0.2% | −0.4 to +1.6% |
| Render | 4 | 213.7 | 214.0 | 0.0% | −1.8 to +0.5% |
| Render | 6 | 146.9 | 146.6 | +0.5% | −5.2 to +1.1% |
| Write 512 MiB | 1 | 98.0 | 96.9 | −1.2% | −3.4 to +3.7% |
| Read and verify 512 MiB | 1 | 200.7 | 199.9 | −0.3% | −0.7 to +0.9% |
| 4,096 mixed saves | 1 | 49.60 | 44.15 | −11.2% | −12.1 to −10.0% |
| 4,096 small writes | 1 | 26.93 | 24.62 | −7.9% | −10.1 to −5.2% |
| 4,096 small reads | 1 | 22.95 | 18.00 | −21.7% | −23.4 to −18.6% |
| Filesystem suite total | 1 | 220.3 | 200.6 | −8.9% | −14.3 to −8.2% |
| TCP 256 MiB | 1 | 156.1 | 154.4 | −1.0% | −1.8 to −0.6% |
| TCP 256 MiB | 4 | 166.3 | 160.2 | −3.5% | −5.9 to −1.5% |
| TCP 256 MiB | 6 | 165.7 | 161.6 | −2.2% | −4.1 to −0.1% |
| TCP 10,000 echoes | 1 | 73.59 | 88.34 | +20.6% | +19.6 to +22.7% |
| TCP 10,000 echoes | 4 | 126.32 | 112.83 | −10.9% | −13.1 to −8.1% |
| TCP 10,000 echoes | 6 | 125.25 | 111.29 | −10.7% | −12.4 to −8.7% |

The render checksum matched 194567086931085 throughout. The six-worker
build only extends the accepted worker count and two arrays. Storage is
buffered, with warm reads and no flush barrier. The small-file read pass
improved in all ten pairs, including a p99 change from 9.17 to 6.92 µs.
The bulk tests say little about physical disk speed or durability.

Both TCP phases always use **two** threads. The median 64-byte echo went
from 6.71 to 8.35 µs on one vCPU and 10.56 to 9.25 µs on six. At six, p99
went from 30.65 to 27.94 µs with a paired interval spanning zero. One
vCPU still gave the quickest absolute round trips on both kernels.

### File creation, reset and overwrite

The one-vCPU hard-link control on the small fixture took 1,718 → 1,744 ms
in three pairs. The automatic path also produced a link count of two.
This control shows no reason to change the import strategy.

Ten pairs per method used the [checkpoint procedure](../bench/mac/checkpoint.py)
on populated clones of the large fixture. Rollback took 5.49 → 5.46 ms,
and replacing the image with a fresh clone took 4.70 → 4.79 ms. Both
operations run on the host. The verified VM rerun after rollback took
69.15 → 61.50 ms. After recloning it took 79.13 → 71.24 ms. Every rerun
recreated the directories exclusively and verified the bytes.

In the [overwrite test](../bench/mac/overwrite.c), the first dense 64 MiB
pass took 19.83 → 18.69 ms on a plain image, 20.48 → 19.11 ms on a clone
and 20.05 → 18.51 ms after a checkpoint. The first sparse pass after a
checkpoint took 2.42 → 2.11 ms. The sparse differences on plain and cloned
images were less consistent. The tests verify each pass and the original
data after rollback or dropping a clone.

### Timer and synchronization costs

Three pairs from [sleepbench.c](../bench/syscalls/sleepbench.c). The
20 µs sleep runs next to a busy thread. The futex case passes a token
between two threads. The condition-variable case has three participants.

| vCPUs | Sleep (µs) | Futex round trip (µs) | Condition pass (µs) | Whole run CPU (s) |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 24.8 → 26.4 | 1.8 → 2.0 | 3.6 → 3.3 | 10.94 → 10.94 |
| 6 | 38.2 → 37.9 | 6.4 → 1.3 | 7.0 → 5.1 | 15.74 → 14.08 |

The six-vCPU futex improvement held in all three runs. One-vCPU wakeups
and futex round trips got slightly slower in all three. The suite runs for
a fixed duration, so the amount of work differs between kernels.

## Live workspaces and saves

Both normal builds passed `tests/nanofs-shared` and `tests/nanofs-host`.
Each test checks the final counter after 100 updates and verifies file
notifications. With an NFS mount on the Mac and the same shared NanoFS
image inside the VM, the incremental edit took 582 → 623 ms at one vCPU,
432 → 410 ms at four and 428 → 408 ms at six. Each of three paired
sessions per size agreed on the direction. The Mac checked the final edit.

The [save test](../bench/mac/save.c) completed **8,000 of 8,000**
round trips. Each kernel ran four sessions of 250 saves per row, one
vCPU per VM. The writer creates or overwrites a 1 KiB payload. The reader
uses inotify inside a VM and replies after verifying the bytes. Times include
the save and the acknowledgement. These are medians of per-session
percentiles in milliseconds.

| Writer → reader | Change | p50 | p95 |
| --- | --- | ---: | ---: |
| Mac → VM | In place | 2.64 → 2.81 | 3.58 → 3.57 |
| Mac → VM | Rename | 3.97 → 3.88 | 8.66 → 8.51 |
| VM → VM | In place | 0.21 → 0.26 | 0.93 → 1.26 |
| VM → VM | Rename | 0.28 → 0.40 | 1.39 → 1.76 |

The Mac in-place p50 rose in all four pairs. VM-to-VM times varied
widely. For example the rename p50 changed by −6% to +106% across
the four pairs. Treat the apparent slowdown there as uncertain.

The optional [HTTP probe](../bench/mac/http.rs) used the existing
Borderguard provider and a localhost-only registry stand-in. Ten pairs
on one vCPU measured 173 → 172 ms for a verified 256 MiB download and
299 → 293 ms for 1,000 serial 1 KiB responses. Both paired intervals
include zero. The provider reported success throughout and the stand-in
reported no unexpected traffic.

## Cross-check with each build's own runner

In a second series each source tree ran its own `./boot`. Both printed
`hello from child` and `child exited with 42` and returned 0. The two builds
produced byte-identical Linux and VFS servers. The older runner uses
one discard per page and the new one combines adjacent ranges. Both
the runner and the kernel can affect these results.

| Workload | vCPUs | Pairs | Time (ms) | Paired change | Host CPU (s) | Peak (MiB) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Small clean job | 6 | 10 | 1,456 → 1,420 | −2.8% | 2.207 → 2.089 | 323 → 305 |
| Large clean job | 6 | 5 | 3,859 → 3,676 | −4.3% | 6.388 → 5.219 | 467 → 448 |
| Private edit | 6 | 3 | 424 → 399 | −5.8% | 11.49 → 10.54 | 342 → 304 |
| Private edit | 1 | 3 | 589 → 612 | +3.3% | 8.71 → 8.84 | 331 → 282 |

The large job saved 15.5–19.9% of host CPU and 2.3–6.2% of wall time
in this series. The small job finished sooner in nine of ten pairs.
The private edit results again went in opposite directions on one and
six vCPUs. Run-to-run conditions and build paths also differ between
the two series. Subtracting the two series would not isolate runner cost.

## What the profiles show

Three separate six-vCPU pairs of the large job with nanostat counters
showed less time waiting for scheduler locks, 236 → 130 ms summed over
the CPUs. That was 0.90% → 0.57% of available vCPU time. VM exits to
signal idle CPUs fell from 138,290 to 55,641. Total interrupts fell from
138,785 to 90,377 even as timer expirations rose from 575 to 34,569.
The timer tradeoff is real. A lock wait can include a sleeping core, and
neither these counters nor host CPU time directly measure energy.

### Why one vCPU regressed

The candidate clears the client's `busy` flag after every direct server
reply. That gives the returning client another chance to run ahead of
an already woken peer. A client can issue another read before its peer
has produced the reply it needs. In three profiled runs of 50,000 TCP
echoes, both kernels did 100,203 reads and 100,202 writes. Median server
lock acquisitions rose from 451,712 to 501,177 despite no lock contention
on one CPU. The VFS account grew from 310 to 387 ms.

To isolate the cause, leave the previous `busy` flag alone, try a fixed
10 ms turn instead of 1–2 ms, then try both. The control was byte-identical
to the candidate from `./boot`. These are separate instrumented comparisons,
four runs per TCP case and three sessions per loop. The echo probe skips
rendering and storage, warms TCP with a single 128 KiB transfer and 100
exchanges, then verifies 50,000 echoes.

| Reply rule and turn | Echoes, 1 vCPU (ms) | Echoes, 6 vCPUs (ms) | Edit, 1 vCPU (ms) | Warnings per edit session |
| --- | ---: | ---: | ---: | ---: |
| Candidate | 446 | 577 | 620 | 229 |
| Keep previous flag | 355 | 518 | 583 | 52 |
| Fixed 10 ms | 445 | 569 | 603 | 80 |
| Both | 357 | 554 | 581 | 15 |

**Removing the preference everywhere is expensive.** Five more unprofiled
echo pairs confirmed the improvement. But in three six-client tests,
`getpid` fell from 1.56M to 373k calls/s. Wake exits rose from 1,088 to
184,258 and host CPU from 1.35 to 3.19 seconds for the same 1.11-second
measurement window plus setup and shutdown. In three further six-vCPU
large installs, host CPU rose 13% within pairs. Preserving the flag helps
two peers take turns but loses the quick return to an already busy server.

**Only favor replies when the server has more work?** The existing
`handoff` flag identifies those replies. Gating the client preference on
that flag cut one-vCPU echo time from 443 to 354 ms and kept six-client
throughput at 1.56M/s. Isolated TCP used five unprofiled pairs per size.
In three profiled pairs the one-vCPU private edit improved from 616 to
578 ms, but on six vCPUs the same edit slowed from 400 to 416 ms. Changes
in the large job ranged from −6.9% to +21.0%. This rule misses a different
reason to continue the client. A newly runnable peer can often use an
otherwise idle CPU.

## Does one vCPU need a different kernel?

We can use the **same rule** on every CPU count. When a client gets a
direct reply, clear its `busy` flag only if another CPU is idle. Otherwise
leave the flag alone and let the usual scheduler choose between that client
and any peer just woken. The existing idle mask answers the question. On
one vCPU it is empty while the client is running. A fully occupied larger
guest can make the same decision.

All three builds used the same runner, userspace and accounting.
The [per-block data](../bench/mac/results/scheduler-capacity.csv)
uses C for the checkpoint, S for the idle-mask rule, and U for the one-vCPU
control. All three used `./boot` and returned the expected child status.
The specialized build checked the CPU count at boot, used one CPU record,
fixed its CPU ID at zero and removed inter-CPU locks, remote visits,
rescheduling interrupts between CPUs and secondary startup. It kept local
queues, time slicing, timers and metrics. A two-vCPU launch was rejected.

At **six vCPUs**, comparing C → S, the private edit went from 398 to
396 ms and the large clean job from 3,742 to 3,698 ms in three pairs each.
The small job took 1,408 → 1,412 ms in five pairs. The 50,000-echo test
took 564 → 561 ms across six pairs. In three pairs of `getpid` runs, six
clients managed 1.56M → 1.53M calls/s and 252 clients 1.49M → 1.48M/s.
The least-served client completed over 99% of the busiest client's calls
at the median in both cases. These are small samples. They rule out the
large loss seen when we never favor a returning client in this test.

For **one vCPU**, the full comparison separates the policy change (C → S)
from the cost of carrying multi-CPU support under that very same policy
(S → U). A block is one run of every build. Throughput in the first two
rows is millions of operations per second, higher is better. Other rows
are elapsed milliseconds unless marked CPU.

| Workload | Blocks | Checkpoint C | Idle mask S | One CPU only U |
| --- | ---: | ---: | ---: | ---: |
| Six clients calling getpid (M/s) | 3 | 2.13 | 2.13 | 2.27 |
| 252 yielders (M/s) | 3 | 7.06 | 7.02 | 7.55 |
| 307,200 SIMD-checked yields (CPU ms) | 6 | 79.0 | 78.8 | 76.9 |
| 50,000 TCP echoes | 9 | 443.51 | 355.62 | 338.93 |
| 4,096 small writes | 9 | 24.76 | 24.63 | 24.04 |
| 4,096 small reads | 9 | 18.19 | 18.22 | 17.34 |
| Filesystem suite | 9 | 204.0 | 202.9 | 193.4 |
| Small clean job | 6 | 1,739 | 1,737 | 1,727 |
| Large clean job | 3 | 4,277 | 4,298 | 4,151 |
| Private edit | 3 | 608 | 578 | 579 |
| Live edit | 3 | 626 | 591 | 590 |

The policy change alone saved about 30 ms on a private edit and 35 ms on a
live edit. Specializing the kernel added little on either. Removing SMP
did help short operations. Throughput rose about 7% on both the syscall
and yield loops, and the filesystem suite ran about 4.5% faster.

The large clean job showed the biggest end-to-end benefit. A separate
five-pair repeat of S and U took 4,273 → 4,187 ms. The one-vCPU build
saved 0.6–5.0% of wall time across pairs, with a median of 1.7%. Its
host CPU use fell 1.9% at the median. Peak memory varied. Two pairs
saved about 20 MiB each and the other three were within 1%. The median
paired change in footprint was less than 0.1%.

The normal S and U images were 64,552 and 56,000 bytes. Both span four
16 KiB pages. The zero-initialized data section fell from 19,656 to
13,152 bytes. That section spans two pages versus one at the same
address. I verified the section layout by reproducing both flat images
byte for byte from the ELF builds. Both keep the same reserved address
map. Reserved stack space does not imply resident memory for idle CPUs.

**We kept one kernel with the idle-mask rule.** The largest
one-vCPU regression came from favoring the returning client. The same
rule lets a fully occupied larger guest give a woken peer a turn.
The specialized machine layer helped very short operations. Revisit it
if a deployment spends much of its time there. A second scheduler would
add another implementation of wakeups, timing and accounting to validate.

## Reproduction and limits

- **Machine.** Apple M1 Pro, eight performance and two efficiency cores,
  32 GiB, macOS 27.2.1 (26B131). The Mac ran on battery with Low Power
  Mode off. System checks showed no swap use or thermal warnings. The
  [benchmark plan](../bench/PLAN.md) calls for AC power. Repeat close
  comparisons on AC before treating small differences as stable.
- **Builds.** Rust 1.98.1 and Zig 0.17.0 via mise, platform Swift 6.4.4.
  Node 24.7.0, pnpm 10.15.1, Git 2.47.3 and Debian 13 arm64. The project
  fixtures used the [small](../bench/mac/pnpm-lock.yaml) and
  [large](../bench/mac/large/pnpm-lock.yaml) lockfiles, with lifecycle
  scripts disabled. The base was a pre-existing 16 GiB logical agent
  image, extended on an APFS clone with the pinned runtime, store, project
  and guest service. The original Mac replay exports a fresh Docker image
  into a smaller filesystem. Compare within this study. Other runtimes
  were outside this kernel comparison.
- **Sampling.** Run one workload at a time. Shuffle cases within each
  block and alternate which kernel goes first, starting in a seeded
  random order. Rotate the three one-vCPU builds through all positions.
  For clean jobs discard two warmups on the small project, one on
  the large and hard-link controls. Fresh VM launches can reuse the host
  file cache. A failed check, timeout or nonzero exit counts as a failure.
- **Data.** [Paired measurements](../bench/mac/results/scheduler.csv) give
  medians, percentage changes, launch order (A reference, B checkpoint)
  and individual samples in block order, excluding warmups. For ten pairs
  the interval from the second through ninth ordered changes has 97.85%
  coverage for a continuous median under independent sampling. Shorter
  series show the observed range. These intervals describe one host.
  Timing runs had periodic reporting and nanostat dumps disabled. The
  separate three-build CSV includes the five-pair large-job follow-up.
- **Checks.** All 956 recorded trials passed, including 124 warmups.
  Each record is a workload run, possibly involving multiple VMs or
  several edits. The extra policy and one-vCPU builds passed
  `./boot` and `tests/metrics`. The general build with the idle-mask rule
  passed `tests/processes`. The single-CPU diagnostic deliberately rejects
  the multi-CPU launches required by that suite.
- **Replay.** The [follow-up measurements](../bench/mac/results/scheduler-capacity.csv)
  label the checkpoint `control`, the adopted build `spare` and the
  single-vCPU diagnostic `uni`. The local lab archive
  `build/scheduler-lab/workloads/scheduler-workloads.zip` contains the
  drivers, hashes, patches and raw JSONL. It is outside version control.
  The [original benchmark descriptions](../bench/mac/README.md) detail the
  verification and I/O semantics.
