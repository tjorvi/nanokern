# Scheduler experiment log

Started 2026-12-21 on an Apple M1 Pro, 32 GiB, macOS 27.2.1. The reference kernel
is `d63a8e6`. The trials used isolated builds. “Keep” in a trial means
carry the idea into the next prototype.

**The scheduler adopted in this series combines the checkpoint in 44
with the idle-CPU reply rule in 47.** The same scheduler serves one and
many vCPUs. The [later CPU sharing work](elastic-scheduling.md) builds
on this design.
The [workload report](scheduler-workloads.md#does-one-vcpu-need-a-different-kernel)
calls this build S. Build the runner and kernel together with `./boot`
so the runner understands the kernel's clear-and-discard request.

**What matters** is the cost of doing useful work. Check progress for the
least-served thread, the cost of finishing a fixed job, and what the machine
does when there's nothing to run. A faster yield loop can lose on all three.

## Checkpoint comparison

Medians of three fresh VMs per build and case, 60 successful runs in
`wrapcheck`. Six vCPUs unless stated. The same updated runner hosted
both kernels. The candidate includes memory and accounting changes.
The table measures the complete candidate against `d63a8e6`.
See 44 for validation and the smaller experiments below for attribution.

| Workload or cost | Reference | Checkpoint |
| --- | ---: | ---: |
| 252 yielders, 6 processes | 1.61M/s | 34.57M/s |
| Lock wait in that test | 81.50% | <0.001% |
| Least / most work in that test | 0.983 | 0.960 |
| 252 yielders, 1 process | 1.54M/s | 40.50M/s |
| 512 yielders, 1 process, 8 vCPUs | 1.37M/s | 48.03M/s |
| Lock wait with 8 vCPUs | 85.78% | 0.003% |
| 252 compute workers, 6 processes | 5.60M blocks/s | 5.72M blocks/s |
| Longest compute progress gap | 423 ms | 42 ms |
| Interrupts in that compute test | 2,475 | 9,107 |
| Compute then yield, 252 workers, 6 processes | 606k/s | 705k/s |
| Six clients calling getpid | 406k/s | 1.55M/s |
| 1 ms sleep among 125 yielders, p99 elapsed | 47.59 ms | 1.04 ms |
| 307,200 SIMD-checked yields, host CPU | 1.268 s | 0.093 s |
| Two rounds of 512 parked workers, peak runner footprint | 43.14 MiB | 28.52 MiB |
| Interrupts over a 1.2 s idle sleep | 584 | 2 |
| Kernel image, lab build | 58,488 bytes | 64,600 bytes |

The largest gains are in frequent switches. Both timed compute tests
kept the CPUs busy, and shorter turns added interrupts. The fixed job
and idle test give stronger evidence about wasted work. We have no
direct battery measurement. The shared lock still exists for services
and membership changes.

The [workload follow-up](scheduler-workloads.md) puts the switch rates in
context. With each build's own runner, a six-vCPU offline install, compile
and test of the larger project took 3.86 → 3.68 s and used 6.39 → 5.22
host CPU-seconds. Small files and multi-CPU handoffs improved. On one
vCPU the edit loop and short TCP exchanges got slower. Experiments
45–48 isolate the reply policy and the cost of multi-CPU support.

## Where to resume

The default scheduler uses a shared FIFO for starts and wakes, a FIFO per CPU
for admitted work, and one histogram per CPU for yields on SMP. It places
siblings together during admission, then takes the next thread in order.
A process can use every CPU at once. Locality means choosing another
thread with the same tables on this CPU. It never requires reserving a
CPU for a process. A thread can move on expiry or when an empty CPU
steals work. Ordinary turns target a 16 ms round with 1–2 ms per turn.
When nobody is queued the preemption timer can stop. Services, wakeups
and changes of ownership still use the shared lock.

### Next experiments, in order

1. **Share CPU fairly when some workers yield.** This is the strongest
   lead. With 6 compute threads against 54 on six CPUs, weighting each
   process by √n gave the smaller one 24.9% of the work. When the 54
   yielded after each block, the six consumed 84.3% of charged time
   (43). Decide how much service a voluntary yield should give up. Try
   carrying unused service to the next runnable sibling on the same CPU,
   with an upper bound when a different process is waiting. Test both
   directions, including one local sibling, parked threads and a process
   that switches between compute and I/O. Measure CPU share, useful work
   and the least-served sibling. Keep the CPU busy if a process cannot
   use its share. A lone thread cannot use more than one of six busy CPUs.
2. **Keep locality without delaying a competing thread.** Use 12, 60,
   252 and 510 threads in 1, 2, 4 and 6 address spaces, with and without
   a 1 ms sleeper. Count actual root changes and frame restores (35).
   Try preserving adjacent siblings across ordinary queue moves without
   giving them extra turns. A gain has to survive the sparse case, keep
   the least-served worker progressing and avoid the 195 ms gap in 35.
   Recheck after staggered arrivals and after half a group exits.
3. **Spend less energy on server handoffs.** Start with the idle-mask
   rule in 47. Check how long a newly woken peer waits when the last
   idle CPU is taken. Measure fixed jobs that alternate short and long
   client bursts, plus an idle VM. Compare the
   5 µs grace with waking only when the server has a second outstanding
   client. Record host CPU per completed job, interrupts, idle returns,
   lock wait and p99 response time together (28, 41). Use an energy
   measurement on a quiet host before drawing conclusions about battery
   life. WFE time alone cannot measure active spinning.

### Further checks

- **Check lifetime and progress under stress.** Combine an untimed runner,
  a remote wake, filter changes, signals, group exit and nonleader exec.
  Check each thread is owned once, clocks never regress, SIMD state
  survives, and a runnable thread cannot remain behind an untimed CPU.
  Recheck trapped WFI on a host that takes those exits (24, 32, 39–40).
- **Measure realistic memory pressure.** Mix long-lived threads with short
  bursts, inspect sparsely occupied record pages and compare peak and
  steady footprint after the burst. Preserve immediate host return and
  the dirty-then-zero test (16, 29). Reconsider a cache only if the extra
  host calls show up in a useful workload.
- **Repeat on a different host and real workloads.** Start with six vCPUs
  here. Use eight for contention stress. Replay a build, an IPC-heavy job
  and a sleeping service in shuffled pairs. Check elapsed time, host CPU
  and memory for the same completed work. Synthetic yield throughput
  alone is insufficient to choose a default.

**Lower priority.** I would defer randomizing individual
yields, jittering every slice, pinning a process to a preferred CPU,
adding extra passes for adjacent siblings, or revisiting a warm guest
page cache. See 25, 29–31 and 37–38 for the failures that a new attempt
would need to address.


## Decisions so far

| Keep testing | What it buys | What could still go wrong |
| --- | --- | --- |
| Per-CPU busy queues and yield histograms | Local yields need no global lock or shared histogram write | Queue imbalance, concurrent teardown and remote checks |
| Shared admission and server queues | A single order for starts, wakes and requests | Heavy IPC can still serialize |
| A timer only where needed | Almost no interrupts during an idle sleep | Wake latency and progress when a client computes after a reply |
| Five records per page, reserved inboxes | Smaller parked footprint with the same delivery guarantee | Sparse pages can stay allocated |
| Recycle guest addresses, return backing immediately | Low peak during churn with no guest cache policy | More host calls, stronger runner contract |

## How to read the results

- The first screens used eight guest CPUs unless stated. Subsequent
  comparisons focus on six, leaving headroom on the host. Process count
  is a separate variable. More than eight address spaces are stress tests.
  Each trial boots a fresh VM. Values are
  medians of successful trials, with failures called out separately. Short
  screens with one or two trials are directional. Compare within a run set,
  since the runner, guest and measurement code changed during the work.
- M/s means millions of completed operations per second across workers.
  A yield can return to its caller if there's no local peer. It need not
  cause a context switch. Min/max divides the least work by the most among
  equivalent workers. Jain's index is 1 for equal work.
- Wait is nanostat lock wait time divided by elapsed time times vCPU count.
  It includes waiting for events (WFE). A small value can hide contention on
  other shared cache lines. Idle returns count reacquisitions after WFI.
  Interrupt totals cover the whole VM run.
- Host CPU is summed user and system time for the run, including startup.
  Peak footprint is macOS `time -l` peak memory footprint of the runner in
  MiB. Neither is a measurement of joules or of guest RAM alone.
- The first harness (`local-sched`) sampled workers at a common deadline,
  so a little in-flight work could be missed. Later `workload` and `shape`
  use a futex barrier, a common 200 ms lead-in and one result per worker.
  The lock samples use an interior interval when enough snapshots exist.
  Guest work and lock windows are close but need not line up exactly.
- Run IDs below refer to local data in `build/scheduler-lab/runs/<id>/`.
  The initial prototype is in `build/local-sched/`. Both are disposable
  build directories. The workload replay uses `build/scheduler-lab/workloads/`.
  Its [paired samples](../bench/mac/results/scheduler.csv) are kept with
  the benchmarks so cleaning the build won't erase the findings.

## 2026-12-21 · Where the lock time went

**01 · Measure before changing the queue.** The reference has a shared
wake FIFO, a shared busy FIFO and a lock taken on every trap. With 256
runnable yielders, the instrumented build spent 86.08% of vCPU capacity
waiting. Picking the next thread was only 3.18% of measured lock hold
time. A switch took 30.14% of hold time. The simple global order gives
good fairness, but making the picker cheaper alone leaves serialization
intact. The uninstrumented kernel image was 58,488 bytes.
(`local-sched`, `base-8-256-1-a`, one diagnostic run.)

**02 · Local busy FIFOs with a global admission check.** Let several
CPUs rotate locally in the same address space while shared operations
exclude all local switches. The pilot did 1.74 M/s with 86% wait.
Waiting to enter locally did 3.16 M/s with 54% wait. Refining timer and
local eligibility checks got to 4.84 M/s with very little measured wait.
These are single 1.8 s runs with 256 workers. Keep the queues. The global
permission check still lets unrelated work stop every CPU.
(`local-sched`, `pilot`, `gate`, `final`.)

**03 · Move the yield histogram to each CPU.** The shared atomic histogram
left a hot cache line after the lock appeared to be gone. Each CPU writes a
640-byte slot in unused profile space, up to 10 KiB total. The runner sums
counts, totals and buckets and takes the largest maximum. New readers are
needed for the additional slots. Other calls still use shared counters.

| Runnable threads | Reference M/s | Local queues and shared histogram M/s | Per-CPU histogram M/s |
| --- | ---: | ---: | ---: |
| 256 | 1.51 | 4.84 | 11.63 |
| 512 | 1.43 | — | 15.66 |

Keep. At 256, min/max fell from 0.98 to 0.90. The same version barely
changed 256 clients calling `getpid` (160k to 158k calls/s). That path
still goes through the server. (`local-sched`, `baseplain` and `shard`,
three runs each, one shared-histogram control.)

**04 · Let idle CPUs sleep.** One CPU takes responsibility for the earliest
sleep deadline. An idle CPU has no periodic quantum. The runner handles a
disabled timer at WFI, and CPU 0 retries pending host work when necessary.

| Work | Reference interrupts | `quiet` interrupts | Host CPU before → after | Elapsed before → after |
| --- | ---: | ---: | ---: | ---: |
| One 3 s sleep | 1,982 | 2 | 99 → 33 ms | 3.026 → 3.029 s |
| 250 sleeps of 4 ms | 1,777 | 251 | 113 → 50 ms | 1.217 → 1.279 s |

Keep the idle change. There is a latency cost to check for short sleeps.
Moving the earliest deadline between CPUs can leave one early interrupt.
(`idle1`, two runs each.)

**05 · Pack thread records.** One full 16 KiB page per thread made the
kernel expensive while most threads were asleep. Four records per page
(`pack`) then five with separate 16-bit inbox lengths (`compact`) took the
900-worker peak from 45.92 to 35.10 to 34.35 MiB. Keep five. The bitmap
and shared page lifetime cost some code, but delivery still has space for
all eight messages. The variant also avoids touching unused profile pages.
(`mem1`, `mem2`, four runs per cell.)

**06 · Check address spaces before trusting cross-process results.**
With 32 processes, the reference failed 9/12 trials and `shard` failed
11/12. A different memory layout (`compact`) passed 12/12. That was
misleading. Diagnostics showed translation faults even with valid page
tables. Flushing after switching roots or changing the tag assignment
changed the outcome. Reproducing the fault on the reference ruled out
local scheduling as a necessary cause.

Treat the usable address-space identifier as eight bits, reserve zero
and remember the last root for each tag on each CPU. Invalidate locally
on collision and on every CPU before destroying a root. This costs
256 bytes per CPU and occasional invalidations. A hash alone can still
alias. Both corrected controls passed 40/40 trials combined with 32 and
64 processes. Later copy-on-write tests passed 12/12 with up to 320
processes across 1, 4 and 8 CPUs. Keep this as an independent correctness
fix. (`compare1`, `fork1`, `fdiag`, `mapping`, `maps2`, `tags1`, `cow`.)

## 2026-12-21 · Ownership, IPC and fairness

**07 · Give each CPU ownership of its runnable contexts.** Local switches
change neither membership nor queue lengths. A shared operation can visit
one remote queue at a time. A local switch never waits for that visitor.
Only the shared path admits, blocks, migrates or steals threads. A pending
check or filter makes the affected thread ineligible. CPUs can now switch
between eligible processes locally. The remaining lock still protects
wakeups, memory, timers and server operations.

| Work, 256 workers | Reference M/s | Admission check (`shard`) M/s | CPU ownership (`lanes1`) M/s |
| --- | ---: | ---: | ---: |
| Yield, 1 vCPU | 3.80 | 3.14 | 5.09 |
| Yield, 8 vCPUs | 1.48 | 9.69 | 36.86 |
| Yield, 16 processes on 8 vCPUs | 1.58 | 1.50 | 21.69 |
| Compute then yield, 8 vCPUs | 0.76 | 0.88 | 0.86 |

Keep. Single-process wait fell from 85.97% to below 0.01%. The mixed row
shows why the yield multiplier cannot be applied to real programs. The
image grew to 64,912 bytes with the other changes included. The main
review cost is proving that remote access, thread destruction, floating
point state and CPU accounting all respect ownership. (`first`, three
runs per cell. Also `t0`, `lanes1`, `stress1` and `sb1`.)

**08 · Queue callers at the server.** Finding the smallest ticket by
scanning the process table made even a short request depend on the number
of threads. A FIFO reuses the caller's existing link. Ordinary delivery
pops the head. A waking request with an older ticket still needs ordered
insertion. With 256 `getpid` clients this alone raised throughput from
186k to 378k/s, but increased host CPU from 3.44 to 4.16 s. Switching to
SGIs alone, batching, grouping and serial replies reached 518k, 597k,
722k and 970k/s respectively. The serial case consumed 9.72 CPU s in a
1.4 s window plus warm-up. Keep the FIFO. Reject permanent serialization
and arbitrary wake thresholds. (`mail1`, two trials each.)

**09 · Give a short caller a chance to return.** Trying 0, 10, 30 and
100 µs and suppressing a server-only wake helped the 256-client case
but still left eight clients around 200k idle returns per run. A direct
reply could cause the same client to be preempted immediately. Treat
that reply as a wake and give the client its remaining slice. If only
the server is ready, defer waking another CPU until the next trap or a
short deadline.

| Eight callers, 1.1 s | Calls/s | Idle returns | Host CPU |
| --- | ---: | ---: | ---: |
| Caller FIFO (`q1`) | 395k | 202,098 | 3.42 s |
| Direct reply, 20 µs (`reply20`) | 1.35M | 235 | 1.33 s |
| Suppress server-only wake (`replymax`) | 1.50M | 168 | 1.33 s |

Prefer a bound. A client may keep computing while others need its server.
Even 20 µs can limit parallel work between calls. The combination also
hurt mixed yields and calls, from 26.45 to 4.02 M yields/s. Investigate
that before accepting the win. (`mail2`, `mail3`, two trials each.)

**10 · Remove the global wake hint from local switches.** Making every
CPU check a shared wake flag pulled unrelated yielders back into the
shared path. Let the CPU leaving shared work check again, and wake idle
CPUs explicitly. With 64 yielders and 64 callers, a shared hint
(`chint`) gave 26.74 M yields/s and 777k calls/s. A local check
(`clocal`) gave 32.78 M and 1.28M. Always scanning for the deepest
queue (`cpass`) had no clear advantage. A shorter slice alone (`cms2`)
did not fix the next problem. (`next`, two trials each.)

**11 · Move a CPU-bound thread on expiry.** With one spinner and 63
yielders, a local queue could be effectively starved despite 33 M
yields/s overall. The worst yielder did about 0.1% of the best one's
work. Moving an expired thread to the next CPU unless its queue is
longer raised min/max to 0.95 with similar throughput. A rotating
cursor, unconditional move, shortest queue and alternating ties all
reached 0.92–0.93 in this test. The guarded neighbor (`bring`) needs
one depth comparison and no shared cursor. Keep provisionally. With
half spinners, half yielders, Jain's index for yielders was only 0.82.
(`even`, two trials each.)

**12 · Avoid unnecessary event broadcasts and polling.** Try a lock
with free, held and contended states. Only a contended release signals.
For group teardown, wait for the affected CPUs to acknowledge leaving
the address space with WFE instead of polling under repeated lock
acquisitions. All 126 stress and comparison runs finished. In 40 rounds
of killing 24 active siblings, median host CPU was 353 ms before and
356 ms with both changes. Retain the explicit wait protocol for now.
There is no measured energy win from this pair alone. (`wait1`,
`wait2`, `bring`, `quietb`, `parkb`, `parkq`.)

## 2026-12-21 · What to return to the host

**13 · Allocate inboxes lazily.** Fourteen records fit per page if
message storage is separate. At 900 parked workers this saved a further
1.78 MiB (34.38 → 32.60). It adds an allocator and a new failure on
first send to a previously valid destination. Defer. The bigger issue
was memory growth across repeated lifetimes. (`mem3`, four trials.)

**14 · Separate reuse of addresses from retention of bytes.** The old
allocator waited for up to 4,096 freed 16 KiB pages (64 MiB) before
notifying the host and making their indices reusable, unless it ran out
earlier. Giving freed indices priority after invalidating translations
reduced peak footprint from 75.66 to about 35.7 MiB over six rounds of
512 workers. Discard batches of 16, 64, 256 and 4,096 all landed within
0.11 MiB of each other in that test. A warm cache held little promise.
(`mem4`, four trials, lazy inboxes held constant.)

**15 · Test the host contract directly.** With the runner's kind of
shared mapping, `MADV_FREE` succeeded and all 1,024 pages still read
back old bytes immediately. So did `MADV_DONTNEED` and
`MADV_FREE_REUSABLE`. `MADV_ZERO` cleared all 1,024. In the VM,
zeroing alone left 6,084/6,084 sampled releases marked dirty. Adding
`MADV_FREE` left 0/6,084 dirty. All 5,952 observed pages written again
were dirty again. These are page-state observations, not proof that
macOS immediately reclaimed the physical memory. (`discard.log`,
`audit`, `audit2`.)

**16 · Return every release once stale translations are gone.** The
runner clears each range with `MADV_ZERO`, falls back to `memset` on
failure and then advises `MADV_FREE`. It acknowledges the operation
before the guest can allocate that index again. Combining contiguous
ranges in either order cut a large dirty/unmap test from 24,926 ranges
to 93 and host CPU from 224 to 72 ms. (`hostmem` and `hostmem2`,
four and five trials respectively.)

| Packed records, same scheduling policy | Peak MiB, 5 × 512 workers | Host CPU, same test | Host CPU, large dirty/unmap |
| --- | ---: | ---: | ---: |
| Original delayed return (`parkqfree`) | 65.80 | 313 ms | 98 ms |
| Keep pages in guest (`keepfree`) | 33.78 | 310 ms | 89 ms |
| 64-page batch (`packed64free`) | 33.81 | 312 ms | 94 ms |
| Immediate return, guest clears on allocation (`guestclearfree`) | 33.85 | 325 ms | 91 ms |
| Immediate host zero and free (`hostclearzerofree`) | 33.77 | 326 ms | 72 ms |

Prefer immediate return without a warm cache. Keeping dirty pages saves
some host calls, but leaves old contents dirty until reused or reclaimed. The private guest-physical window is finite. Keep the free indices
or the guest eventually runs out of addresses. macOS still owns the
physical backing. `MADV_FREE` leaves the virtual mapping valid and later
writes make pages dirty again. There is no separate reacquire operation
for that advice.

The stronger zero-on-return contract needs a new runner request
(`0x70000038`). The old request (`0x7000002c`) still requires the guest
to clear on allocation. The forced fallback passed the dirty-page
checks but cost 149.66 versus 83.91 MiB in the large 8-CPU check.
The existing reuse test peaked at 82.91 MiB on the reference and 22.58
MiB on the combined prototype. Those are individual checks, not an
isolated estimate of the effect of clearing. (`memorycheck`, 16/16.)

## 2026-12-21 · Correctness and cost per switch

**17 · Align measurement windows.** The first integrated prototype
booted, printed the expected child result and passed the process suite.
The short metrics check failed. The reference also missed its 90%
accounting threshold in 12/12 runs, with a median 75.9% accounted.
Starting guest accounting earlier and timestamping in the runner closer
to guest execution and before reading the metrics regions yielded
96.6% and 12/12 passes. Keep the fixes and the original threshold.
(`early-boot`, `early-suite`, `early-metrics`, `tiny1`–`tiny3`.)

**18 · Share one intrusive queue and preserve retired CPU time.** A
thread can be on a busy, wake, sleep or request queue, never two at
once. Use one link and one implementation, including ordered insertion
for sleeps and older requests. Transfer a departing worker's CPU ticks
to its leader. A test-only EL0 server exposed the existing group clock.
Before the fix, joining 64 workers dropped the reported total from
413,359 to 4,859 µs. The fixed build went from 413,636 to 415,111 µs.
Both 1- and 8-CPU checks failed before and passed after. (`credit1`,
`stamps`, `tidy`, `wallreg`.)

**19 · Avoid redundant register writes.** Skip changes to floating
point access when the incoming thread needs the same state. Update
an already-enabled timer's deadline without writing its control again.
That took 256 yielders from 35.97 to 41.04 M/s (`tidy` → `skipreg`).
The SIMD test counted all 307,200 yields. Keeping the earliest of all
incoming slice deadlines looked even faster but made 16 processes
generate 339,609 interrupts instead of 5,858. Reject that version
(`earlier`). Also try replenishing a waking thread by elapsed time
instead of summing CPU contributions across the machine. This needs a
starvation check. (`regs`, two trials each.)

**20 · Keep a CPU deadline through voluntary switches.** A local yield
leaves the timer alone. The existing deadline already bounds uninterrupted
work and includes any earlier sleep. A due timer forces the shared path.
This removes a timer write and one cached deadline per CPU. A thread
arriving with almost no slice left can overrun that remainder until the
CPU's deadline. Check this explicitly when changing fairness policy.

| 256 yielders | M/s | Interrupts | 16-process M/s | Image bytes |
| --- | ---: | ---: | ---: | ---: |
| Reprogram on each switch (`skipreg`) | 40.31 | 5,236 | 21.22 | 65,296 |
| Leave CPU deadline armed (`period`) | 50.50 | 11,082 | 24.01 | 63,168 |
| Same, elapsed wake credit (`unit`) | 49.07 | 10,323 | 22.92 | 63,072 |

For 256 compute workers, 1, 2, 4 and 10 ms slices cost 15,670,
8,019, 4,325 and 2,106 interrupts in the elapsed-credit versions over
a 1.7 s workload plus startup. The median longest gaps were 38, 120,
138 and 323 ms. The 2 ms value includes one 173 ms outlier. Check
whether the residual slice is responsible for the extra yield interrupts.
(`periods`, two trials each.)

**21 · Compete with continuous wakes.** Run futex pairs handing a token
back and forth with compute workers, and a 1 ms sleeper in all but the
single-pair test. Count gaps including both ends of the test. All workers
made progress in 60/60 runs. On one CPU with three compute workers and
eight pairs, `period` cut the longest compute gap from 157 to 64 ms and
the longest sleep gap from 165 to 38 ms. Handoffs rose from 827k to
1.40M/s, but compute blocks fell from 189k to 97k/s. With one pair and
one compute worker both groups got less throughput than the reference.

With eight CPUs, 32 compute workers and 32 pairs, `period` preserved
compute throughput (6.25 versus 6.23 M/s) while handoffs rose from
590k to 1.27M/s. Elapsed wake credit was competitive there but worse
with seven compute workers and one pair. Short tests cannot establish
a starvation bound. (`contend1`, two trials per case.)

**22 · Surrender the rest of a turn on yield.** Giving a yielder a fresh
slice when it next runs (`fresh`) brought 256-worker interrupts down
from 9,705 to 5,049 while throughput went from 45.91 to 47.02 M/s.
With 16 processes, throughput fell from 24.17 to 22.32 M/s. Restoring a
slice without marking the yielder busy (`volunteer`) did not clearly
improve this. Resetting a slice also lets a thread replenish its own
budget. Try separating timer policy from accounting first.

Removing the shortest-queue check on shared yields (`assign`) was faster
on the fixed job of 256 × 30,000 yields, but min/max on timed yields
fell from 0.97 to 0.02. With one spinner and 63 yielders a single run
saw counts from 620 to 3,826,725 despite 41.95 M/s overall. Reject.
(`turns`, two trials each.)

**23 · Charge time independently of the CPU timer.** Keep a per-thread
balance through waits, with no machine-wide or elapsed-time refill. Starting
a thread still divides the parent's balance. A 2 ms CPU deadline bounds
a continuous turn. A wake or trap can cause an earlier check. A thread
may exceed its residual balance until the next check. In one screen
`round` and `period` both did 50.63 M yields/s to within 0.02 M/s, with
4,670 and 10,127 interrupts respectively. On one CPU with eight wake
pairs the longest sleeper gap went from 37.1 to 1.65 ms, and compute
progress doubled. A lone pair got fewer handoffs (368k versus 518k/s).
A minimum half slice (`modest`), special handling for busy threads
(`fixed`) and exact residuals without refill (`plain`) add rules
without a consistent win. Carry forward `round`. (`credits`, 84 trials.)

## 2026-12-21 · Six vCPUs as the primary target

**24 · Vary processes separately from vCPUs.** Restore the runner's SGI
doorbell (`bell`). The SGI alone worked on this machine, which reported
no trapped waits. On a host that traps WFI, a sleeping runner thread
needs the doorbell to return to the guest. Removing it to save an exit
could strand a CPU. Count 252 workers so every group is the same size
within each test. The guest uses six vCPUs unless stated.

| vCPUs | Processes | Threads | Reference M yields/s | `bell` M yields/s | Wait before → after | Min/max after |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 6 | 1 | 252 | 1.61 | 38.06 | 81.49% → 0.29% | 0.986 |
| 6 | 2 | 252 | 1.65 | 24.78 | 81.53% → 0.001% | 0.841 |
| 6 | 4 | 252 | 1.59 | 16.02 | 81.47% → 0.002% | 0.839 |
| 6 | 6 | 252 | 1.62 | 20.80 | 81.48% → 0.004% | 0.884 |
| 6 | 6 | 510 | 1.53 | 21.14 | 81.39% → 0.001% | 0.905 |
| 4 | 4 | 252 | 1.73 | 16.32 | 72.49% → 0.001% | 0.944 |
| 8 | 6 | 252 | 1.54 | 19.53 | 85.81% → 0.015% | 0.868 |
| 8 | 1 | 252 | 1.55 | 51.19 | 85.74% → 0.009% | 0.945 |

The more representative six-process compute-then-yield result was
624k → 704k iterations/s. Next to 125 yielders, a 1 ms sleeper saw p99
drop from 50.97 to 1.04 ms. With a fixed 307,200 SIMD-checked yields,
host CPU fell from 1.266 to 0.089 s. The VM completed in 228 versus
40 ms. All 72 trials passed. One single-process trial accumulated
41.79 ms waiting on a remote CPU while holding the shared lock. Check
whether balancing can back off when the destination is occupied.
(`sixfocus`, three runs each, same runner on both kernels.)

**25 · Make a balance move optional.** A CPU trying to put a thread on
another queue can fail its first compare-and-exchange and keep the thread
locally. Required visits still get priority and wait for the owner. Across
20 matched runs per version, total time waiting on remote queues fell
from 79.30 to 4.80 ms (`bell` → `offer`). With one spinner the yielders'
min/max fell from 0.96 to 0.89. Keep investigating. Preferring a CPU
based on group ID (`home`) raised four-process throughput from 15.94 to
26.40 M/s but lowered min/max from 0.89 to 0.64. Combining the two
(`both`) or varying the scan order (`spread`) still left uneven work.
Reject the preferred-CPU rule. (`balance`, ten cases, two trials each.)

**26 · Place related threads together within a CPU's queue.** Try grouping
each shared yield (`adj`), limiting it to unspent turns (`newadj`), and
combining those with optional moves (`adjoffer`, `wakeadj`). With 252
workers in four processes, `offer` → `wakeadj` gave 14.83 → 35.35 M/s
and min/max 0.85 → 0.96. With 510 workers in six processes it gave
20.87 → 37.04 M/s. Checking just the head (`ends`) was cheaper but
min/max fell to 0.33 in a six-process run. Scanning on each yield risks
both linear work and queue jumping. Limit grouping to admission bursts
and keep ordinary rotation FIFO in the next test. (`locality`, one
trial per cell.)

**27 · Measure a random choice in EL1.** Nine fresh boots with six
vCPUs. CPU 0 ran a dependency chain at boot for two million iterations
per case with the same Rust compilation flags as the kernel. The loop
consumes every result. These are whole loop costs per iteration, including
loop control. The memory column forces one load and one store every time.

| Operation | State in register | State in hot per-CPU storage |
| --- | ---: | ---: |
| Increment | 0.33 ns | 2.25 ns |
| Rotate through six | 1.00 ns | 2.87 ns |
| xorshift32 | 2.01 ns | 3.90 ns |
| xorshift32, multiply high to select one of six | 2.23 ns | 3.95 ns |
| xorshift32, remainder by runtime count | 2.09 ns | 4.09 ns |
| Linear congruential generator, multiply high | 0.99 ns | 2.98 ns |
| Read synchronized virtual counter and take remainder | 13.63 ns | 13.51 ns |

One 32-bit seed fit inside the 128-byte CPU slot. The guest reported
zero for the [RNDR feature field](https://github.com/torvalds/linux/blob/master/arch/arm64/tools/sysreg#L1832-L1836).
A deterministic per-CPU sequence is sufficient to vary policy choices.
This does not estimate the cost of producing secret random bytes.
Measure the scheduling effect separately. (`probe`, `bench/sample.rs`.)

**28 · Bound server handoff on six CPUs.** Testing 0, 2, 5, 10 and 20 µs
and waiting for the normal quantum exposed the cost of serializing a
client that keeps computing. With six short clients, immediate wake
produced 562k calls/s and 181,666 idle returns. Five µs gave 1.52M/s
and 1,033 returns. With 10,000 dependent arithmetic steps between
calls, 20 µs gave 147k/s, 5 µs gave 201k/s and immediate wake gave
231k/s. Their host costs were 2.37, 4.13 and 4.94 CPU s. Waiting for
the normal quantum made the longest compute case 57k/s against 177k/s
at 5 µs. Use 5 µs for the next screen. (`handoff6`, one trial per cell.)

**29 · Does the guest need to recycle addresses?** Isolate index choice.
Both kernels now invalidate stale translations, immediately ask the same
runner to zero and free every release, and retain no warm pages. Only
the order in which they hand out indices differs. `bump` uses untouched
addresses first and only recycles when forced to.

| Six vCPUs | Fresh first, MiB | Freed first, MiB | Host CPU, fresh → freed |
| --- | ---: | ---: | ---: |
| 6 × 512 parked workers | 75.45 | 35.45 | 391 → 392 ms |
| 32 × 64 parked workers | 54.08 | 23.08 | 269 → 302 ms |
| Dirty, unmap and verify zero across fork | 406.77 | 33.06 | 102 → 67 ms |
| Repeated copy-on-write | 48.64 | 30.60 | 177 → 176 ms |

Keep recycling indices first. This is a peak footprint win even with
identical host advice. The small churn case cost more CPU. Nothing in
the result requires keeping the old page contents or delaying return.
(`index6`, five trials each, no metrics snapshots.)

## 2026-12-21 · How much policy should depend on chance?

**30 · Should the length of a turn depend on load, randomness, or both?**
On six vCPUs compare fixed 1, 2 and 4 ms, staggering the first deadline,
varying each interval uniformly by up to ±25%, and dividing a target
round by the estimated runnable threads per CPU. `scale` targets 16 ms
with a 0.5–4 ms interval, `gentle` aims for 32 ms with 1–4 ms.
`localq` uses local depth instead of total queued work divided by CPU
count. Parked threads do not count. Jitter applies after clamping.
Deadlines for actual sleeps stay unchanged.

| Policy | Longest gap at 252 | Interrupts at 252 | Longest gap at 510 | Min/max at 510 |
| --- | ---: | ---: | ---: | ---: |
| Fixed 4 ms | 165 ms | 2,867 | 338 ms | 0.71 |
| Fixed 2 ms | 83 ms | 5,181 | 171 ms | 0.75 |
| Fixed 2 ms with jitter | 88 ms | 5,100 | 180 ms | 0.67 |
| 32 ms target | 42 ms | 9,764 | 86 ms | 0.86 |
| 16 ms target | 21 ms | 19,023 | 43 ms | 0.88 |
| 16 ms target, local depth | 22 ms | 18,673 | 43 ms | 0.91 |
| 16 ms target with jitter | 23 ms | 19,103 | 45 ms | 0.84 |

At 252, throughput for these cases was 5.70–5.75M compute blocks/s.
Shorter slices improved responsiveness at similar throughput. When six workers
fit on six CPUs, a fixed 2 ms still generated 3,912 interrupts with no
other worker to run. Try removing those. No consistent benefit yet from
jitter. (`quantum`, one screen of 110 trials. The 252-worker window
was 1.35 s, the 510-worker one 1.45 s.)

**31 · Random choices beyond timer length.** Tested one policy at a time
and in combinations on six vCPUs. An otherwise unused draw on each
local yield changed six-process throughput from 34.72 to 33.65M/s.
Choosing between the first two runnable threads dropped it to 19.42M/s.
The draw itself was cheap. Losing the order that put siblings together
was expensive. Randomly bypassing the client grace period on 1 in 16
replies cut six-client throughput from 1.47M to 1.17M calls/s, taking
idle returns from 1,070 to 31,691.

Other candidates were random expiry migration, randomizing ties for
the shortest queue, sampling one other queue, looking for work from a
random starting point, picking an idle CPU uniformly, retrying a failed
move once at random and flipping a coin between new and resident work.
Some improved one sleeper sample. None consistently beat the simpler
rules across process counts. The admission coin also gives up a firm
wake ordering. Retain deterministic service for now. (`random1`, 13
builds × 13 cases, all completed. One seed, one trial per cell.)

**32 · Skip the timer while nobody is queued.** A running CPU can go
untimed when there is nothing else ready. A remote enqueue to an
untimed owner must interrupt it. A pending supervisor check must reach
a running thread even if it never traps voluntarily. CPU time queries
also include the open interval on a running payer.

On six CPUs with six compute workers, the fixed 2 ms interval generated
3,915 interrupts. Suppression reduced that to 26 for comparable work
(5.75 → 5.73M blocks/s). One worker dropped from 630 to 1. Seven workers
still generated 3,913, since the spare worker needs a turn. With a 16 ms
target and a 1–2 ms clamp (`soft`), 510 workers saw an 85 ms worst gap
and 10,125 interrupts. Lowering the floor to 0.5 ms bought 43 ms at
19,076 interrupts. Keep the 1 ms floor for comparison. All 96 cases
finished including burst arrivals. (`lone`, one run per cell.)


## 2026-12-21 · Who gets the next turn?

**33 · Separate the amount of CPU time from the order of turns.**
`share` runs the main thread and its siblings against one or more other
processes. The first process can have additional blocked threads. Each
worker counts full blocks completed inside the common window and records
its worst gap, including both edges. A diagnostic EL0 server exposes
the existing group CPU clock. The clock covers a slightly longer window
including the 125 ms lead-in and some teardown, so work share is the
primary comparison for identical workloads. For different workloads
use charged CPU. A yield and a block of arithmetic have different costs.

Try total weight 1, √n or n for a process with n runnable threads. A
1-versus-9 split would give the smaller side 50%, 25% or 10% of one CPU.
The same applies to 6 versus 54 on six CPUs. A single thread on six
busy CPUs cannot use more than 16.7% of the machine. There is no reason
to leave the rest idle.

First change just the per-thread timer. For a diagnostic reference, count
running, queued and newly woken members under the service lock every
time a period is chosen. This is a linear scan and too expensive for a
general solution. `roots` uses 3 ms / √n, `norm` divides 3 ms by
√max(1, n / CPUs), `flat` uses 6 ms / n, all with a 100 µs minimum.
In `norm`, n / CPUs is a real ratio before rounding to ticks.

| Smaller process share of compute work | Per thread | √n | √n normalized | Equal group target |
| --- | ---: | ---: | ---: | ---: |
| 1 vs 9 on one CPU | 9.96% | 24.82% | 25.00% | 50.08% |
| Same, 90 extra parked threads | 9.99% | 24.98% | 24.91% | 49.98% |
| 6 vs 54 on six CPUs | 9.99% | 25.00% | 24.95% | 49.79% |
| 6 vs 216 on six CPUs | 2.67% | 14.43% | 14.29% | 21.76% |
| 6 vs five groups of 36 on six CPUs | 3.27% | 7.52% | 7.54% | 16.81% |

The floor prevents equal groups at 216. Even with the floor the equal
group target cost 69,810 interrupts in that case. With 6 vs 54, the
four builds generated 5,687, 18,159, 7,532 and 44,096 interrupts. Short
voluntary turns bypass the weights. Two yielders against eighteen on
one CPU did exactly 10% of the work under **all four** policies.
(`weights`, one trial each, 52 total.)

**34 · Two levels of time sharing.** On a change of address space take
the other local threads sharing its tables out of the FIFO, preserving
order. Rotate them in a second FIFO with a common absolute deadline.
A yield hands off the unspent time. New wakes still go first. Allow
only one millisecond at once per thread. Grant 1, √k or k milliseconds
to the group for k local runnable members. The two queues fit in
128 bytes per CPU by encoding an unarmed timer with the existing maximum
deadline. No per-thread allocation. The partition costs a local queue
walk under the shared lock.

With one CPU and 1 vs 9 compute workers the small side got 50.0%,
25.0% or 10.0%. Now 2 vs 18 **yielders** also got 50.0%, 25.0% or
10.1% of charged time. On six CPUs, 6 computing vs 54 computing and
yielding after every block moved from 82.5% CPU for the small group to
24.0% with √k. Placement mattered. When both groups yielded after each
block, the small one got only 5.2%. Its lone thread on a CPU often
had no sibling there, so its yield gave up the group's turn. Restricting
migration on expiry (`stick`) did not fix that.

The process total hid an error. With six compute threads per process on
one CPU both got 50%, yet min/max among siblings was 0.446. A 2.45 ms
budget gave the same two threads only 0.45 ms each round, since three
threads ran per turn. (`shares2`, 85 trials, all completed.)

**35 · Count actual changes of translation tables.** In separate builds
add per-CPU counts of root changes at installation and thread restores,
published when releasing the service lock. Use the interior interval.
A write of the current root does not count. A root change also changes
the accounting destination, so these timings include both costs.

| Six vCPUs, six processes | FIFO → √k, root changes/s | FIFO → √k, yields/s | Worst worker gap |
| --- | ---: | ---: | ---: |
| 12 threads | 16.96M → 1.97M | 23.88M → 13.88M | 0.73 → 2.37 ms |
| 60 threads | 15.64M → 7,024 | 22.34M → 40.99M | 0.75 → 21.51 ms |
| 252 threads | 7.52M → 2,369 | 33.48M → 40.60M | 0.73 → 14.90 ms |
| 125 yielders and a sleeper | 12.22M → 7,056 | 26.57M → 35.30M | 2.42 → 195.20 ms |

Sparse groups sent singletons through the service lock. With 12 threads
wait rose from 0.001% to 56.67%. Interruptions by wakes also disturbed
the turn order. With 252 pure compute workers the two did 5.69 and 5.70M
blocks/s. A locality win for yields alone cannot justify either delay.
(`trace1`, 44 instrumented trials.)

**36 · Remove the recurring short slice.** Divide the group budget
evenly among ceil(√k) thread slots, round to the nearest whole number of
slots, or round up at random with probability equal to the fractional
part. Min/max on the six-against-six case improved from 0.446 to 0.986,
0.990 and 0.985. Even division kept the gap around 9 ms. Random rounding
gave 14 ms. At 2 vs 18 on one CPU, rounding deterministically delivered
19.9%, compared with 25.1% and 24.9% for even and randomized. Giving
each group at most three slots, stopping migrations and assigning by
thread ID were also tried. None resolved the poor service under frequent
wakes or the high lock cost with sparse groups. (`shares3`, 96 trials.)

**37 · Limit locality by a number of passes.** Keep a temporary FIFO of
the consecutive siblings just run. When the next thread belongs to a
different process, give the siblings another 1, 3, 15 or 63 passes before
joining the normal FIFO again. A shared visit can always end a batch.
Also tried randomizing the pass count or repeating only short runs.
This kept waits low on 12 workers, but a solitary thread often had no
local peer and got no extra turns. At 252 workers and six processes,
three extra passes raised throughput from 34.33 to 38.08M/s while
cutting min/max from 0.942 to 0.231. At 63 passes those figures were
40.77M/s and 0.012. Reject. (`batch1`, 98 trials.)

**38 · Prefer a process on admission, with room for a full queue.**
Unlike the tie break in 25, allow siblings to fill up to the average
queue length including work yet to be admitted. Try a home based on
group ID, a hash, first fit, local fit and halfway between the shortest
and average. Vary whether placement is only during admission, whether
the destination can decline and whether to order siblings locally.

With four processes the home rule (`pack`) changed 31.58 → 35.40M/s
and min/max 0.94 → 0.79. At 510 workers across six processes it
changed 35.52 → 31.18M/s. Omitting the grouping inside each queue
while keeping ordinary placement (`pplain`) cost 45% at four processes.
Forcing a remote visit (`pfull`) took 3.68% wait at six processes.
Keep shortest-queue placement, grouping siblings at admission and
rotating in ordinary FIFO order thereafter. (`pack1`, one screen of
187 completed trials. No implication that a group owns a CPU.)

**39 · Can thread release avoid visiting every CPU?** A running server
can still be charging a blocked caller, and a CPU can cache an FP
owner. Tried recording the last borrowing CPU, checking its payer and
using the existing CPU stamp on a freshly initialized saved FP frame to
reject a stale remote owner. A diagnostic build checked every lane
after the targeted cleanup. No remaining payer or running owner in
22 tests. The targeted build cost 335 vs 337 ms CPU for five rounds of
512 parked workers, 182 vs 184 ms for 24 groups of 32 yielders and
202 vs 233 ms for 16 groups with spinners. No consistent reduction in
lock wait. The full scan has simpler lifetime rules. Keep it for now.
(`loan1`, two trials per cell, 66 total.)

**40 · Retain charged work across exec.** Measure CPU time with 12
siblings, replace the image and read it again. Try the leader, a
different worker and a worker whose leader already exited. Both the
reference and `soft` failed all six cases on one and six CPUs. A
six-CPU clock went from 96,346 µs to 1,845 µs. Transfer each retired
member's charge to the survivor, including that of an exited leader
which also holds the parent's wait. The new image then had 102,353 µs
after 101,542 µs. All 48 checks passed across two cleanup strategies.
(`again1`, `again2`, diagnostic clock server as in 33.)

**41 · Predict server reuse from the last call.** On reply, avoid
waking another CPU if the last client burst took below 2, 5 or 10 µs.
Also try timing from the profile sample, keeping the 5 µs deadline
only on predicted short calls, always waking, or always waiting for
the next trap or ordinary quantum. Six short callers did 1.52M/s with
a 10 µs predictor vs 1.56M/s with the 5 µs grace. At 10,000 arithmetic
steps between calls, prediction did 235k/s vs 200k/s, and interrupts
fell from 151,121 to 75,693. But idle returns rose from 44,953 to
75,674 and host CPU rose from 4.16 to 4.99 s. One more bit of history
per caller failed to show a clear benefit. Retain the deadline for now.
(`predict1`, one six-CPU screen of 72 trials.)

**42 · Estimate process size using the local FIFO.** A full count of
local siblings plus the running thread, a bounded scan, a ratio to local
depth and power-of-two slice reductions were tried. Also try 3 ms across
address spaces and 667 µs within one, using the previous root, next root
or a random sample refreshed once per 4 or 16 periods on average. On one
CPU with 1 vs 9 workers, checking the previous root achieved 26.28% for
the smaller side, but min/max for siblings was 0.219. The random sample
at 1 in 16 reached 23.72% and 0.917. Across six equal processes with
252 workers, min/max fell to 0.195 and 0.549, respectively, versus
0.950 with the simple timer. Even a complete local count gave 0.455.
Where a thread landed changed how much time it earned. Reject.
(`density1`, 153 trials.)

**43 · Count admitted threads per process across CPUs.** A group leader
keeps a count of members running or in local queues. Threads waiting for
initial admission and parked threads do not count. A local yield changes
no counts. Each thread points to its leader. This costs 16 bytes per
thread (still five per page), two shared totals and 2,016 bytes of
kernel image over `clocked`. Scale the ordinary turn by the square root
of mean group size divided by this group's size, clamped to 0.5–4 ms.

The initial validation failed at boot. Private servers run outside the
process list and the counter had included them. Excluding them made
all 13 workload checks and six exec checks agree with independent
process-list walks. For compute, 1 vs 9 on one CPU went from 9.85% to
25.03%. On six CPUs, 6 vs 54 went from 10.05% to 24.94%, or 24.66%
with another 90 parked. Against five groups of 36, six workers got
7.57%, close to the 7.55% target. But if the 54 yield after each block,
the six spinners take 84.3% of charged time, versus 82.9% before.
Keep the implementation as a research branch of the experiment.
(`auditlive`, `againlive`, `diagpop`, `checkpop`, `againpop`,
`lastpop`. The final six pairs are single trials.)

**44 · Checkpoint.** `chosen` combines the simple FIFO and admission
rules, per-CPU accounting for yields, untimed idle, bounded turns and
handoff, packed records, immediate host clear and return, and the exec
fix. The process weights, two-level queues and randomization are excluded.
`./boot` printed `hello from child` and `child exited with 42` and
returned 0. `tests/metrics` and `tests/processes` returned 0. A separate
six-CPU SIMD check preserved state and recorded exactly 307,200 yields
through both nanostat's metrics input and the text profiler. These checks
ran in an isolated copy before the change to direct replies in 47.

## 2026-12-21 · Workloads on the checkpoint

**45 · Replay the Mac workloads.** The [paired comparison](scheduler-workloads.md)
uses the same verified jobs and private fixtures on both kernels. With
a common runner, the large six-vCPU check used 16% less host CPU and
finished about 2% sooner. Peak runner memory fell in all 45 automatic
install pairs across both projects and one, four and six vCPUs. Four
vCPUs got both clean jobs done earliest on this host. The one-vCPU edit
loop took 7% longer even though Git got faster. At six, a futex round
trip took 1.3 instead of 6.4 µs. At one, it went from 1.8 to 2.0 µs.
Using each build's own runner confirmed the direction of the edit and
TCP results. Compare within each series. (`comparison-*`, `validation-*`.)

Separate counters on the large six-vCPU job showed 138,290 → 55,641
idle-wake exits and 236 → 130 ms of accumulated lock wait, along with
575 → 34,569 timer expirations. The work saved on the full job matters
more than any one counter. (`diagnostic-profile`, three large pairs.)

**46 · Does a direct reply always deserve priority?** On one vCPU, the
candidate took 21% longer for 10,000 TCP echoes, losing all ten pairs.
For 50,000 isolated echoes both kernels issued the same reads and writes
but the candidate took about 49,500 more server locks. Keeping the
client's old busy flag cut elapsed time from 446 to 355 ms and removed
the extra acquisitions. Giving everyone 10 ms instead did little for
TCP. Keeping the flag also brought the one-vCPU edit down from 620 to
583 ms, versus 603 ms with the long turn.

Reject removing reply priority unconditionally. In three six-client
`getpid` pairs this lost 76% of throughput and more than doubled host
CPU. Three large six-vCPU installs used 13% more host CPU. The fast
return to a busy server is worth preserving. (`isolate-echo`,
`isolate-loop`, `ablation-handoffs`.)

**47 · When should we favor the returning client?** First try only
when its server has queued work. The existing `handoff` flag is enough.
One-vCPU echo time fell from 443 to 354 ms. Six short clients kept
1.56M calls/s. But the six-vCPU edit slowed from 400 to 416 ms in
three pairs. Reject that condition. (`narrow-short`, `narrow-jobs`.)

Instead clear the client's busy flag only if another CPU is idle. When
none is free, a woken peer can run in the usual order. No extra state
or check for a particular CPU count. On one vCPU, 50,000 echoes took
444 → 356 ms and a private edit 608 → 578 ms. On six, edits took
398 → 396 ms, the large clean job 3,742 → 3,698 ms, and 252 clients
reached 1.48M calls/s versus 1.49M. Six clients dropped slightly from
1.56M to 1.53M. Adopt the idle-CPU rule. Check mixed clients
when the last free CPU is taken or released during the reply. The
original checkpoint remains available as the control. (`capacity-one`,
`capacity-six`, `capacity-projects`, `capacity-live`.)

**48 · Specialize the machine layer for one vCPU.** Use the same idle-mask
rule and runner, fix the CPU ID and count at compile time, and remove
inter-CPU synchronization. Keep the scheduler, local queues, memory map,
timers and accounting. Compare within the [same blocks](../bench/mac/results/scheduler-capacity.csv).
The general and specialized images took 578 and 579 ms per private edit,
591 and 590 ms per live edit. Specialization gained about 7% on `getpid`
and yield loops. It saved a median 1.7% of wall time and 1.9% of CPU
in five repeat pairs of the large clean job. It reduced the image by
8,552 bytes and zero-initialized data by 6,504 bytes. The image still
spans four pages. The data section fits on one page instead of two.
Peak runner memory did not consistently fall. (`capacity-*`, `confirm-large`.)

Keep one general kernel for now. Both builds passed `./boot` and
`tests/metrics`. The one-vCPU control rejected an explicit two-vCPU
launch. The general build also passed `tests/processes`, including its
SMP checks. The one-vCPU control cannot run that suite as written.
The [full report](scheduler-workloads.md) records all 956 trials,
including 124 warmups and the separate diagnostics.

## 2026-12-21 · Adoption

The default build produced the same kernel bytes as S. The process
suite now compares the combined yield histogram with a known sequence
of alternating yields and `getppid` calls while checking SIMD registers.
On one, four, six and eight vCPUs both reports counted all 24,000
yields. The process, metrics and shared NanoFS suites passed.

A final smoke test on the default build ran 252 yielders in six
processes on six vCPUs and 512 yielders in one process on eight.
All workers progressed. Lock wait over the interior interval was
0.00043% and 0.00323% respectively. Three rounds of parking, waking
and joining 512 threads passed. A 1.2 s idle sleep took two interrupts.
These are single checks, separate from the checkpoint medians.
