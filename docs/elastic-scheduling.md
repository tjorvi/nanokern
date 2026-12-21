# Sharing CPUs across microVMs

macOS decides when each VM's vCPU threads run. The guest knows which
application threads are ready, blocked or waiting for a short service
call. A host running several VMs can use that information to reduce
contention without scheduling individual guest threads.

## Try it

After the [quick start](../README.md#quick-start), run this from the
repository root on an Apple silicon Mac with at least four performance cores.

```sh
./examples/build-linux linux-elastic
./tools/share-cpus --verbose 4 \
  --cpus 4 build/kernel.bin build/linux-elastic -- 1500 \
  ::: \
  --cpus 4 build/kernel.bin build/linux-elastic -- 600
```

The first `4` is the total budget. Each group separated by `:::` supplies
the arguments for one `build/nano` process. Each `--cpus 4` creates four
vCPUs. The two test programs keep four threads busy for 1,500 and 600 ms
respectively and check their CPU affinity before exiting.

Look for two `active limit 4 -> 2` messages and one `active limit 2 -> 4`
on stderr. Both guests should print `elastic guest passed`. Output from the
VMs can interleave. Replace each group with your own runner arguments to
try real workloads. Each VM needs at least one slot in the budget.
The launcher waits for all the VMs to exit and returns the first nonzero
exit status in command order.

A normal `build/nano` launch has access to every configured vCPU, with one
vCPU by default. It does no capacity sampling. Rebuild the runner, kernel
and Linux services together with `./boot`.

## What changes during a run

Each vCPU has a local queue. New and newly runnable threads enter a shared
queue. A vCPU can steal work when it runs out, and eligible local yields
rotate without taking the shared scheduler lock. A process with four
runnable threads can use four vCPUs. A thread can move between vCPUs,
running on one at a time.

The [coordinator](../tools/share_cpus.py) samples every 25 ms. It estimates
demand from busy vCPUs plus queued threads, up to each VM's configured
count. Under contention it divides slots in rounds, giving spare slots
to guests that can use them. Command order breaks ties for an odd slot.
A sleeping VM keeps its full limit so it can wake promptly. Two six-vCPU
VMs sharing eight slots settle on the following limits.

| Runnable threads in A | Runnable threads in B | Limit for A | Limit for B |
|---:|---:|---:|---:|
| 6 | 6 | 4 | 4 |
| 3 | 6 | 3 | 5 |
| 0 | 6 | 6 | 6 |

The coordinator waits for two matching decisions before changing limits.
It reads one shared word per VM without a guest interrupt. A change
interrupts vCPU 0. [EL1](../src/nanokern/kernel/sched/capacity.rs) moves
queued work, saves running threads on the departing vCPUs and parks those
vCPUs in the usual interrupt wait. Linux still sees the same CPUs through
`sched_getaffinity`. Device interrupts, sleep deadlines and register state
survive the transition.

**The budget is advisory.** A burst can finish before the next decision.
Idle guests can wake together. A synchronous service can finish its handoff
before the guest acknowledges a reduction. If valid controller requests
stop for a second, the runner restores full capacity. In a two-second
check on four vCPUs, closing the controller socket after a reduction to
one gave the guest 4.99 CPU-seconds. Holding the limit gave it 2.00,
and leaving it unrestricted gave it 8.00. These are guest scheduler
accounts. Physical CPU time remains up to macOS. See the [wire protocol](../SPEC.md#live-dispatch-limits)
for integration with a different host controller.

## Why keep one receiver per Linux service?

A single receiver owns each service's mutable state. Its execution can
move between vCPUs and other services can run alongside it. A long request
can still delay every other caller of that endpoint.

The standalone Linux supervisor now copies `getrandom` output in 4 KiB
batches and checks its mailbox after each 32 KiB. An unfinished request
goes to the tail, with a fresh reply token and a saved byte count. The
supervisor continues on a preemptible turn even if it picks up a different
request. This keeps two large calls from taking turns indefinitely while
an application thread waits to run. The application makes one syscall.
The generator still has one owner. EL1 handles the generic mailbox
operation and has no knowledge of the generator or the batch sizes.

## When sharing helps

Sharing is most useful when busy VMs compete for the host and one has
a deadline. The following [measurements](../bench/mac/results/scheduler-sharing.csv)
come from one Apple M1 Pro. The previous build is `3e83aa8`. The updated
default and the shared runs use the same new binaries. Only the shared
runs use the eight-slot coordinator.

Two VMs each saw six CPUs and used six worker threads to render checked
frames. One rendered five frames and the other three. One guest also
had a periodic task due every 2 ms. A miss means waking at least a full
period late.

| Two busy VMs | Previous default | Updated default | Updated with sharing |
|---|---:|---:|---:|
| Missed deadlines out of 9,600 | 637 | 617 | 25 |
| Median p99 lateness | 5.21 ms | 5.09 ms | 0.52 ms |
| Median time until both jobs finished | 966 ms | 979 ms | 1,003 ms |

Each of 48 blocks ran all three configurations. The first 24 shuffled
the order. The second 24 balanced every order against which VM started
first and which ran the periodic task. Every run measured 200 deadlines.
Sharing reduced p99 lateness in all 48 comparisons against the updated
default and restored six vCPUs to the longer job every time. The median
paired cost in completion time was 2.5%. The updated default itself took
1.5% longer than the earlier build by the same paired calculation.

### An offline build alongside a render

The benefit depended on sustained contention. In another 12 blocks, one
guest installed dependencies offline, compiled TypeScript and ran its test.
The other started a five-frame render with the same periodic task 350 ms
after the build VM launched. Each configuration ran twice in each of the
six possible orders.

| Two different jobs | Previous default | Updated default | Updated with sharing |
|---|---:|---:|---:|
| Missed deadlines out of 2,400 | 11 | 8 | 19 |
| Median time through both exits | 1,577 ms | 1,581 ms | 1,562 ms |

The coordinator changed limits in nine runs. Sharing improved p99
lateness in six pairs and worsened it in six. The total miss count went
up even though both jobs finished slightly sooner overall. This is why
sharing remains opt-in. Measure the workload's deadlines and completion
time together before choosing a budget.

### One VM

Without a controller the [single-VM workloads](../bench/mac/load.c)
finished in much the same time. The one-vCPU run included rendering,
filesystem work and TCP. The four-vCPU run covered rendering and TCP.
Times include launch and exit.

| Median time | Previous default | Updated default | Matched runs |
|---|---:|---:|---:|
| Native parent and child | 35.18 ms | 35.01 ms | 36 |
| One vCPU | 1,521 ms | 1,529 ms | 12 |
| Four vCPUs | 503 ms | 507 ms | 12 |

### A busy service

In a separate six-vCPU guest, three threads requested
16 MiB of random data in eight calls, made 40,000 PID queries and
completed 15,000 checked pipe round trips. The timings below are medians
across 12 matched runs. Pauses include time spent waiting to run.

| Measurement | Previous default | Updated default |
|---|---:|---:|
| Time to finish all three jobs | 111.30 ms | 57.77 ms |
| Longest pause between PID queries | 22.25 ms | 0.14 ms |
| Longest pause between pipe round trips | 102 µs | 56 µs |

This workload specifically stresses calls that share a receiver. No
host CPU controller was active. The earlier experiments separated the
effects of batching and shorter turns. Batching reduced the cost per
byte. Checking the mailbox between batches reduced delays for other
callers.

### Reading the measurements

The [CSV](../bench/mac/results/scheduler-sharing.csv) has one row per
matched block and records run order. It excludes warmups. A paired
percentage is the median of the per-block percentage changes. Runner CPU
time sums child-process CPU usage on the Mac and excludes the coordinator
itself. Wall time for the two renders starts with the first ready guest
and ends with the last verified frame. The build comparison includes
startup and teardown for both VMs and excludes the private image clone.

## Verification

`./tests/processes` includes [live scheduling tests](../tests/elastic.py).
They change limits while threads compute without syscalls, exercise FP
state and sleep deadlines, check recovery after controller silence and
run two VMs under the launcher. The [guest test](../tests/linux-elastic.c)
also checks partial copies, progress of short calls and cancellation during
large requests, including with just one vCPU.

The [scheduler experiment log](scheduler-experiments.md) and
[workload results](scheduler-workloads.md) describe the per-vCPU scheduler
this work builds on.
