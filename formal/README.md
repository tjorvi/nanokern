# Checking scheduler and pipeline safety

These Lean models cover scheduler ownership, locking and the
[pipeline proposal](../docs/process-pipelines.md). They run separately
from the Rust build. From this directory, run

```sh
mise exec github:leanprover/lean4@4.24.0 -- lake build
```

## What must hold for a real effect?

In [Pipelines.lean](Pipelines.lean), consider a child that prepends a cache
to a filesystem namespace hook. The cache can answer immediately with any
word, including a plausible file descriptor. It can also replace an open
request with an entirely different operation. What matters for a real
effect is the operation that reaches the resource owner.

* `inherits` proves that any number of spawns preserves the ancestor's
  hooks as a suffix, keeps the endpoints fixed and can only reduce permissions.
* `dispatch_safe` tracks the original identity and environment through
  arbitrary rewrites. Every completed routing hop traversed the inherited
  hooks in order and used a configured output.
* `commit_safe` connects these results. Every committed effect in a finite
  run preserves the requester, crosses the final inherited suffix and is
  permitted by both the originating environment and any chosen ancestor.

The visit history is proof bookkeeping. The implementation need not record it.
A hook being visited says nothing about its policy or the truth of its reply.

## What can a narrowed window access?

[Windows.lean](Windows.lean) independently models §2. Given a valid original
grant, `access_confined` proves that every byte and permission accessible
after any finite sequence of narrowings was accessible in the original
address space and lies below its exclusive limit. The model uses natural
numbers. A machine implementation must check representation and overflow,
including an empty window at the exclusive limit.

## Who can advance a suspended request?

[Tickets.lean](Tickets.lean) adds a reusable request slot to the dispatch
model (§§5 and 13). It separates the ready, CPU-owned and waiting states.
An endpoint can compute outside the lock. Its decision takes effect only
when the dispatcher accepts it under the lock. Failed attempts are omitted
because they leave the slot unchanged.

* `ownership` binds a successful completion to the authenticated endpoint,
  slot, generation, step and phase. An entry may answer or advance one hook.
  A reply can only replace the result and pop the most recent watch.
* `waiting_exclusive` proves that the next successful change to a waiting
  slot is cancellation or completion by its current endpoint. `race` and
  `no_late_use` exclude all later completions and grant checks using that
  ticket, even after the slot is recycled. `Example.contest` reaches a
  waiting cache after migration and exhibits both possible winners.
* `no_replay` proves that after cancellation or a terminal finish, any
  subsequent finish in that slot requires a newer generation. Cancellation
  after a forward can stop the next step. It cannot undo a committed effect.
* `saved_continuation` proves that any sequence of pauses and resumes
  preserves every field except CPU placement, including the cursor, watches,
  payer and step. `migrate` constructs a pause and resume on any CPU.
  `scheduled_commit_safe` applies the routing proof to arbitrary finite
  request runs with these scheduling transitions.

## Who owns a thread?

[Scheduler.lean](Scheduler.lean) models the [elastic scheduler](../docs/elastic-scheduling.md)
at synchronization boundaries. CPU identity is list position. A thread ID
names one lifetime. The starting state has distinct threads on the shared
queue and any number of empty CPU lanes. The population is fixed for a run.
Retired IDs remain in the proof so a later reappearance is detectable.

The concrete state has ordered queues, running slots, blocked and retired
lists. The abstract view counts each thread's occurrences separately in
runnable, blocked and retired locations. Runnable includes running.
`refinement` checks every concrete transition against the allowed change
in those counts. Queue order and CPU assignment may change freely.

* `boot_safe`, `conservation` and `exclusive` establish that every initial
  thread occupies exactly one location throughout any finite trace.
  `no_double_run` and `running_not_queued` specialize this to CPU ownership.
  `retired_stays_out` excludes dispatch or wakeup after exit.
* `runnable_conserved` covers traces of dispatch, stealing, rotation,
  draining, withdrawal and readmission. Blocking, waking and exiting are
  separate events that change the runnable count of the named thread.
* `capacity_safe` allows a draining CPU to finish its current turn, requires
  its queue to be empty, and requires parked CPUs to have no current thread.
  `Example.withdrawal_race` shows why order need not be preserved. A local
  yield just before drain reverses the order in which two threads reach the
  shared queue. `Example.steal` moves a peer to another CPU.

The model treats [local rotation and shared dispatch](../src/nanokern/kernel/sched/ready.rs)
as atomic relative to edits of the same lane. A pick and subsequent install
form one transition. [Capacity withdrawal](../src/nanokern/kernel/sched/capacity.rs)
has separate queue drain and current-thread detach transitions. The model
assumes the locks hide intermediate ownership changes, including publication
before the saving CPU releases its lock. It abstracts over victim choice,
queue insertion policy and which lane the controller withdraws.

This proves the queue model refines the count specification. The Rust locks,
intrusive links, cached counters, register saves, direct IPC handoffs, thread
creation and ID reuse, capacity acknowledgements and progress still need
separate checks. The scheduler and ticket models have no formal link yet.

## Who may access a CPU lane?

[Locks.lean](Locks.lean) models the shared lock and one arbitrary lane in
[smp.rs](../src/nanokern/kernel/machine/smp.rs). Other CPUs may contend
while a local callback is active. A remote visitor can reserve the lane
before the local callback releases it. The reservation grants priority
but does not yet authorize reading the lane.

* `invariant` relates the atomic words to the holders and active callbacks.
  `Gate.exclusive` and `exclusive_access` rule out distinct simultaneous
  owners of the shared lock and of the lane respectively.
* `priority` keeps a pending reservation until entry and prevents a new
  local acquisition during that wait. `no_wait_cycle` uses the order
  contender → shared holder → local callback. It assumes local callbacks
  never wait for a lock. It says nothing about how soon a CPU runs.
* `sees_latest` checks visibility of protected writes under the following
  handoff contracts. A stamp represents a prefix of the lane's completed
  writes. Each completion records a new version. Program order carries
  stamps locally. Acquiring a release imports its stamp.

| Access path | Sources of visibility |
| --- | --- |
| Local rotation | Home CPU program order and acquire CAS on the lane |
| Remote visitor | Shared lock acquire and lane acquire, including the final load after waiting |
| Home CPU holding the shared lock | Home CPU program order and shared lock acquire |

`Example.final_acquire_matters` constructs a local write after the remote
CPU has taken the shared lock and reserved the lane. The shared lock's
stamp alone is stale. The final acquire observes the local release.

### Contracts still to justify

The model assumes atomic updates follow each word's modification order.
A successful lock acquisition reads the preceding release of FREE or the
initialized value. A lane acquisition likewise imports the preceding
publication. After setting REMOTE while LOCAL is set, the visitor's final
load observing LOCAL clear must see the local release. Stale polls that
keep waiting are omitted. The model checks the resulting visibility paths
without deriving these contracts from a full Rust or ARM memory model.

CPU identities must be stable and distinct. IRQ masking and non-reentrant
callbacks must serialize home-CPU paths. Visitors must hold the shared
lock throughout and return before unlocking. The model does not check
Rust references or individual call sites against these rules.

Sleep and failed probes make no progress in this model. Event delivery,
the ordering of DSB ISHST and SEV, WFE wakeups and host scheduling require
separate progress arguments. The safety proofs do not assume a wakeup.

## How do the locks protect scheduler edits?

[Interlock.lean](Interlock.lean) connects the two models at publication
boundaries. Every CPU lane has its own lock projection. The projections
agree on the global lock word and holders. The model keeps old lane images
so a stale read can actually return an older queue. This history is proof
bookkeeping.

* `Write.current` uses the lock visibility theorem to show that an authorized
  read sees the current lane. `conflicting_writers` shows two writers eligible
  for the same lane must be the same CPU and see the same input.
  `reservation_excludes_write` rules out editing while waiting for LOCAL.
  `stable_version` rules out changing a lane without publishing a new version.
* `simulation` proves each indexed edit implements a scheduler transition
  or leaves the queues unchanged. `projects` lifts this to finite runs.
  `safety` preserves unique ownership, lane capacity constraints and each
  thread's total count from a valid initial state. `rearrange` preserves
  runnable counts for all steps except block, wake and exit.
* `Example.contested_steal` starts CPU 0 running thread 1 with thread 2
  queued. CPU 1 reserves the lane while CPU 0 rotates. After release,
  CPU 1 steals thread 1. `Example.stale_steal_impossible` shows that the
  original image still contains thread 2 but cannot justify stealing it.

The combined model covers local rotation, shared-queue dispatch, stealing
onto an idle CPU, draining, withdrawal, readmission, blocking, waking and
exit. At this level a steal publishes both lanes together. The next model
opens that interval for the idle stealing path.

## Where is a stolen thread before installation?

[Transfer.lean](Transfer.lean) splits a steal between
[`next_ready`](../src/nanokern/kernel/sched/ready.rs#L134) and
[`switch_to`](../src/nanokern/kernel/kernel.rs#L494). It retains ordinary
Interlock operations between transfers, including the option of summarizing
a complete steal in one step.

1. The dispatcher removes the source queue head and retains its ID. The
   destination is idle. The source lane is free to rotate again.
2. While the dispatcher holds the shared lock, other CPUs may take local
   steps. The lock invariant rules out a local rotation on the destination.
3. The dispatcher installs the retained ID and clears temporary ownership.

`simulation` assigns the thread to its destination in the abstract scheduler
at removal. This is a proof device. The physical model has no destination
thread running yet. Intervening rotations on other lanes commute with that
assignment, and installation leaves the abstract state unchanged.

`physical_safety` and `runnable` count the temporary ID alongside the actual
slots and queues. `in_flight` proves the retained thread occurs nowhere
else and the destination remains idle. `Example.rotated_before_install`
and `Example.safe_result` cover a steal of thread 2 while the source
switches from thread 1 to thread 3 before installation.

The split assumes the dispatcher retains the shared lock and runs no
second shared operation while carrying a thread. It proves safety for
finite prefixes, including a stalled transfer. It does not prove eventual
installation. Source removal and destination installation are each atomic
lane edits. Register and FP saves, cached counters, the Rust implementation
of locking, and shared-path rotation with arbitrary requeue placement
remain outside this refinement.

## Pipeline trust boundary

The dispatcher chooses the initial environment and entry point. The model
assumes these are authentic, that handlers act only through the modelled
decisions, and that the owner checks the exact final operation. A reply
word has no capability-granting semantics in this model. Showing that
descriptor lookup, independent IPC and other runtime paths respect that
distinction remains implementation work.

Ticket claims and cancellation serialize per slot. Endpoint identities
must remain unambiguous, and generation and step numbers are unbounded
naturals. An implementation must prevent old keys from becoming valid on
counter wrap or endpoint reuse. A grant check consults the live ticket.
The proof does not cover memory accesses already in flight, safe reclamation
of retained storage, or whether a particular grant was derived correctly.

Pre-emption is modelled at decision boundaries. A waiting slot can be
cancelled during external execution. The model assumes atomic publication
of decisions and owner effects. It cannot establish correct mid-hook
interrupt handling, exclusive CPU ownership in the actual scheduler,
fairness, time bounds or CPU accounting. A stalled endpoint may never
reply. Exec, WASM isolation and correspondence to Rust remain open.
