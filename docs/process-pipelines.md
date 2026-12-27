# Process-inherited message pipelines

**Design proposal · pre-implementation.** This is the working record of
the design, experiments and decisions. The existing kernel has static
chains. The experiments measured handler execution with fixed programs.
Dynamic installation, verification and scheduling remain to be built.

The idea is to let any process extend the operating environment of its
children. Each child inherits immutable chains of handlers. A parent can
prepend handlers for a child without changing its own environment or those
of existing siblings. A handler can answer a request, transform it, or pass
it along. The same mechanism supports operating system personalities and
application-defined services.

Today [calls.rs](../src/nanokern/kernel/chain/calls.rs) separates trap
decoding from a static handler list and saves a continuation index across
asynchronous calls. This proposal generalizes that model. The pseudocode
describes semantics and leaves allocation, synchronization and scheduling
details open.

## The proposal in one example

A shell launches a build inside a mount namespace. The build installs a
cache for its children. One compiler also gets a tracer. The same open
request now takes one of three paths.

```text
shell's child      ────────────────────────► namespace ─► VFS
build's child      ───────────────► cache ─► namespace ─► VFS
traced compiler    ──► tracer ────► cache ─► namespace ─► VFS
```

These are shared tails. The namespace instance survives across all three
paths. The tracer sees cache hits. The VFS sees only misses. The compiler
cannot remove the namespace or acquire a direct VFS endpoint by installing
a hook. An application can synthesize a successful response to its child,
but the resource owner still decides whether to grant a real file handle.

**Near-term priorities, equal weight.** Extract the smoltcp-backed Internet
stack from the VFS and make namespacing an optional application. Use the
[two workstreams](#two-near-term-workstreams) to discover which interfaces
nanokern actually needs. Neither requires waiting for the WASM runtime.

## Decisions at a glance

| Area | Direction | Consequence |
|---|---|---|
| Scope | Put generic message delivery in nanokern. Keep Linux policy in nanolin. | Another personality can define its own protocols. |
| Inheritance | Share immutable tails. Prepend only to authorized child entry points. | No rewiring existing children. Retain nodes while calls are pending. |
| Routing | Use one chain abstraction with configured transitions between protocols. | A filesystem extension cannot displace the ABI decoder or select an arbitrary destination. |
| Control flow | Return one decision per invocation. Opt into a separate reply callback. | No recursive interpreter calls. State across a wait is explicit. |
| Execution | Start with existing native primitives, EL0 services and one programmable EL1 backend, WASM. | Keep eBPF as a future option. No new arbitrary native EL1 plugins. |
| Trust | Verify and translate untrusted WASM in a trusted EL0 loader. Execute sealed programs in EL1. | The loader remains security critical. Only it can install executor input. |
| Admission | Require static per-invocation bounds and check composed live state before activation. | Reject otherwise valid modules when a bound cannot be proved. |
| Scheduling | Run application code outside the global lock. Schedule the caller between bounded invocations. | A long chain can pause and migrate without replay. |
| Privilege | Preserve inherited restrictions on exec. Unprivileged extensions preclude privilege gains through exec. | Privileged services authorize requests in their own environments. |
| Multiple operations | Keep the first prototype single-forward. Explore sequential subcalls with the same tail. | No arbitrary dispatch or parallel fan-out. No blanket cap on sequential work once it is schedulable. |

**Reading guide.** Sections 1–10 specify the proposed interface by example.
Sections 11–13 cover expressiveness, verification and scheduling. The
[measurements](#14-what-we-measured), [alternatives](#15-alternatives-and-costs),
[implementation plan](#16-implementation-plan) and [acceptance tests](#17-acceptance-tests)
describe how to evaluate it. The [open questions](#18-open-design-questions)
are deliberately separate from the decisions.

## 1. The world

```haskell
type Protocol = Id
type Pipelines = Map Protocol Pipeline

type Process = {
    id        : ProcessId
    authority : Authority
    memory    : AddressSpace
    pipelines : Pipelines
}

type Pipeline =
    | End
    | Hook Handler Pipeline
    | Router Handler (Map Output Protocol)

type Handler =
    | Native Primitive
    | Wasm   Instance
    | Remote Endpoint
```

Pipelines are immutable. Handlers may have mutable state. Multiple processes
can share both. A protocol identifies an entry point. Nanokern needs a way
to deliver a hardware trap to the process's designated entry point, called
`Trap` here. Linux, filesystem and network protocols belong to the personality.
The personality configures the terminal routers when it builds the initial
environment. A child can prepend hooks. It cannot replace an inherited
router, add outputs to it, or obtain an endpoint by knowing a protocol ID.

## 2. Messages

```haskell
type Message = {
    operation : Word
    arguments : List Word
    windows   : List Window
}

type Window = {
    owner  : AddressSpace
    base   : Address
    length : Size
    access : Permissions
}

type Reply = {
    result  : Word
    windows : List Window
}
```

Windows are kernel-managed capabilities to memory regions. A handler can
narrow them, pass them along, or substitute buffers it owns. The fields
describe kernel-held state. A handler cannot construct a grant by supplying
an address and an owner.

```haskell
narrow : (w : Window)
      -> (offset : Size)
      -> (length : Size)
      -> (access : Permissions)
      -> Window

    requires offset <= w.length
    requires length <= w.length - offset
    requires access ⊆ w.access

    ensures result.owner == w.owner
    ensures result.base == w.base + offset
    ensures result.length == length
    ensures result.access == access
```

## 3. Process creation

```python
def extend(pipelines, protocol, handler):
    rest = pipelines.get(protocol, End)
    return pipelines.with_entry(protocol, Hook(handler, rest))

def spawn(parent, image, authority, hooks = []):
    requires authority ⊆ parent.authority
    requires all(may_install(parent, p, h) for p, h in hooks)

    pipelines = parent.pipelines
    for protocol, handler in reversed(hooks):
        pipelines = extend(pipelines, protocol, handler)

    return Process(
        id        = fresh_id(),
        authority = authority,
        memory    = load(image),
        pipelines = pipelines,
    )
```

The first listed handler for a protocol runs first. With no new hooks,
the child shares the entire pipeline set. Otherwise it shares the tails
of the affected chains. Inheritance takes a snapshot at creation.

```python
child = spawn(parent, "/bin/sh", parent.authority,
              hooks = [(Linux, my_hook)])

assert child.authority ⊆ parent.authority
assert tail(child.pipelines[Linux]) == parent.pipelines[Linux]
```

## 4. Execution

```haskell
type Request = {
    origin    : ProcessId
    authority : Authority
    pipelines : Pipelines
    message   : Message
}
```

The kernel captures the origin, authority and routing environment at entry.
Handlers receive a view of the request and can replace its message. The
kernel retains control of the other fields.
Here `raw_trap` gives the authorized ABI adapter a scoped way to interpret
user pointers. A request never conveys access to kernel memory. Ordinary
hooks receive only the views and windows their attachment point grants.

```python
def trap(process, registers, syndrome):
    request = Request(
        origin    = process.id,
        authority = process.authority,
        pipelines = process.pipelines,
        message   = raw_trap(registers, syndrome, process.memory),
    )
    return run(request, request.pipelines[Trap])
```

## 5. Handlers return decisions

Only the dispatcher advances the chain. `Next` is a value. Constructing
two values has no effect. Returning one completes this invocation. A hook
can opt into a separate reply callback by returning `Watch(cookie)`.
The cookie holds bounded per-call data. `Watch(())` needs no user data.

```haskell
type After = Skip | Watch Cookie

type Decision =
    | Answer Reply
    | Next Message After
    | Route Output Message After    -- configured routers only

type Enter   = RequestView -> Decision
type OnReply = Cookie -> Reply -> Reply
type Frame   = (HandlerRef, Cookie)
```

A hook can reject a request with an error reply. A reply callback receives
the downstream result and can return a replacement. It cannot forward again.
The dispatcher validates the decision against the current node, including
the message's window grants, output and any requested callback.

```python
def run(request, node):
    frames = Stack()
    while True:
        if node == End:
            reply = Unhandled
            break

        action = await invoke(node.handler, Enter(view(request)))
        match validate(node, action):
            case Answer(result):
                reply = result
                break
            case Next(message, after):
                destination = node.rest
            case Route(output, message, after):
                destination = request.pipelines[node.outputs[output]]

        if after is Watch(cookie):
            frames.push((node.handler, cookie))
        request = request.with(message = message)
        node = destination

    while frames:
        handler, cookie = frames.pop()
        reply = validate_reply(await invoke(handler, OnReply(cookie, reply)))
    return reply
```

Only a hook can return `Next`. A router must name one configured output
or answer. The kernel retains the pipeline map. A short-circuit answer
unwinds just the watches already registered, in reverse order. The answering
hook has already produced its result and gets no second invocation.

`await` here describes the dispatcher waiting for one result. Native and
bounded WASM invocations return directly. For an EL0 handler the dispatcher
parks the request, cursor and frames, then resumes on completion. No native
kernel stack or WASM execution stack stays live across a downstream wait.

### Example

```python
module TimedTrace:
    def enter(request):
        log(request.message)
        return Next(request.message, Watch(now()))

    def on_reply(start, reply):
        record(now() - start, reply.result)
        return reply
```

The entry invocation finishes before any downstream hook runs. The same
instance may handle another request before this reply arrives. Each watch
therefore owns its cookie. A single mutable per-instance start time would
mix up overlapping calls. Shared instance state still needs concurrency
rules across CPUs.

### Completion and cancellation

For EL0, accepting a decision is a separate kernel operation. Issue a
fresh opaque ticket for each invocation, including reply callbacks. Bind it
to the endpoint, request generation, step and phase. Validate the sender
and atomically claim the pending step before applying any effect.

```python
def complete(sender, ticket, value):
    pending = claim_if_pending(sender, ticket)
    if pending == None:
        return Stale
    return resume_dispatcher(pending, value)
```

Cancellation competes for the same pending step. Serialize cancellation
with the dispatcher's transitions so a late completion cannot revive a
cancelled request. Release all retained frames, grants and handler references
on cancellation. Mandatory cleanup must not depend on a user callback.

Forward-only hooks add no reply frames. Each watch costs one bounded frame
and a second invocation. Reserve the maximum frame space for the path before
its first hook runs. Reject invalid decisions without skipping to the next
hook. Include both phases in the verified bound. A hook that needs to retain locals
across a wait must encode them in the cookie or explicitly managed state.

## 6. Protocol translation

Translation changes the message. The configured topology determines where
it goes. The Linux ABI decoder sits at the end of the trap pipeline with
one output, `decoded`. It requests a callback to encode the eventual reply.

```python
module LinuxABI:
    def enter(request):
        match request.message:
            case Svc(0, registers, memory):
                syscall = decode_linux(registers, memory)
                return Route(decoded, syscall, Watch(()))
            case _:
                return Answer(Unhandled)

    def on_reply(_, reply):
        return encode_linux(reply)
```

The Linux dispatcher has two configured outputs, `files` and `sockets`.
Each resolves to the head of the originating process's inherited chain,
even when a shared EL0 server performs the translation.

```python
def linux(request):
    match request.message:
        case OpenAt(dir, path, flags, mode):
            return Route(files, Open(dir, path, flags, mode), Skip)

        case Connect(fd, address):
            return Route(sockets, Connect(fd, address), Skip)

        case GetPid():
            return Answer(Reply(pid_of(request.origin)))

        case Yield():
            return Answer(yield_cpu(request))

        case _:
            return Answer(Error(ENOSYS))
```

The typed messages here are protocol-specific views over the generic message
representation. A hook on `Trap` can see the raw ABI before translation.
A hook on `Linux` always receives a decoded message. Prepending a filesystem
hook leaves both earlier stages intact.

## 7. A namespace

One module instance can own state and expose several handlers.

```python
module PidNamespace:
    state pids : Map ProcessId VirtualPid

    def linux(request):
        match request.message:
            case GetPid():
                return Answer(Reply(pids[request.origin]))

            case Kill(pid, signal):
                return Next(Kill(resolve(pid), signal), Skip)

            case _:
                return Next(request.message, Skip)

    def lifecycle(event):
        match event:
            case Created(process):
                pids[process] = allocate_pid()

            case Died(process):
                pids.remove(process)

namespace = instantiate(PidNamespace)

child = spawn(parent, "/bin/sh", parent.authority, hooks = [
    (Linux,     namespace.linux),
    (Lifecycle, namespace.lifecycle),
])
```

Lifecycle notifications need guaranteed delivery to subscribers. An earlier
handler must not be able to swallow a creation or death notification.
Creation must be visible before the first request that uses the mapping.

A mount namespace could similarly operate on filesystem messages.

```python
module MountNamespace:
    state mounts : Map Path Directory

    def filesystem(request):
        match request.message:
            case Open(dir, path, flags, mode):
                target = resolve(mounts, dir, path)
                return Next(Open(target.dir, target.path, flags, mode), Skip)

            case _:
                return Next(request.message, Skip)
```

These examples illustrate the interfaces. Complete Linux namespaces must
cover the other operations that expose or consume the same identifiers and
enforce access through resource capabilities.

## 8. Crossing authority boundaries

Continuing a request preserves its original context. Sending an independent
message to a service enters the recipient's environment.

```python
def send(sender, endpoint, message):
    requires can_send(sender, endpoint)

    recipient = owner(endpoint)
    return enqueue(recipient, Envelope(
        sender  = authenticated_identity(sender),
        message = transfer_authorized(sender, recipient, message),
    ))

def receive(service, envelope):
    return execute(
        memory    = service.memory,
        authority = service.authority,
        pipelines = service.pipelines,
        input     = envelope,
    )

def mount_service(envelope):
    require authorized(envelope.sender, envelope.message)
    return perform_mount(envelope.message)
```

The sender's hooks can affect the outgoing request. The service's own calls
run through its own pipelines. Forwarding remains bound to the originating
request's authority. A privileged service must independently
authorize any use of its own authority on the caller's behalf.

For nanolin, the proposed rule is that installing unprivileged inherited
hooks implies `no_new_privs` for the affected descendants. A setuid exec
cannot grant additional privileges under those hooks. Dropping the inherited
chain on exec would let the child shed its sandbox.

## 9. Invariants

```haskell
-- Creation cannot amplify authority.
∀ parent child.
    spawned(parent, child)
    ⇒ authority(child) ⊆ authority(parent)

-- The parent's chain at creation remains an immutable suffix.
∀ parent child protocol.
    spawned(parent, child)
    ⇒ suffix(
        parent.pipelines[protocol],
        child.pipelines[protocol]
    )

-- Forwarding preserves authenticated origin and cannot amplify authority.
∀ request forwarded.
    forwards(request, forwarded)
    ⇒ forwarded.origin == request.origin
    ∧ forwarded.authority ⊆ request.authority

-- Middleware cannot manufacture memory capabilities.
∀ handler window.
    accesses(handler, window)
    ⇒ granted(handler, window)

-- Each entry can advance the request at most once.
∀ entry.
    advances(entry) <= 1

-- Each registered watch can receive at most one reply.
∀ watch.
    callbacks(watch) <= 1

-- Receiving a message preserves the recipient's execution environment.
∀ process message.
    receives(process, message)
    ⇒ execution_environment(process) == own_environment(process)
```

Bound uninterrupted execution, outstanding tickets and live reply frames.
Translation preserves the CPU payer and never grants a fresh time slice.

## 10. Putting it together

Here `install` configures a trusted initial environment. The example uses
`spawn` with authority defaulting to the parent's authority, and `wasm`
selects an instance's handler for the indicated protocol.

```python
system = bootstrap()

linux = system.install({
    Trap:       Router(wasm(LinuxABI), {decoded: Linux}),
    Linux:      Router(remote(LinuxSupervisor), {
                    files: Filesystem, sockets: Network,
                }),
    Filesystem: Hook(remote(VFS), End),
    Network:    Hook(remote(NetworkService), End),
})

pids = instantiate(PidNamespace)
container = linux.spawn(
    image = "/sbin/init",
    hooks = [
        (Linux,      pids.linux),
        (Lifecycle,  pids.lifecycle),
        (Filesystem, wasm(MountNamespace)),
        (Network,    wasm(NetworkNamespace)),
    ],
)

shell = container.spawn(image = "/bin/sh")

build = shell.spawn(
    image = "/usr/bin/make",
    hooks = [
        (Filesystem, wasm(NegativeLookupCache)),
        (Linux,      wasm(VirtualClock)),
    ],
)

compiler = build.spawn(
    image = "/usr/bin/cc",
    hooks = [
        (Filesystem, remote(FileAccessTracer)),
    ],
)
```

The compiler inherits these paths.

```text
Trap        LinuxABI
Linux       VirtualClock → PidNamespace → LinuxSupervisor
Filesystem  FileAccessTracer → NegativeLookupCache → MountNamespace → VFS
Network     NetworkNamespace → NetworkService
```

For an `openat` call, LinuxABI translates the trap into a Linux message.
VirtualClock and PidNamespace pass it along. LinuxSupervisor translates
it into a filesystem message. FileAccessTracer sees the request even when
NegativeLookupCache answers it immediately. On a miss, MountNamespace
resolves the target and the VFS receives the resulting open request.

## 11. What fits a single forward?

Most interposition examples use five behaviours. A hook can observe a
request, filter it, transform it, wrap the downstream reply, or replace the
operation entirely. None needs arbitrary dispatch under the caller's identity.

The following examples compare behaviour. Running existing Linux programs
unchanged would also require their ABIs, attachment points and helpers.

| Linux use case | What the pipeline can do | What else it needs |
|---|---|---|
| seccomp and syscall tracing | Inspect, deny, log or emulate a call | Signals, lifecycle events and descriptor transfer for richer actions |
| fakeroot and virtual clocks | Rewrite metadata or synthesize results | Shared state and coverage of paths such as the vDSO that never trap |
| PID, mount and user namespaces | Translate identifiers, paths and replies | Lifecycle, credentials and consistent mediation of resource access |
| Cgroup device and socket hooks, LSM checks | Filter or transform a specific operation | A hook where the actual device, socket or resolved object is available |
| FUSE and fanotify permission checks | Delegate a filesystem request or decision | Filesystem protocol, object handles and lifetime rules |
| inotify and lifecycle monitoring | Observe events | Independent delivery to subscribers, including when another hook answers early |
| Netfilter and XDP | Filter or rewrite packets | Packet pipelines and explicit transmit or redirect operations |
| kprobes, uprobes and scheduler extensions | Observe only events exposed as messages | Separate instrumentation or scheduling primitives |

For example, a hook on `Open` can rewrite a pathname. A read through an
existing descriptor or a page fault on a mapping can access the same file
without passing through `Open`. Mandatory policy belongs at a boundary that
mediates every relevant access. An outer tracer that must see every attempt
also needs an observation point before any hook can answer.

### Where the model falls short today

The [current filter](../SPEC.md#L780) is inherited and runs before syscall
endpoints. The [personality](../src/nanokern/kernel/chain/calls.rs) still
chooses a static handler list. An ordinary process cannot yet install the
independent chains shown above. Even with that feature, several cases need
more than a request and a reply.

**The caller and the resource can have different histories.** A process
opens a file, duplicates it, then passes a descriptor to a sibling over
[SCM_RIGHTS](../SPEC.md#L682). Which hooks see a read by the recipient?
The recipient's tracer should see its syscall. A policy attached to the
open file must still govern the object. A watch on the inode may belong to
a third process. None of these relationships can be recovered from the
recipient's ancestry alone.

**A check can precede a rewrite.** Suppose a filter allows an open of A,
then a later hook rewrites A to B. The filter observed a true statement
about the request at its position. It established nothing about the object
eventually opened. If policy constrains the effect, check the resolved object
at the resource owner and use that same resolution for the operation.
Test this even when a shared pathname buffer changes during a wait.

### Events without a syscall

Any service can originate a message. For each event identify its producer,
who may change the outcome, and who needs independent notification. Only
an operation that produces no event at all needs another observation point.
Single-stepping, arbitrary instruction probes and scheduling policy still
require their own control primitives.

### Inherited state and compatibility adapters

Inheritance applies to both behaviour and state. A pipeline answers
“who handles this operation?” An inherited resource binding answers
“which object does this process use?” A clock is a good test of the second
question. Start with a nanolin-owned clock binding alongside its existing
namespace records. Reuse ordinary mappings and lifecycle delivery. Add a
generic kernel binding mechanism only if independent services need one.

**Time.** A clock read can be a local computation. Linux
[time namespaces](https://man7.org/linux/man-pages/man7/time_namespaces.7.html)
offset monotonic and boot time while leaving wall time unchanged. Its
[vDSO](https://github.com/torvalds/linux/blob/master/lib/vdso/gettimeofday.c)
applies those offsets locally. Give nanolin an inherited clock configuration
consumed by both [the vDSO](../src/nanolin/core/vdso/time.c) and explicit
clock calls. Translate absolute deadlines back to the underlying clock.
An optional wall-time offset could support tests. For arbitrary interception
use a vDSO variant that forwards selected reads to the syscall pipeline.
This still exposes raw counter reads unless EL0 counter access is controlled
separately. Keep scheduler time independent. A page updated by the clock
owner and mapped read-only by clients can support changing offsets without
intercepting each read. Static offsets can use the existing loader path.
Changing clock rate also requires reconciling already pending timers.

**File events.** Mount namespaces determine resolution and visibility.
The VFS can issue an access decision before an operation and publish a
change notification after it commits. For each authorized subscriber,
filter or translate its own copy. One observer cannot suppress another's
event. Reuse [existing inode watches and host notifications](../SPEC.md#L376).
A CPU store into an already writable shared mapping may produce no VFS
event. [Linux inotify](https://man7.org/linux/man-pages/man7/inotify.7.html)
has a similar limitation. If needed, specify a separate dirty-page or
writeback event with explicit granularity and timing.

Try a nanolin-only experiment first. The VFS already
[compares cached pages with backing data](../src/nanolin/core/vfs/cache.rs#L230).
When a comparison succeeds and differs, report the affected object and
range after successful writeback. A failed comparison is inconclusive.
Exclude private mappings. This misses transient changes and memory-only
objects, and cannot identify a particular store or writer. Distinguish
observed differences from first-write faults, durability and exact changes.
If earlier notice proves useful, evaluate an opt-in generic first-write
notification for watched shared pages, including alias and rearming costs.

Publish richer facts before the compatibility adapter. Give native consumers
the additional event. A Linux-compatible inotify view can omit it without
suppressing ordinary write or close events. Test the same workload through
both views. Once events are discarded at the source an adapter cannot
recover them.

**Signals.** Distinguish a sender's request from a pending signal and the
recipient's delivery. The [signal supervisor](../SPEC.md#L704) can originate
delivery messages for timers and faults too. Keep mandatory stop, kill and
teardown under trusted control. Expose independent observations of these
events without allowing a subscriber to veto them.

**Virtual devices.** Physical device instrumentation is outside the initial
scope. [Runner-provided devices](../src/nanokern/kernel/machine/device.rs)
still issue interrupts and share memory. A driver can expose a completion
message after acknowledging an interrupt. Keep interrupt handling, scheduler
wakeups and memory ownership independent of application hooks.
The [runner](../src/runner/macos/Block.swift) backs the virtual block
device. The [native EL0 driver](../src/nanokern/guest/block.rs) understands
the device protocol. Nanolin owns Linux descriptor, readiness and socket
semantics. Use existing waits, grants and IPC first. A new EL1 primitive
needs a concrete operation that an authorized service cannot safely observe
or perform in EL0.

**Existing Linux behaviour has gaps independent of middleware.** The
[device BPF stub](../SPEC.md#L672) stores programs without enforcing them.
[User namespace maps](../SPEC.md#L714) do not drive permission checks in the
documented guest mode. [Network rules](../SPEC.md#L730) operate on flows
and datagram exchanges. Merely moving those implementations behind a new
interface preserves their limitations.

A useful next experiment is to attach the same handler interface to two
different owners, a process and an open file. Pass the file to a sibling,
close the original descriptor and exit the sender. Check that the
recipient's tracer follows the recipient, the file policy follows the open
file and the last close releases its state. Keep this separate from the
initial process-only milestone.

### Explore namespaces as an optional application

Split nanolin by what a workload chooses to run. A base environment can
offer a single process view, filesystem root and network context. A launcher
can derive a different view for its children without exposing the Linux
namespace management API to them. A separate compatibility adapter can
offer that API to an unmodified container runtime.

```text
ordinary compiler     → base nanolin
isolated compiler     → launcher selects private resources → base nanolin
container runtime     → Linux namespace adapter → same resource operations
```

These are deployment choices. Selecting a resource at setup need not add
a handler call to every subsequent operation. An optional application can
act as a launcher, own long-lived state or install hooks where needed.

| Owner | Responsibility |
|---|---|
| Nanokern | Deliver messages, retain grants and isolate execution. |
| Base nanolin services | Own tasks, files and sockets. Resolve operations against the selected resources and enforce authority. |
| Namespace application | Create, share and select views within delegated authority. Maintain mappings and subscribe to lifecycle events where needed. |
| Linux namespace adapter | Interpret namespace flags on clone, unshare and setns, and expose namespace handles through procfs. |

The split has to respect [existing ownership](../SPEC.md#L710). A socket
keeps the network context in which it was opened. A mount view must govern
actual path resolution. PID translation reaches signals, waiting, terminal
groups, locks, peer credentials and procfs. Moving only the syscall names
would leave most of the implementation in place.

The [UTS experiment](../src/nanolin/ext/core/uts.py) separates reading a
machine name from managing a namespace. The launcher can supply a fixed
view with `guest.py --fixed-hostname orchard PROGRAM`. Descendants inherit
it across fork and exec without a UTS handle. The default Linux adapter
adds a namespace ID, shared updates, copies and joins. [Guest tests](../tests/python-namespaces.py)
exercise both modes, including a worker sharing and then unsharing a name.
The supervisor must reject disabled clone flags before fork because the
dispatcher receives the fork notice after the child has been created.

Pair this with the network context test below. Try a private mount
view to test a real authority boundary. Require an unmodified guest tool to
exercise the Linux API separately. Compare the same base image with and
without each adapter, measuring loaded code, resident state and extra calls
on unrelated paths.

Make selection explicit at launch. An absent adapter must reject unsupported
requests predictably, including optional flags on otherwise supported calls.
Never acknowledge isolation that was not established. Installing a mandatory
restriction binds the affected subtree. Losing its provider cannot restore
the default view.

### Optional subsystems as independent services

A subsystem can own the entire operation. Its endpoint holds the state,
accepts requests and produces replies or notifications. A Linux adapter
packages those operations as syscalls. Middleware remains available for
clients that need to observe or alter the requests. For example, a build
can omit an Internet stack while keeping local pipes and Unix sockets.

Two reasons justify investigating a split independently. A cohesive service
may be useful to other personalities even when nearly every deployment uses
it. A rarely used feature may save substantial code or state when omitted.
Measure usage against representative workloads. For tightly coupled code
consider optional packaging in an existing service before adding an IPC hop.

| Candidate | What could leave the base | What has to cross the boundary |
|---|---|---|
| [System V message queues](../src/nanolin/ext/ipc/sysv.py) | Queue IDs, message selection, waiting senders and receivers | IPC namespace identity, credentials, data transfer, cancellation and namespace teardown |
| [Pseudoterminals](../src/nanolin/core/vfs/pty.rs) | Terminal buffers, line discipline and terminal-specific ioctls | Descriptor lifetime, readiness, sessions, foreground groups and signals |
| [Internet networking](../src/nanolin/core/vfs/net.rs) | TCP/UDP stack and packet processing | Socket handles, readiness, buffer grants and network context |
| [Network filtering](../src/nanolin/ext/net/guest_nat.py) | Rule management and connection decisions | Network events and a trusted way to enforce mandatory decisions |
| [Overlay volumes](../src/nanolin/core/vfs/overlay.rs) | Layer lookup and copy-up policy | Authorized backing volumes, stable object identity, rename and invalidation |

Select providers when constructing the environment. Dispatch directly to
the owner of a syscall family or object. An omitted subsystem should add no
per-process tables, background work or catch-all handler on unrelated
requests. A configured but dormant provider could start on demand if the
startup and failure semantics are explicit.

System V message queues are a later candidate. They use queue IDs, so an experiment
can avoid designing a general remote file descriptor protocol. Run an
unmodified sender and receiver with the provider installed. Test a blocked
receiver interrupted by a signal, queue removal and isolation across IPC
namespaces. Omit the provider and check the unsupported-call result and
actual memory savings. Leave shared memory and semaphores alone until each
has a reason to move.

## 12. One decision per invocation, several operations per request?

The baseline above allows one downstream operation per hook per request.
Keep one decision per invocation even if we relax that restriction. An
optional extension could let a handler request a subcall and decide what
to do when it finishes. Each decision still consumes its own ticket once.

```haskell
type Step = Answer Reply | Next Message After | Call Message Cookie
type OnResult = Cookie -> Reply -> Step
```

`Call` starts at the same inherited tail as `Next`. It saves the tail and
cookie in a dispatcher frame. When that subcall completes, the dispatcher
pops the frame and invokes `on_result`. A final `Next` simply forwards the
last operation. Ordinary `on_reply` remains a reply-only callback.

```python
module SearchPath:
    def enter(request):
        return Call(Lookup(first, request.name), copy_name(request.name))

    def on_result(name, reply):
        if reply == Error(ENOENT):
            return Next(Lookup(second, name), Skip)
        return Answer(reply)
```

The directories must already be authorized. The saved name is a bounded
snapshot so the second lookup uses the same bytes. This example illustrates
fallback lookup only. A complete overlay also has to represent deletions.

Sequential subcalls allow fallback, a retry after a known failure, or a
read followed by a write. The handler returns before its tail runs. No
interpreter re-entry or concurrent branches are required. Earlier hooks see
one logical request. Later hooks see each subcall. This matters for auditing
and policy. A syscall-level hook must not turn a permission to read into
permission to write. Check each effect at the resource boundary.

The cost is partial completion. A read can advance an offset before a write
fails. A timeout does not establish that a write had no effect. Cancellation
can stop future steps but cannot roll back completed effects. A handler must
define which result and resources survive each failure. Independent EL0
service calls remain an alternative when the service owns the resources.

## 13. Verify before execution

Reject an EL1 WASM hook when we cannot prove a conservative work bound.
A valid program may fail this test. The goal is to discover that during
development, before a rare input can exhaust fuel after a downstream write.
Keep [Wasmi fuel](https://docs.rs/wasmi/2.0.6/wasmi/struct.Config.html#method.consume_fuel)
as a backstop for unexpected work. Exhaustion during an admitted invocation
indicates a defect in the bound, its enforcement or the runtime.

### Build and load

Ship the same verifier as a build tool and a library in the trusted EL0
loader. Run it on the final WASM artifact, including compiler-generated
helpers. Pin the target profile, translator version, host ABI and cost
model. Report the failing export, instruction or call path and the bound
that could not be established. The loader independently verifies the exact
artifact it translates and seals. A build report grants no authority.

```python
def verify_module(wasm, profile):
    module = validate_wasm(wasm, profile.features)
    summary = prove_bounds(module, profile)
    require summary.within(profile.module_limits)
    return summary

def prepare_wasm_hook(hook, profile):
    artifact = immutable_snapshot(hook.bytes)
    summary = verify_module(artifact, profile)
    executable = trusted_translate(artifact, profile)
    return bind(executable, summary, hook.grants)

def install_wasm_hooks(parent, hooks, profile):
    require all(authorized(parent, h) for h in hooks)
    verified = [prepare_wasm_hook(h, profile) for h in hooks]
    candidate = compose(parent.pipelines, verified)
    require candidate.peak_live_state <= profile.request_capacity
    require candidate.max_uninterrupted_work <= profile.dispatch_limit
    return seal_for_child(candidate)
```

This sketches the WASM admission checks. Installation also checks authority
and binds verified summaries to immutable executable instances. A failed
extension leaves the inherited environment intact.

Start with acyclic control flow and direct calls, fixed memory, bounded
imports and bounded operand and call stacks. Reject unresolved indirect
calls, recursion, blocking imports and variable-size operations without
proven limits. Count repeated calls even in acyclic code. Later accept
loops when the verifier can prove their bounds. An author's annotation
alone is insufficient. [Wasm-WCET](https://sys.cs.fau.de/publications/2026/seidler_26_rtas.pdf)
and [eBPF loop verification](https://docs.ebpf.io/linux/concepts/loops/)
are useful precedents.

### Bound uninterrupted work at installation

Five layers each issuing three subcalls can reach the endpoint 243 times.
The important question is how long the kernel must keep running before
another task can make progress. Today [dispatch](../src/nanokern/kernel/kernel.rs)
holds the shared lock across normal handler execution. An inline chain
running entirely there needs a bound on the whole uninterrupted stretch.
Include dispatcher overhead, subcalls and reply callbacks in that bound.

### Run hook code outside the shared lock

The proposed WASM interface accepts a request view and returns a decision.
It need not borrow the scheduler. Split dispatch into three phases.

```python
def step(ticket):
    with shared_lock:
        job = prepare(ticket)  # Claim step, snapshot inputs, retain instance

    decision = execute_bounded(job.instance, job.inputs)

    with shared_lock:
        account(job.payer, job.cost)
        if still_current(ticket):
            apply_checked(ticket, decision)
        else:
            discard(decision)
        release(job)
```

The sketch assumes execution errors become decisions and cleanup always
runs. End all borrows of scheduler, process and CPU records before unlocking.
Keep request storage alive until the invocation returns, even on cancellation.
Start with copied arguments and private scratch space. A live memory window
needs independent lifetime and aliasing rules. Pinning a page alone cannot
prevent concurrent writes. Discarding a stale result cannot undo writes
already made by the hook.

For a stateful WASM instance, claim exclusive use for one invocation. Queue
contenders without spinning under the shared lock. Release the instance
before waiting for a downstream result. Unrelated instances can run in
parallel. A shared instance can still serialize a workload.

[The SMP code](../src/nanokern/kernel/machine/smp.rs) masks IRQs throughout
a trap. Releasing the shared lock lets other CPUs make progress while the
local CPU can still delay a timer or address-space stop. Avoid holding
`smp::local` across the interpreter too. A remote visitor holding the
shared lock can wait for that guard, indirectly blocking the whole system.

### Schedule the caller's continuation

Use the existing [elastic scheduling model](elastic-scheduling.md). macOS
schedules vCPU threads. The optional host coordinator limits how many vCPUs
can dispatch work. Nanokern chooses a runnable guest thread within that
capacity. A thread can resume in user code or at a pipeline cursor. Count
the thread once and preserve its payer across subcalls. A blocked request
waiting for a service consumes no runnable slot.

Make each returned decision a scheduling point. Record the result once,
then check for pending interrupts, stop requests, capacity withdrawal and
slice expiry before running another hook. Save a resumable cursor and
reply frames with the thread. A withdrawn vCPU must detach before the
guest acknowledges the smaller capacity. A later CPU resumes at the next
step without replaying effects. Cancellation invalidates a ticket. Losing
a CPU does not cancel the request.

The current [EL1 IRQ vector](../src/nanokern/kernel/entry.S) only knows
how to leave the idle wait. Keep IRQs masked during short verified steps
in a first implementation. Add a real pending-interrupt check and service
path at the boundary, including the CPU 0 capacity interrupt. Checking the
current width alone misses a change that has yet to be delivered. If
measured interrupt latency warrants it, add an EL1 interrupt path that
saves and restores interrupted execution and defers rescheduling until a
safe point. Full mid-hook preemption would need resumable interpreter state.

Keep elapsed deadlines separate from CPU service. The current
[slice accounting](../src/nanokern/kernel/sched/ready.rs) uses elapsed
counter ticks, which can include time the host descheduled the vCPU. A
verified work bound cannot guarantee wall-clock latency. Measure capacity
withdrawal latency, timer delay and useful throughput under host contention
before changing the accounting model.

Under that design, sequential subcalls can reuse frame space. There is no
intrinsic need for a separate maximum number of forwards. The scheduler
can pause a large request without failing it halfway through. Bound live
state independently, including retained windows and outstanding tickets.
An endless series of bounded callbacks can still prevent that request
from completing. If a protocol promises finite completion, require its
callback transitions to make provable progress as an additional condition.

### What the bound covers

Reserve the admitted request's frame and scratch space before any hook
runs. If capacity is unavailable, wait or reject at entry. Use a cost model
that upper-bounds the installed executor's charges, including host work.
The guarantee covers metered kernel work. It leaves wall-clock latency
and semantic success open. An EL0 endpoint may block, a memory access may
trap, and an operation may fail after earlier effects. Keep cancellation,
deadlines and error handling explicit. A resource bound provides no
rollback guarantee.

## 14. What we measured

The Apple silicon microVM experiment ran Wasmi 2.0.6 and a modified
`rbpf` 0.3.0 interpreter in the same EL1 image. Values are median
additional nanoseconds per request above a paired empty trap, rounded to
the nearest nanosecond. The empty trap itself took about 110 ns. Each
column is the whole chain. Each stage received the preceding result.

| Workload | 1 stage | 3 stages | 5 stages |
|---|---:|---:|---:|
| WASM identity | 59 | 174 | 288 |
| eBPF identity | 38 | 114 | 181 |
| WASM table lookup | 62 | 191 | 317 |
| eBPF table lookup | 49 | 148 | 241 |
| Alternating lookup, WASM first | 61 | 182 | 293 |
| EL0 forwarded lookup | 209 | 654 | 1,094 |
| WASM stateful message | 73 | 225 | 377 |
| eBPF stateful message | 115 | 355 | 592 |

The lookup used a separate 256-byte table per stage. The stateful test
passed eight words, incremented a private counter, selected a key and
looked up the result. It had no equivalent EL0 measurement. Three guest
runs each randomized 23 rounds of 4,096 requests per case. Checks covered
all input bytes, each timed block's final result and per-stage counters.
WASM used translated Rust fixtures with fuel enabled. Hand-encoded eBPF
used a fixed stack, runtime memory checks and an instruction budget.

The matched WASM kernel image occupied 445,696 bytes. Adding eBPF and the
extra harness took it to 464,008 bytes, a difference of 17.9 KiB. A separate
size-oriented split Wasmi build occupied about 306 KiB for the whole image.
Those figures include the kernel. They do not isolate interpreter size.

**Interpretation.** Small interpreted hooks look worth testing. eBPF won the
smallest cases and WASM won the stateful case. Neither establishes a general
winner. The fixture loader bypassed normal module construction for known
programs. No production verifier, loader boundary, window management,
dynamic hook lookup, reply unwinding or contention costs were measured.
The temporary harness is outside this tree. Rebuild a reproducible benchmark
before using these numbers to justify moving any production path into EL1.

## 15. Alternatives and costs

| Considered | Benefit | Cost and disposition |
|---|---|---|
| One flat list starting at the hardware trap | Cheapest representation | Every extension must understand raw registers or depend on its position. Keep distinct protocol entry points. |
| Separate syscall and message engines | Clear place for the Linux translator | Duplicates inheritance and continuations. Use the same mechanism at both levels. |
| Callable `next()` with suspended WASM stacks | Natural wrapper syntax and retries | Re-entry, live interpreter state and double invocation. Prefer returned decisions and bounded cookies. |
| EL0 for every extension | Existing isolation and flexible blocking code | A switch for each small handler. Keep EL0 as the general service path and the performance baseline. |
| Full Wasmi in EL1 | Uses the ordinary module loader | Adds parsing and translation to privileged code. Keep both in trusted EL0. |
| Untrusted translation plus a new internal bytecode verifier | Could remove the translator from the trusted base | Must re-establish every executor invariant across upgrades. Trust Wasmi's translator and verify the input WASM. |
| eBPF alongside WASM | Compact interpreter and fast small filters | Second verifier, ABI and execution environment. Linux compatibility also needs Linux-specific attachment points, helpers and maps. Defer until a real consumer needs it. |
| Fuel as the sole limit | Admits general loops | May interrupt after effects. Require a build-time proof and repeat it at load time. |
| Fully preemptible EL1 | Shorter interrupt latency during a long hook | Requires interrupt-safe kernel state and resumable interpreter execution. Measure bounded safe points first. |

### Memory transfer choices

Start with register messages and copy only explicitly requested byte ranges.
An EL0 handler that only observes metadata should pay no payload copy.
For data, distinguish reading a snapshot, forwarding replacement bytes and
copying a result back to the caller. Validate the destination grant at
completion. A handler's scratch buffer can be reused after the kernel has
captured the replacement or after an explicit release.

Mapping an arbitrary sub-page range into another process can expose
unrelated bytes. Consider direct grants for dedicated pages and copy-on-write
snapshots for reusable page-backed buffers after measuring the costs of
faults, pinning and invalidation. Until then use copies. For WASM, expose
checked window operations through bounded imports. Ordinary linear memory
does not by itself provide arbitrary scoped access to caller pages.

### Trust boundary for the split runtime

The hook author and their Rust or C compiler can be untrusted. The EL0
loader, Wasmi translator, executor, kernel installation path and host
functions are trusted. The experiment used a private Wasmi integration.
Its internal instruction encoding is version-specific. Resolve any references
through trusted bindings, pin compatible executor features, and seal code,
entry points, frame sizes, memory layout, import grants and cost summaries
together. Never accept arbitrary user-supplied internal instructions.
Reject mismatches before publication. Revalidate original WASM on upgrade.
If the split cannot preserve the executor's assumptions, keep that handler
in EL0 until the integration is sound.

## 16. Implementation plan

### Two near-term workstreams

#### First increment — make network inheritance explicit inside the VFS

Start where both workstreams already meet. Keep one EL0 process, the current
wire format, the existing Linux ABI and the existing smoltcp implementation.
No new nanokern primitive, WASM engine or general pipeline registry is
needed for this experiment.

1. **Lock down the behaviour.** [The network tests](../tests/python-networks.py)
   cover separate loopback listeners, thread-local selection, fork, exec
   and setns. The transfer test passes a listener and an unconnected socket
   from A to B. After the creator exits, the passed socket reaches A and a
   fresh socket reaches B, with distinct replies at the same address.
2. **Name the existing boundary.** [NetworkContext](../src/nanolin/core/vfs/network_context.rs)
   wraps the existing wire identifier. The module handles selection,
   inheritance, thread overrides and cleanup. The identifier grants no authority.
3. **Pass context into socket creation.** The Linux adapter now resolves the
   calling thread's context for Internet, Unix and netlink sockets. The
   socket keeps it through duplication and transfer. Pathname resolution
   and the scope of abstract Unix names remain unchanged.
4. **Extract one operation end to end.** The [in-process UDP provider](../src/nanolin/core/vfs/udp.rs)
   creates a socket lazily at bind and accepts byte slices and IP endpoints.
   It lends the head packet until the adapter consumes it, so a failed copy
   or peek leaves it queued. Readiness distinguishes an empty datagram from
   an empty queue. Linux flags, guest pointers, descriptors, port selection
   and policy remain in the adapter. TCP and UDP share the packet pump.
5. **Hide TCP sockets.** The [stream provider](../src/nanolin/core/vfs/tcp.rs)
   opens outbound and inbound streams, reports state and queue sizes,
   and handles FIN and reset. Copy callbacks borrow a contiguous portion of
   a ring. A failed copy commits zero bytes. The adapter decides when to
   retry, what Linux error to report and which events to deliver.
6. **Provision private loopback at launch.** Two sibling launchers can each
   run `guest.py --private-network PROGRAM`. The VFS assigns each tree
   its own context before the first exec. Neither dispatcher needs to
   replace the VM's shared routing table. The [launch test](../tests/python-networks.py)
   binds identical TCP, UDP and abstract Unix addresses concurrently and
   verifies communication with each tree's own descendants across exec.
   One launcher also fixes its hostname. The other leaves UTS mutable.

**Provenance travels separately.** The [VFS](../src/nanolin/core/vfs/provenance.rs)
retains the image that created an Internet socket and the one that connected
it. An accepted socket retains the listener creator and acceptor. A policy
can also ask who is calling now. These may be three different processes in
different networks. Each image carries its kernel thread-group ID, exec
generation and executable device/inode when known. Fork captures the
parent's image then and there. Later execs and exits leave those snapshots
intact. This is a record of actors at specific events, not a full exec log.

During a pending network decision, use `guest_nat.provenance(group, key=key)`.
The key identifies the staged open file and its serial. The caller is the
prospective connector before a connection exists. A live descriptor lookup
with `fd=fd` is a snapshot and can race with descriptor reuse. Both queries
are optional and restricted to the bound dispatcher. Policies requiring
provenance must reject unavailable identity. No lookup runs in smoltcp.

Both experiments inherit the calling thread's selection. They differ in
when it matters. A socket captures a network once, while uname reads the
current view on every call. Keep these choices explicit as more providers
move behind interfaces.

#### Longer-term targets

**Internet stack.** The [VFS crate](../src/nanolin/core/vfs/Cargo.toml)
links smoltcp directly. [net.rs](../src/nanolin/core/vfs/net.rs) wraps the
loopback link and socket sets. [inet.rs](../src/nanolin/core/vfs/inet.rs)
still drives the packet pump, maintains the listen backlog and implements
Linux socket behaviour. It and [topology.rs](../src/nanolin/core/vfs/topology.rs)
still use smoltcp wire addresses.

1. Define a small in-process provider interface around socket operations
   and readiness changes. Move transport state, packet pumping, clock input
   and buffer ownership behind it. Keep implementation types private. Pass
   an opaque network context at socket creation. Keep syscall decoding,
   descriptor tables, duplication, descriptor passing and poll integration
   with the Linux adapter and VFS.
2. Make the provider independently buildable. Demonstrate a VFS build
   without smoltcp that still supports files, pipes and Unix sockets.
   Update the [architecture test](../tests/test_architecture.py) to check
   the new dependency boundary. Measure image size, reserved address space
   and resident memory separately.
3. Compare colocated and separate EL0 deployments before choosing a default.
   Prototype asynchronous readiness and batched data transfer. Avoid an IPC
   round trip for each internal packet or TCP state transition.

**Namespace application.** Fixed UTS and private loopback now share a
mask of disabled Linux creation flags. The [dispatcher](../src/nanolin/ext/process/guest_namespaces.py)
still loads the management code. The next step is to make that code
optional while retaining [network inheritance](../src/nanolin/core/vfs/network_context.rs).
Keep abstract Unix names isolated even when Internet networking is omitted.

**Joint acceptance test.** Bind the same loopback address and port in two
independent network contexts. Show that connections reach the correct peer.
Move one thread to the other context and create a new socket. Its old
socket must retain its original context, including after transfer to a
sibling with SCM_RIGHTS and exit of the creator. Check readiness, last
close and context reclamation. Run [TCP/UDP](../tests/python-inet.py),
[network namespace](../tests/python-networks.py) and
[Linux socket](../tests/linux-net.c) coverage in their supported modes.

This is a test of independent composition. The provider should work with
one default network and no namespace application. The namespace application
should be useful with no Internet provider. Their integration should require
no Linux-specific EL1 operation.

### Pipeline implementation sequence

Each phase should leave the existing static environment usable. Keep the
new path opt-in through the prototype. A failed installation leaves the
parent and existing children unchanged. Failure of an active mandatory
hook must never silently fall through to a less restricted endpoint.

### A. Establish the baseline and an explicit pipeline cursor

- Capture current guest behaviour, latency distributions, image size,
  scheduler lock hold times and host CPU use. Check both Linux service
  modes and native applications.
- In [calls.rs](../src/nanokern/kernel/chain/calls.rs), adapt today's
  handler slices and continuation index to an explicit request cursor.
  Preserve existing `enter`, reverse `exit`, cancellation and pending
  semantics through an adapter. Keep trusted fault handling, supervisor
  checks and resource reclamation independent of suppressible user hooks.
- In [kernel.rs](../src/nanokern/kernel/kernel.rs), separate the immutable
  pipeline root from per-thread request state. Retain a snapshot across
  waits. Reference-count or otherwise safely reclaim nodes, instances,
  endpoint bindings and pending frames after the last user disappears.

### B. Prove inheritance with EL0 handlers first

- Extend the [server ABI](../src/nanokern/abi/ipc.rs) and
  [events](../src/nanokern/abi/events.rs) with versioned installation,
  delivery, decision, cancellation and lifecycle operations. Use opaque
  handles and checked wire lengths. Provide a small client library for
  deriving a child environment and spawning under it.
- Update [server.rs](../src/nanokern/kernel/chain/server.rs) and
  [supervisor.rs](../src/nanokern/kernel/chain/supervisor.rs) to support
  multiple pending callers and per-invocation tickets. Define what happens
  when a handler exits, a caller is killed, or a supervisor restarts a call.
  Do not reapply an already committed operation.
- Have the trusted spawn path install the child snapshot before first
  execution. Preserve it through fork and exec. Specify thread-group
  behaviour for clone. Keep lifecycle delivery separate from request
  interception. Enforce the privilege rule in every supported exec path,
  including [nanolin's host service](../src/nanolin/ext/process/lifecycle.py).
- Exercise two independent parents, a shared tail and a nested tracer
  against a synthetic protocol before exposing raw Linux memory.

### C. Add safe scheduling boundaries

- Extend [ready queues](../src/nanokern/kernel/sched/ready.rs) and
  [capacity control](../src/nanokern/kernel/sched/capacity.rs) to resume
  either user registers or a pending pipeline step. Preserve payer, slice,
  blocked state and host demand counts. Keep the existing host interface
  unless measurements show it lacks information.
- Implement prepare, execute and commit with explicit ownership. Add
  pending interrupt service and stop handling between bounded steps.
  Exercise migration, teardown and address-space invalidation before
  enabling any application-supplied EL1 code.

### D. Admit verified WASM

- Build a shared verifier library, command-line tool, trusted EL0 loader
  and minimal EL1 executor adapter. Start with integer operations, a fixed
  instance memory, no allocation during invocation and bounded imports.
  Check the final artifact from a real Rust build in CI.
- Provide explicit state-sharing choices. Serialize a shared instance
  for one invocation. Never hold it across downstream waits. Define how
  traps affect partially updated state before relying on a module for policy.
- Put resource limits in [limits.rs](../src/nanokern/limits.rs), documenting
  memory, time and exhaustion behaviour. Measure code, state, scratch,
  frame and ticket costs separately. If the kernel image layout changes,
  update the linker, kernel, runner and [SPEC.md](../SPEC.md) together.

### E. Integrate nanolin and evaluate existing shortcuts

- Adapt [the Linux personality](../src/nanokern/kernel/personality/linux.rs)
  and [routes](../src/nanokern/abi/routes.rs) to configure the initial
  topology. Begin with one register-only call. Add scoped filesystem
  messages next. Keep ABI knowledge and syscall-specific grants in nanolin.
- Preserve native scheduling. Derive local yield eligibility from the
  installed chain. A shortcut must not skip a newly installed handler,
  accounting or a pending supervisor check.
- Use [the existing answer cache](../src/nanokern/kernel/chain/answers.rs)
  and [VFS policy](../src/nanolin/core/vfs/resolve.rs) as a replacement
  experiment. Require equivalent invalidation, namespace separation and
  measurable workload benefit before retiring the existing path.
- Update architecture, ABI and user documentation when behaviour ships.
  Run `./boot` on Apple silicon after code changes and check guest output
  and exit status. Keep an EL0-only baseline for each performance claim.

## 17. Acceptance tests

| Exercise | Required observation |
|---|---|
| Fork siblings, extend one, then fork a grandchild | Only the intended subtree sees the added handlers. In-flight calls retain their original tail. |
| A watches, B forwards, C watches, D answers | Entry order A B C D, reply order C A. No interpreter stack survives a hop. |
| Race reply, cancellation, duplicate ticket and handler death | One terminal outcome, no stale grant, leaked frame or repeated effect. |
| Attempt an unauthorized output, direct VFS send or widened window | Reject the operation. A synthetic success cannot create a usable resource. |
| Exec a setuid or file-capability image under unprivileged hooks | No privilege gain. Inherited restrictions remain. Independent privileged services keep their own pipelines. |
| Submit a recursive module, oversized path or mismatched sealed image | Reject before activation. An existing environment continues to work. |
| Run concurrent calls through one shared module | Counters and reply cookies stay associated with the right requests. Unrelated instances progress. |
| Shrink host capacity during a long chain and restore it | Retiring CPUs detach before acknowledgement. Resume without replay, fresh slice or double-counted demand. |
| Trigger a timer, address-space stop and caller death during a hook | Bounded delay, safe teardown and no commit to a reused process slot. |
| Compare native, EL0 and WASM chains of 1, 3 and 5 stages | Check output and effects first. Report p50/p99, CPU time, lock hold time, interrupt delay, image size and peak live memory. |

**First pipeline milestone.** A parent installs an EL0 tracer for one child. That
child adds a second hook for a grandchild. Both share a terminal service.
Demonstrate transformed input, a short-circuit answer, reverse replies,
sibling isolation and safe cancellation. This tests the main architectural
claim independently of the Wasmi integration.

### Showcase experiment — how much of 35 years of Linux machinery do we need?

The hypothesis is that several independently evolved Linux interfaces share
enough machinery for one inherited pipeline model to support their useful
behaviours. The test is whether independently written extensions compose
under an unchanged kernel while preserving the guarantees people rely on.

Run a real build twice in sibling process trees. Give one tree the ordinary
environment. In the other, a launcher restricts access to an input directory,
a build tool mounts a generated header, and a compiler wrapper records which
files the compiler actually reads. Run the same unmodified compiler binary
in both trees. Make the generated header change an observable value in the
output. Run the binaries and show the difference alongside the trace.

| Behaviour to demonstrate | Linux reference point | Evidence to publish |
|---|---|---|
| Record attempted calls and results | A subset of strace | Compare arguments, failures and return values for the fixture. Move the tracer across the filter and explain which denials it sees. |
| Deny selected syscalls in descendants | seccomp filtering | A grandchild still gets the denial after exec. Its unrestricted sibling succeeds. |
| Present a private filesystem view | Mount namespaces | The same absolute path resolves differently in each tree. Check relative paths, directory handles and symlinks. |
| Serve a generated file from a process | A subset of FUSE | Exercise open, stat, read, seek, close and service failure with the real compiler. |
| Enforce a resource restriction | Filesystem access policy | Test direct service sends, aliases, inherited descriptors and mappings. State exactly which previously granted rights remain valid. |

Build each extension against the public interface in isolation. Publish
the kernel image hash, each module's source, the Linux comparison setup,
expected outputs and the tests that failed. Change one parent's pipeline
and rerun without rebuilding the kernel or teaching the other modules
about the change. Measure the unextended baseline and each added layer.

Count the code and authority that moved into services, loaders, protocol
adapters and shared helpers. Record every new privileged operation required
by the second and subsequent extensions. If each needs a bespoke kernel
escape hatch, the experiment has located complexity rather than removed it.

Keep three claims separate. A workload can behave identically, a security
guarantee can hold against hostile descendants, and an existing Linux tool
can run unmodified. Each needs its own evidence. Passing the build alone
establishes only the behaviour exercised by that build.

## 18. Open design questions

- Should sequential `Call` be available to every hook, limited to designated
  protocols, or left to services? Which real workload needs it first?
- Can we maintain the split executor through a supported Wasmi interface?
  If a downstream patch is necessary, who reviews the trusted boundary
  when the translator or instruction encoding changes?
- Which instructions and bounded imports suffice for useful compiler output
  from Rust? Try a real pathname lookup before freezing the verifier profile.
- Which hooks may a parent install, and which independent endpoint
  capabilities may it pass to a child? Test that a child can implement a
  new syscall by forwarding a translated open through the inherited Linux
  chain without gaining a direct path to the VFS.
- How should lifecycle subscriptions guarantee delivery and ordering?
  They share state with ordinary middleware but need separate delivery
  semantics from the short-circuiting `run` loop.
- What cookie size, outstanding frame budget and instance concurrency rules
  do the first measured workloads justify?
