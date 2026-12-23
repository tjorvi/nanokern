# Nanoagent — recursive delegation

**Design proposal.** Nanoagent lets an agent assemble a team at runtime. Each
worker gets a task, a computer, a set of tools and explicit authority. A worker
can itself supervise other workers. When it needs more access it can ask, and
the request can travel up through supervisors for agentic or human approval.
An authorized supervisor can decide on its own, including when it is itself
an agent. Policy determines when a human must decide.

This document describes the target contract for Nanoagent as a standalone
project. The examples below include proposed APIs.

## Starting point

Today a trusted host MCP client can start Codex, Claude Code or an offline
probe in a fresh nanokern microVM. It selects a named network policy,
directory, Git, NanoFS, overlay or tmpfs mounts and custom tools. Host-enforced rules bound
per-session filesystem, egress and parent MCP grants. The client supplies the tool
schemas and answers calls as they arrive. It can send follow-ups and stop
the VM. The host retains the [named filesystem overlay](../../docs/agent-workflows.md#saved-files). A single server process serves one trusted client.

The proposal gives selected guests a scoped version of that same interface.
The host still boots every VM. Recursion requires neither nested virtualization
nor access to the host MCP socket. The kernel knows nothing about agent roles.

### Snapshot sources

The host can name Git repositories and NanoFS images in Nanoagent's TOML config.

```toml
[git.code]
path = "/Users/me/project"
revision = "main"

[nanofs]
fixtures = "/Users/me/fixtures.nfs"
```

A session can request the same source more than once. For example, these entries in `start_session.mounts` give an agent a reference tree, an editable copy and a data image.

```json
[
  {"type":"git","source":"code","target":"/work/reference"},
  {"type":"overlay","source":"code","target":"/work/edit"},
  {"type":"nanofs","source":"fixtures","target":"/work/data"}
]
```

The source name determines the backend when `type` is omitted. Both snapshot types grant the whole tree read-only by default. They reject subpaths and directory rules. NanoFS and overlay sources reject `rw`. An overlay stores private changes under the session's `mnt/<name>/upper` and `mnt/<name>/work`. Use the original pair with [tools/nanofs](../../README.md#offline-image-tools) after the VM stops.

Git resolves the host's revision at boot, defaulting to `HEAD`. Pin a commit ID for repeatability. Setting `revision = "*"` explicitly grants access to other revisions in that repository and lets the caller supply a `revision` field such as `HEAD~1`. The capabilities response lists Git names and permitted revisions in `git` and image names in `nanofs`. Host paths remain private.

### Saving experiments to a branch

Pre-create a local branch per experiment. In the host configuration, authorize writes for that branch explicitly.

```toml
[git.experiment]
path = "/Users/me/project"
revision = "experiment-1"
writable = true
```

Request `{"type":"git","source":"experiment","target":"/work/src","mode":"rw"}` in `start_session.mounts`. The mount defaults to read-only even when the host permits writes. `capabilities.writable_git` lists write-enabled source names. Wildcard grants cannot authorize writes.

Call `finish` with the agent ID to drain queued tasks and exit. The bridge uses the last turn's success or failure to choose its exit status. Use the existing `wait` command to receive the `exited` event. Only a successful guest exit can commit changes. A branch conflict causes nonzero runner status. Use `cancel` to discard work before finishing. See [Git mount semantics](../../SPEC.md#host-directory-mounts) for limits and conflict handling.

## A worked example

A developer asks an architect agent to plan a storage migration. The architect
starts a backend agent, which starts a reviewer. The developer has configured
a read-only export called `schema` containing table definitions only.

```text
Developer (trusted approval UI)
└── Architect (Codex)
    └── Backend (Claude Code)
        └── Reviewer (Codex)
```

1. The architect lets Backend read the source and start reviewers. It does
   not give Backend the ability to read the schema or approve access to it.
2. Backend gives Reviewer a migration directory and invents a tool called
   `ask_about_compatibility`. Backend answers that tool from its own context.
3. Reviewer requests the schema. Backend can deny or forward. It forwards.
4. Architect could approve under the developer's policy but chooses to ask
   the developer. The UI shows the actual requester, lineage, export,
   destination, provider, expiry and reason.
5. The developer approves. Only Reviewer receives the mount. Backend and
   Architect learn the outcome. Reviewer can still send them information
   through its ordinary results.
6. Cancelling Backend stops Reviewer too. Architect keeps running.

A different developer can require human approval for every schema request,
let Backend approve directly, or omit the schema entirely. The same agent
program works under each policy.

## Authority

A **session** is a logical conversation with a stable host-issued identity,
a single parent and a lifetime. A **generation** is one VM serving that
session. A replacement VM gets a fresh generation. Treat all processes in
a VM as the same principal. The host authenticates the generation through
its private transport and derives the caller from that binding.

The host loads a trusted policy outside guest mounts. It defines named
**roles** and allowed parent-to-child transitions. Roles are upper bounds.
An agent selects and narrows a permitted transition when starting a child.
The host records the resulting boundary for the life of that edge.

| Permission | What it authorizes |
| --- | --- |
| Use | Exercise an active grant, such as reading a mount or using a network policy. |
| Delegate | Start a child and assign permitted grants, including explicitly permitted further delegation. |
| Request | Ask for a named addition to this session's authority. Asking confers no access. |
| Approve | Authorize a particular kind of request for a specified descendant role and path. |

By default all four sets are empty. Neither use nor approval implies
delegation. Delegating a resource does not give the supervisor a handle to
it. A grant to use a resource cannot be passed on unless separately authorized.

### Two ways to spawn

- **Within my access.** The child gets a selected subset of the parent's
  active, delegable grants. Its derived grants depend on those parent grants.
  A later increase in the parent's access never propagates automatically.
- **Within an assigned boundary.** A trusted policy may give the parent
  permission to instantiate a particular child role with resources it cannot
  use itself. For example, a planner may launch a test runner with the test
  fixtures. This authority comes from the explicit role transition.

In both cases the host checks the entire proposed child configuration against
the root policy, every inherited restriction, the selected transition and the
child role. A missing permission at any required layer is a denial. Reject
the whole launch on mismatch. Never silently substitute a broader policy.
A child cannot reset an ancestor's restrictions by choosing a different role.

The boundary covers allowed profiles, network policies, mounts, custom tool
channels, further transitions, approval routes and resource budgets. It can
constrain combinations, such as allowing a directory only with an offline
profile. Check combinations again on every change. Compare network policies
by approved identity and mandatory layers. Never infer containment from names.

An edge can allow a resource **on request only**. This reserves the possibility
of later approval without granting it at launch. Forwarding cannot bypass
an ancestor's exclusion. Changing a hard boundary requires a new launch
under revised trusted policy. Even a human approval is scoped to the request.

### Who can spawn whom?

Giving a worker permission to spawn does not automatically give its children
that permission. At each launch the supervisor chooses which of the child's
permitted next roles to enable. An omitted or empty `child_roles` makes that
instance a leaf. The choice applies to the next generation only.

A starting policy could use a table of named agent types (roles) and allowed
direct children. A role describes a job and its authority. A profile selects
the program that runs it. Several roles could all use Codex.

| Agent type | May directly spawn | Example access for this type |
| --- | --- | --- |
| Architect | Backend, Reviewer | Design documents and migration plans |
| Backend | Reviewer, Test runner | Service source and build tools |
| Reviewer | Schema reader | Proposed migration and compatibility notes |
| Schema reader | None | Read-only schema export after approval |
| Test runner | None | Test fixtures and an offline test environment |

Suppose Architect starts Backend with `child_roles: ["reviewer", "test-runner"]`.
Backend can run several reviewers and test runners within its budget.
Architect cannot start a test runner directly. Backend can start one reviewer
as a leaf and another with `child_roles: ["schema-reader"]` if the inherited
boundary permits that path. Only the latter can launch a schema reader.
The schema reader may have access that neither Backend nor Reviewer has.

If Architect wants the whole team to stop at grandchildren, filtering
Backend's direct children alone is insufficient. A simple starting rule
would let Architect select a policy in which every role reachable from
Backend in the next step is a leaf. A richer policy could express the same
restriction as a remaining depth for this branch. Descendants could spend
that allowance but never reset it.

### Policy questions for later

These are design options. The table illustrates intent without committing
to a configuration language or a policy engine.

- **Different paths to the same role.** Should a reviewer hired directly by
  Architect have different rights from one hired by Backend? Separate named
  roles may suffice initially. Later, rules could depend on the spawning path.
- **Depth and fan-out.** Should a role be able to spawn its own kind? An
  acyclic table is a simple starting point. If cycles are allowed, how should
  the caller bound depth, simultaneous workers of each type and total launches
  over the lifetime of a subtree?
- **Approval routes.** A supervisor agent might decide routine requests,
  forward others to a more capable supervising agent, or ask a human.
  Should a policy also be able to designate a specialist approval agent
  outside the chain? That would require an explicit exception to the
  ancestor-only protocol below, with a defined view of the request and
  no general control over the worker.
- **Preview.** Before granting a role, could the caller inspect the full set
  of reachable agent types, resources and approval paths, including what
  descendants could access indirectly?

### What delegation cannot guarantee

A supervisor that chooses a worker's task and reads its replies may be able
to obtain anything the worker can disclose. Delegation without direct use
separates handles, but does not guarantee confidentiality. Treat the ability
to launch an arbitrary worker with a secret as potential access to that
secret. For sensitive operations expose a constrained host service with
validated inputs and restricted outputs. Keep provider credentials on the host.

## Session interface

Keep the host's existing MCP calls. Expose the following operations through
a host-controlled guest bridge according to the caller's grants. Reserve
their names against shadowing by custom tools. Enforce authorization on
every call even if the client bypasses tool discovery.

| Operation | Contract |
| --- | --- |
| `capabilities()` | Return permitted choices for this caller, including requestable additions and allowed child roles. Hide host paths and unrelated resources. |
| `start_session(...)` | Validate the requested boundary, reserve capacity and boot a direct child. Return its ID when ready. Roll back on failure. |
| `wait(timeout_seconds?)` | Poll the caller's mailbox for direct child events, routed decisions and its own request outcomes. |
| `send(agent_id, text)` | Send a follow-up to a direct child. Text never authorizes a grant. |
| `respond(agent_id, call_id, result, is_error)` | Resolve a direct child's pending custom tool call once. |
| `request_access(grant, reason, allow_replacement?)` | Ask for a configured addition for the caller. Return a request ID immediately. |
| `decide_access(request_id, decision)` | The current reviewer may deny, forward or approve as permitted. |
| `revoke(grant_id)` | Withdraw a grant under the caller's control and invalidate dependent grants. |
| `cancel(agent_id)` | Idempotently stop a direct child and its entire subtree. |

Existing host launches without delegation settings remain leaf sessions.
Guest launches must select an allowed transition. The host advertises
protocol features before accepting recursive work. Older runtimes must
reject unsupported security requirements rather than ignore unknown fields.

### Example child launch

Backend selects an assigned reviewer role. The host policy permits the
Codex provider with these exports and allows a schema request to travel
through Backend to Architect. An empty child-role list makes Reviewer a leaf.

```json
{
  "profile": "codex",
  "task": "Check whether the migration preserves existing readers.",
  "network_policy": "codex",
  "mounts": [{"source": "migration", "target": "/work/migration", "mode": "ro"}],
  "tools": [{
    "name": "ask_about_compatibility",
    "description": "Ask Backend which reader versions must keep working.",
    "inputSchema": {
      "type": "object",
      "properties": {"question": {"type": "string"}},
      "required": ["question"],
      "additionalProperties": false
    }
  }],
  "boundary": {
    "mode": "assigned",
    "role": "reviewer",
    "child_roles": [],
    "requestable": ["schema-read"]
  }
}
```

Use `mode: "subset"` for a launch derived from active parent grants.
The role identifies a host-defined transition in either mode. The requested
lists narrow the role's allowed transitions and additions. Omitted lists
are empty. The host fixes approval rights and mandatory reviews. A spawner
cannot assign itself approval rights through the launch payload.

### Example request and review

Reviewer calls `request_access` with the following arguments.

```json
{
  "grant": "schema-read",
  "allow_replacement": true,
  "reason": "Check nullable columns against the migration."
}
```

The host expands the named grant from trusted configuration. Backend receives
an event like this through `wait`. IDs are illustrative.

```json
{
  "type": "access_requested",
  "request_id": "req-A",
  "subject": "reviewer-A",
  "lineage": ["architect-A", "backend-A", "reviewer-A"],
  "grant": "schema-read",
  "effect": {"source": "schema", "target": "/work/schema", "mode": "ro"},
  "network_policy": "codex",
  "lifetime": "session",
  "activation": "replace_vm",
  "reason": "Check nullable columns against the migration.",
  "decisions": ["deny", "forward"]
}
```

Backend calls `decide_access` with
`{"request_id":"req-A","decision":"forward"}`. The host routes the same
request to Architect. Only the host computes the next reviewer and the
available decisions. A forwarded request leaves the previous reviewer's
control. The subject ID gives a reviewer no general control over that session.

## Approval protocol

1. **Validate.** Bind the request to the subject, generation, lineage,
   exact grant and dependencies, policy revision, activation method and
   deadline. Reject unknown grants, duplicate live requests for the same
   addition, conflicts and requests outside the boundary.
2. **Review.** Start at the immediate parent. A reviewer can deny, forward
   along the configured route, or approve if authorized and all mandatory
   reviews are satisfied. A denial is terminal. No self-approval, lateral
   routing or skipping a mandatory human decision.
3. **If routed to a human.** A trusted host adapter presents the immutable effect
   separately from the untrusted reason. Show what data becomes visible,
   where it can go, what will be discarded and when access ends. Bind the
   response to that exact outstanding request. An agent reporting that a
   human agreed is never proof. If no trusted adapter is available, fail
   closed when human approval is required.
4. **Activate.** Serialize approval with cancellation, expiry and revocation.
   Recheck the complete boundary and dependencies immediately before
   activation. A stale request cannot authorize a changed effect. Record
   the authorization before exposing access. Approval alone is not success.
5. **Report.** Deliver `access_result` with the request ID and terminal
   status to the subject and participating reviewers. On success include the
   grant ID, actual expiry and generation. Other outcomes are `denied`,
   `expired`, `cancelled` or `failed`. Reject late or duplicate decisions.

Requests are asynchronous. Supervisors must keep servicing mailboxes while
children work. A pending request does not block unrelated tool calls or
extend any deadline. A missing reviewer, disconnected client or abandoned
request must never turn into approval.

## Applying and withdrawing access

Start with named read-only exports. The host resolves configured aliases,
pins the approved source and checks the target is an unused direct child of
`/work`. Reject arbitrary host paths, target collisions and source changes
between review and activation. A directory grant covers its changing contents.
Use a separate immutable export when approval concerns a specific snapshot.

Today's mounts are established at boot. Advertise `replace_vm` for a mount
that cannot be added safely in place. Require explicit `allow_replacement: true`
before review. Otherwise return `replacement_required` without disturbing
the VM so the worker can return any work it needs to preserve.
Reject replacement while the session has children. Freeze new spawns during
activation. Stop the old VM, invalidate its calls and discard its private
overlay before booting the new generation. Preserve the logical session ID,
parent, original task, remaining budget and approved configuration. Supply
the result to the new agent at startup. Conversation history and in-progress
work do not survive automatically. If boot fails, close the session and notify
the parent. Never claim a live mount update.

A future runtime may advertise in-place changes only when it can enforce
the same boundary. Prefer a scoped read tool when the worker only needs
a particular answer and losing VM state would be costly.

Every grant records its issuer, subject, origin and expiry. A grant ends no
later than its dependencies or owning session. Revocation prevents new use
and invalidates derived grants throughout the tree. If removing a mount
cannot invalidate open descriptors, mappings or outstanding operations,
stop the affected VM and its subtree. Report completion only after enforcement.
Revocation cannot undo completed actions or recall data already copied out.

## Lifecycle, budgets and audit

- Reserve capacity against the whole ancestry before starting a VM. Concurrent
  siblings cannot spend the same remaining allowance. Charge actual usage
  back to the same tree across replacement, failure and cancellation.
- Bound tree depth, live and starting VMs, cumulative launches, deadlines,
  pending calls, queued events and approval requests. Reject excess work
  before allocation. Reserve a control path for cancellation and expiry
  even when mailboxes are full. Only advertise spend or token ceilings when
  a trusted provider can enforce them.
- While built in nanokern, define implementation limits in
  `src/nanokern/limits.rs` and regenerate the Go bindings. On extraction,
  move Nanoagent-owned limits with their memory, time and exhaustion notes.
- Mark a closing subtree unavailable before walking it. Reject new grants,
  starts and replies, cancel pending operations, stop providers and VMs,
  discard overlays and release reservations. Apply this on parent exit,
  timeout and host disconnect. A completed model turn is not a session exit.
  Host failure must leave no independently usable orphaned workers.
- Journal launches, requests, routing, decisions, grant dependencies,
  activation, revocation and teardown with host identities and timestamps.
  Omit credentials, file contents and raw prompts. Fail closed on new
  authority if the journal is unavailable. Never block teardown on logging.

## Acceptance scenarios

| Scenario | Required observation |
| --- | --- |
| Legacy client starts a leaf | Existing custom tools work. Guest cannot spawn or approve. |
| Supervisor narrows a role | Grandchild cannot recover excluded resources by selecting another role. |
| Assigned boundary permits a fixture | Child can mount it. Parent cannot mount it for itself. |
| Parent approves a permitted request | Only the requesting session gains access. No human round trip occurs. |
| Mandatory human review | Agent approval, forged tool replies and replayed decisions have no effect. |
| Reviewer denies or times out | Original permissions remain unchanged. No fallback approval occurs. |
| Approval races with cancellation | No new usable grant or orphan VM survives cancellation. |
| Replacement succeeds | Old calls fail, the new generation sees the export and budgets do not reset. |
| Siblings race for remaining capacity | Only work within the shared budget starts. Failed boots release reservations. |
| Ancestor grant expires | Dependent access ends even with an open file. Independent branches continue. |
| Offline probe runs a nested team | Exercise routing, tool replies and teardown without provider credentials. |

Implement the host policy evaluator and offline tree tests first. Then expose
scoped child sessions, followed by approval routing and mount replacement.
Keep recursive authority opt-in throughout. This proposal assumes a trusted
single-user host and an experimental VM boundary. It makes no claim of
hardened isolation for mutually hostile tenants.
