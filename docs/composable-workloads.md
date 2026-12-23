# Composable workloads and typed interfaces

**Design proposal.** A workload can be composed from other workloads.
The result is itself a workload, with the same rules for connecting it to
its surroundings. The examples below illustrate the semantics. There is
no workload manifest parser or general orchestration service today.

## What does a connection grant?

Suppose a coding agent needs to run the unit tests. Giving it a TCP
connection to a test server leaves several questions unanswered. Can it
choose an arbitrary shell command? Can it deploy the build? Can it inspect
another project's results?

The workload graph should express the intended operation directly. Give
the agent an MCP tool called `run_tests` that accepts a suite name. Bind
it to the project's test environment and allow only the `unit` suite.
The agent can discover and call that tool without knowing a hostname,
opening a listening socket or receiving general network access.

An **edge** connects a consumer to a named interface exported by a
provider. Its type determines which operations can be described and
restricted. The transport determines how requests and replies travel.

| Interface | Example grant |
| --- | --- |
| TCP | Connect to the database endpoint on port 5432 |
| HTTP | Send `GET` requests to `builds.example.org` under `/v1/results/` |
| MCP | Call `run_tests` with `suite = unit` and read a specific report resource |
| Filesystem | Read a project tree and create files in a separate output directory |
| Agent session | Send tasks, receive events and cancel this session |
| Event stream | Subscribe to build results for this project |

TCP remains useful when the intended grant is a byte stream. An HTTP
grant carried over TCP does not give the consumer a raw socket. An MCP
grant carried over HTTP does not give it arbitrary HTTP requests. A tool
call can return a result without opening a reverse interface. A callback
that lets the provider invoke a caller's tools needs its own grant.

## A team can look like one tool

Consider a reviewer that depends on a test environment. The arrows point
from the consumer to the provider of each operation.

```text
Coding agent
  └── MCP review_patch → Review team
                           └── Reviewer
                                 ├── MCP run_tests → Test environment
                                 │                     └── Test runner
                                 │                           └── TCP → Database
                                 └── HTTP GET → Build results
```

The test environment owns the runner and database. It exports one tool.
The review team uses that tool internally and exports only `review_patch`.
The coding agent cannot enumerate the team's private tools, connect to
the database or fetch build results directly.

A composite may implement an operation itself, forward it to a child,
or expose a narrower version under a new name. For example, it could
also publish `check_patch` by binding the suite argument of `run_tests`
to `unit` and taking the project identity from the session. The caller
cannot override either value.

The team could start as a single agent and later split into a reviewer,
a test runner and a database. As long as the public contract holds, the
parent uses the same interface. This works recursively. A team can be a
child of another team.

## Authority through composition

1. **Declare** what a provider offers and what a consumer needs. An image
   or agent definition can request capabilities. Only an authorized host
   or spawner can grant them.
2. **Bind** a consumer to an export for a particular session. Authenticate
   the caller through that binding. A display name or a caller-supplied
   session ID is insufficient.
3. **Narrow** the grant at each boundary. Every applicable policy must
   allow the operation. Renaming a tool, adding a wrapper or changing
   transport cannot remove a restriction. Internal dependencies stay
   private unless explicitly exported.
4. **Enforce** the grant at a boundary that understands the operation.
   Filter discovery and check each invocation, including direct calls by
   name. An input schema checks shape. Policy decides whether a valid
   argument is allowed. If a transport cannot enforce a restriction,
   reject the binding.
5. **Revoke** the binding when its session ends. A new session with the
   same name receives fresh bindings. Late calls and replies must never
   reach the replacement.

For example, the host might allow the team to run unit and integration
tests. The team grants its reviewer only unit tests. Even if the runner
advertises both suites, the reviewer's request for integration tests
must fail. The database connection belongs to the runner alone.

## What nanoagent already demonstrates

The [parent-defined MCP tools](agent-workflows.md#the-spawner-implements-custom-tools)
are a working example of a dynamically created edge. The spawner supplies
a tool schema at session start. The guest calls the tool over stdio MCP.
The bridge uses a private relay to deliver a `tool_call` event. The parent
answers with `respond`, possibly after asking a human. The offline probe
exercises this path with external egress denied.

That mailbox is scoped to the VM. Processes inside it share access.
The current design does not distinguish individual processes as separate
principals. Likewise, Borderguard already mediates provider traffic, while
general interface binding and recursive exports remain proposals.

## Where this belongs

The **workload** is the logical unit of composition. The **VM** is an
isolation boundary. An **image** supplies initial filesystem contents.
Several VMs could share read-only image pages while keeping separate
writable overlays. Sharing those pages grants no communication rights.

A host library could run a nested workload graph as sibling VMs while
preserving the logical boundaries. Nanokern would still execute individual
VMs. Infrastructure placement, reconciliation and cluster management
belong outside nanokern.

The smallest experiment is to bind a parent-defined MCP tool to a second
session. Run the same caller against a human responder and a worker VM.
Check that the caller sees the same tool contract, cannot invoke a private
worker tool, and cannot deliver a late reply after cancellation.
