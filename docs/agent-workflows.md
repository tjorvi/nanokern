# Sandboxed agent sessions

[Nanoagent](../src/nanoagent/main.go) is a Go stdio MCP server on the host. Every
`start_session` boots a new nanokern VM with its own host-backed root overlay,
temporary storage, Borderguard instance, private mailbox and custom tools.
`send` continues the conversation in that VM. Cancellation stops the VM and leaves
the overlay on the Mac. Writes to explicitly writable bind mounts reach the host immediately.

    ChatGPT desktop (local Codex host) or another MCP client
                      | stdio MCP
                  nanoagent
                      | private Unix socket per session
             nano-borderguard ---- authorized model traffic
                      | nanogate HTTP
             VM running Claude Code or Codex
                      | stdio MCP
             guest bridge for parent tools

## Starting a session

Call `capabilities` for the host's network policy names, their compatible
profiles and available mount sources. Then call `start_session`. For example,
given the sample configuration below, use these arguments.

```json
{
  "name": "docs-reviewer",
  "profile": "claude",
  "network_policy": "claude",
  "mounts": [{"source":"nanokern-docs","target":"/work/docs","mode":"ro"}],
  "task": "Review /work/docs. Use request_design_decision to ask about compatibility before recommending a change.",
  "tools": [{
    "name": "request_design_decision",
    "description": "Ask the supervising agent to decide a design question.",
    "inputSchema": {
      "type": "object",
      "properties": {"question": {"type": "string"}},
      "required": ["question"],
      "additionalProperties": false
    }
  }]
}
```

Use `codex` for both profile and policy to select Codex. Use profile `probe`
with policy `offline` to test without a provider login. The probe runs in
a real VM, calls the first tool with the task as `question` and echoes the
answer. It echoes the task if the catalog is empty. Empty arrays for
`mounts` and `tools` grant no workspace mounts or custom tools.

### Model selection

Set `model` in `start_session` to pass a model ID or alias to the Claude or
Codex CLI on every turn, including resumed turns. For example, add
`"model": "sonnet"` to the Claude request above. Omit it for the CLI default.
With `AWS_PROFILE` set on the MCP server, the built-in `bedrock` policy
requires a Claude Bedrock model ID in `model`. A configured Bedrock policy
replaces the shortcut and rejects requests that conflict with its model.
See [Bedrock setup](../README.md#claude-work-sso-and-amazon-bedrock).
The offline probe takes no model.

### Session names

Choose a name such as `docs-reviewer` or omit it to get a
generated name such as `claude-1`. Use up to 64 ASCII letters, digits,
underscores or hyphens, starting with a letter or digit. Nanoagent creates
a new directory with that name. An existing entry blocks reuse, even after
cancellation or a server restart. Case sensitivity follows the host volume.
Automatic names skip existing entries.

Use `list_sessions` to look up names and IDs. Every session event carries
both. Send commands using the opaque `agent_id` so a delayed reply cannot
reach a replacement session.

### Saved files

The default parent is `~/.local/share/nanoagent/overlays`, or
`$XDG_DATA_HOME/nanoagent/overlays` when set to an absolute data home.
Override it on the host with `nanoagent mcp --overlay-dir /path/to/agents`.
MCP callers can supply a name only.

Under each name, `upper/` contains ordinary Mac files created or changed
across the guest root. The read-only base stays in NanoFS. For example,
look in `docs-reviewer/upper/root/.claude/projects/` for Claude transcripts
or `<name>/upper/root/.codex/sessions/` for Codex transcripts. The sibling
`work/` holds overlay metadata, including deletion markers. Guest `/tmp`
is temporary. CLI mounts stay read-only. Workspace access depends on the launch policy.

Keep the parent private and outside shared mounts. Saved files may contain
sensitive data and guest-created symlinks. Avoid following links when
inspecting them. Nanoagent neither resumes nor prunes saved directories.
After stopping an agent, move or remove its directory to free the name.

### Parent MCP API

| Tool | Behaviour |
| --- | --- |
| `capabilities()` | Return selectable policies, mount names, dynamic roots and supported mount types. |
| `start_session(profile, task, network_policy, mounts, tools, name?, model?, network?, mcp?)` | Wait for startup and return a fresh `agent_id`. Explicitly named calls also return `name`. |
| `list_sessions()` | Return `sessions` with each registered session's `name`, `agent_id`, `profile` and `stopped` flag. |
| `wait(timeout_seconds?)` | Take the next event across sessions. Return `idle` at the deadline. Each session has an ordered mailbox. |
| `respond(agent_id, call_id, result, is_error?)` | Resolve a live invocation once. Strings become MCP text, other JSON becomes serialized text. Wrong-session, expired and duplicate replies fail. |
| `send(agent_id, text)` | Queue a follow-up for the same conversation. It cannot resolve a pending invocation. |
| `cancel(agent_id)` | Stop the VM group, discard queued events and invalidate pending calls. Repeat calls return `cancelled: false`. |

### The spawner implements custom tools

The spawner supplies the names, descriptions and inline JSON Schema object
inputs. Names must be unique. References and external dialects are rejected.
Use `wait` after starting a session. A child tool invocation yields an event
like this, with identifiers shortened for clarity.

```json
{"type":"tool_call","agent_id":"a","name":"docs-reviewer","call_id":"c","tool":"request_design_decision","arguments":{"question":"Should we preserve the old file format?"}}
```

Read the arguments as untrusted data. Answer from context, ask the user, or
independently use an authorized tool. A name chosen by a child never grants
it a host action. Call `respond` with the identifiers from the event.

```json
{"agent_id":"a","call_id":"c","result":"Keep the old reader and write the new format."}
```

The child gets an ordinary MCP result. Set `is_error` to true to decline.
Continue waiting for more calls or a `message` with `text` and `is_error`.
A turn ending leaves the VM available for follow-ups. A host-reported
`exited` or `failed` ends execution. Cancel to release the session slot.

Keep polling during an active desktop turn. Nothing wakes a sleeping chat.
An unanswered call expires with an error. One stdio process serves one
trusted spawner. Closing it normally cancels all its sessions. There is no
durable replay or reconnect. See the agent module in [limits.rs](../src/nanokern/limits.rs)
for deadlines and bounds. `just nanoagent` regenerates the Go constants.

## Host configuration

Set `NANOAGENT_CONFIG` to an absolute JSON file outside all exported roots.
The installed build checks `~/.config/nanoagent/config.json` first and falls
back to the existing `config.toml`. Without configuration only the offline
probe is available. All entries are selectable by this MCP client. Keep
credentials, catalogs, policy files, binaries and saved VM state outside
the exported directories. Avoid overlapping roots with conflicting grants.

```json
{
  "network": {
    "claude": {"agent": "claude"},
    "codex": {"agent": "codex"},
    "review": {"agent": "claude", "layers": {"org": "/etc/nanoagent/org.egress.bg"}}
  },
  "mounts": {"nanokern-docs": "/absolute/path/to/nanokern/docs"},
  "filesystem": {
    "jobs": {
      "path": "/srv/jobs",
      "rules": [
        {"pattern": "**", "allow": ["read"]},
        {"pattern": "runs/**", "allow": ["create", "delete"]},
        {"pattern": "**/.env*", "deny": ["see"]},
        {"pattern": "**/.git/**", "deny": ["write"]}
      ]
    }
  }
}
```

### Per-session workspaces

The orchestrator can prepare any number of directories under `jobs` on
the Mac. A second session can use the same source and path with a different
target, mode or rules. For example, after creating `runs/42` and `templates`,
pass this to `start_session`.

```json
{
  "profile": "probe",
  "network_policy": "offline",
  "task": "Check workspace setup",
  "mounts": [
    {"source": "jobs", "path": "runs/42", "target": "/work/output", "mode": "rw",
     "rules": [{"pattern": "**", "allow": ["create"]}]},
    {"source": "jobs", "path": "templates", "target": "/work/templates", "type": "overlay"},
    {"type": "tmpfs", "target": "/work/scratch"}
  ],
  "tools": []
}
```

Each mount goes directly at its requested, unique `/work/<name>` path.
The optional `path` is a clean relative directory under the named
root. Symlink components are refused. Legacy `mounts` aliases still grant
only the named directory, read-only. Use `filesystem` for dynamic roots.

* `bind` is the default. Mode defaults to `ro`. Request `rw` to exercise
  any write permissions the rules grant.
* `overlay` uses a read-only lower directory. Changes stay in the session's
  private saved state under `mnt/<name>`. Rules govern the host lower only.
* `tmpfs` takes only a target. Contents disappear with the VM.

The Mac runner checks operations against host rules relative to the
configured root and session rules relative to the selected directory.
Omitted session rules inherit the mode and host ceiling. Each supplied layer
defaults to deny. Matching allows combine, then denies override them.
`*` matches within one component, including dotfiles. A whole `**` component
matches zero or more components. Include a rule granting `see` on the mount
root and traversed directories. For example, use `**` for visibility and
`src/**` for content access. A broad inner allow cannot undo an outer deny.

| Grant | Effect |
| --- | --- |
| `see` | List names and inspect metadata. Hidden entries are omitted. |
| `read` | Read content and see. |
| `write` | Update existing content and metadata, read and see. |
| `create` | Create entries and write. |
| `delete` | Remove entries and write. |

Denying a weaker permission also blocks stronger ones. Creating and deleting
are independent. File renames need delete at the source, create at the
destination and delete for replacement. Policy-controlled exports refuse
directory renames, hard-link creation, multiply linked files and alternate
case spellings. Treat guest-created symlinks as untrusted on the host.

### Network layers

Each named profile includes its shipped Borderguard rules. Trusted
`catalogs` and `egress` arrays add absolute catalog directories and rule files
to the host vocabulary and base grants. Each named entry in `layers` further
restricts the base. Reserve `default`, `host` and `session` for the launcher.

The optional `network` argument adds an independent layer to the selected
`network_policy`. Pass source text, never host filenames. For example, this
test restriction allows only settings reads and blocks model turns.

```json
{"network":{"policy":"allow settings { action anthropic.claude_code.settings.read where { resource.service == \"claude\" } }"}}
```

The layer uses the host mappings unless you supply replacement `mappings`
text in Borderguard's HTTP DSL. Optional `actions` contains the text of an
additional `.actions.json` document. Each layer classifies the original
request independently. Only the host determines reachable authorities
and supplies credentials. Every layer must allow forwarding. The offline
probe accepts no network layer.

### Parent MCP tool layers

Set `mcp` in the trusted JSON and/or the session request. Each supplied
layer must independently authorize a call before it becomes a `tool_call`.
Without either layer, the original declared-tool and input-schema checks
still apply. The bridge binds the server identity to `parent`.

```json
{
  "mcp": {
    "mappings": "mcp parent { tool \"ask\"; }",
    "policy": "allow branch { action mcp.parent.ask where { arguments.question == \"Which branch?\" } }"
  }
}
```

The short declaration generates an action from the tool's `inputSchema`
properties. String, boolean and string-array arguments are supported.
Use `resource.tool` to match a tool without arguments. Unknown arguments
and unsupported types fail closed. Generated names live under `mcp.*`.
To share a REST action instead, bind each argument to a schema field.
The following is the source text for `mappings`.

```text
mcp parent {
  tool "create_pr" -> github.pull_request.create {
    owner -> resource.owner;
    repo -> resource.repo;
    title -> attributes.title;
    base -> attributes.base;
    head -> attributes.head;
    draft -> attributes.draft;
  }
}
```

Policy rules now reference `github.pull_request.create` directly. Use the
optional `actions` string for a custom action schema. The reusable Rust
mapper accepts decoded calls and single JSON-RPC `tools/call` requests.
Nanoagent wires this DSL to its parent bridge. Remote HTTP traffic continues
through the HTTP catalog.

### Denial events

Keep consuming `wait` events during a turn. A denied operation can precede
a normal message. The host reports the guest-visible path and responsible
layers over private pipes. Hidden directory entries are silently filtered.
Checks satisfied or rejected entirely inside the guest, including VFS
read-only checks, do not reach the host policy evaluator.

```json
{"type":"access_denied","agent_id":"a","name":"reviewer","operation":"write","path":"/work/output/fixed","denied_by":["host"]}
```

Network events include the authority, HTTP method, path and action when
classified. Tool denials use `tools/call` and `parent/<tool>`. No tool
reply is required for a denial.

## On-demand pulls and nanostore

Point your MCP client at `nanoagent mcp`.
Starting the server and listing capabilities require no download.
The first accepted `start_session` prepares only the requested profile.
Allow extra time on a cold start, or prefetch before starting the server.

```sh
nanoagent mcp                            # normal use
nanoagent pull codex                     # optional prefetch
nanoagent pull                           # prepare both Claude and Codex
nanoagent mcp --no-pull                  # refuse missing downloads
```

The host resolves a pinned Linux arm64 Python 3.12 slim image from Docker Hub,
checks SHA-256 digests and applies the layers and packaged Linux service to
NanoFS. This is all `probe` needs. For Claude or Codex, a disposable VM
downloads the pinned Linux CLI from npm through a separate Borderguard
policy, verifies SHA-512 and extracts only the required binaries. Each
session mounts its CLI read-only and receives a fresh writable overlay.
No Docker, host npm, checkout or separate setup command is required.

Downloads are independent of session network policy. Even an offline probe
can trigger a base pull. Use `--no-pull` to prohibit downloads while allowing
local conversion from OCI. Model access still requires host policy and login.
Progress goes to stderr so stdout stays available for MCP.

### Troubleshooting a CLI download

Starting with v0.1.8, Borderguard uses the host OS to verify upstream TLS certificates
for downloads, model requests and Claude refresh. If a managed Mac inspects
HTTPS, macOS must trust the certificate chain for `registry.npmjs.org`.
The guest still trusts the per-VM gateway CA. Do not copy host roots into the
guest. The installer checks each package against its pinned SHA-512 digest.
An OS-trusted inspection proxy can see the contents of any connection it
intercepts, including authorization headers on model requests.

Run `nanoagent pull codex` or `nanoagent pull claude` in Terminal to isolate
the failing download. In v0.1.7 the `Installing` line appears before the
guest contacts npm. A 502 there occurs before extraction. Retrying the pull
reuses the prepared Python base and needs no provider login.

v0.1.8 reports download and installation separately. It
retries transient CLI failures twice with fresh staging directories.
An upstream HTTP 502 indicates a response from the registry or its proxy.
If Borderguard reports it could not reach npm, check the preceding host
diagnostic for DNS, TLS or connection failures. A nanogate error indicates
a problem communicating with the host provider. An integrity mismatch
stops the pull immediately.

### Choosing stores

Nanostore defaults to `$XDG_DATA_HOME/nanostore` or
`~/.local/share/nanostore`. Each invocation can select a different store.

```sh
nanoagent mcp --store ./project-cache
nanoagent mcp --from ./shared --from default --store ./project-cache
nanoagent pull probe --from ./python-layout --store ./project-cache --no-pull
```

Each `--from` supplies a read-only OCI layout or store, searched in order
for verified blobs. The single writable `--store` is searched last and
receives new downloads. Choosing it replaces the default unless you
also pass `--from default`. Use a trusted private directory for writes.
A complete read-only hit needs no persistent copy of the OCI blobs.

Each manifest digest names a self-contained [OCI image layout](https://github.com/opencontainers/image-spec/blob/main/image-layout.md)
under the store root. Other tools can open that directory directly.
Derived files live separately in `.nanoagent/<recipe-key>/` in the writable
store. Read-only sources never supply derived executables. There is no
daemon, registry of stores or saved selection. Nanoagent uses only its pinned
Python base. The development [nanostore CLI](../README.md#pull-and-inspect-oci-images-with-nanostore)
can also pull other public images. Existing nanoagent layouts can be looked
up by the OCI tag `3.12-slim-trixie` or by full manifest digest.

For compatibility, an existing legacy `agent.nfs` in the user data directory
or development build takes precedence when neither store flag is given.
Use `--store default` to select nanostore explicitly. Automatic pulls require
v0.1.6 or later.

Developers can run `./tests/agent-pull /path/to/bin/nanoagent` against an
extracted package (requires network), or `./tests/guest-stores PATH_TO_LAYOUT`
with a fetched Python layout for offline resolver tests.

## Provider login and desktop registration

Starting with v0.1.7, run the command for the provider you want on the
host Mac. Approve the request in your browser and wait for confirmation
in the terminal. No separate Borderguard, Codex or Claude installation is
needed to sign in.

```sh
nanoagent login codex
nanoagent login claude
```

Nanoagent uses Borderguard's browser flow with PKCE and a temporary loopback
listener. Codex needs port 1455 free. Claude uses an available port.
The listener closes after sign-in or five minutes. An existing grant skips
the browser. To replace it, append `--force`, for example
`nanoagent login codex --force`. A failed sign-in preserves the old file.

Grants live in `~/.config/borderguard/agents/<provider>/auth.json` by default.
The broker and nanoagent both honor `XDG_CONFIG_HOME` and the more specific
`BORDERGUARD_AGENTS_DIR`. Keep this directory outside guest mounts.
New files are owner-only. Nanoagent refreshes Codex on session startup when
needed. The bundled host broker refreshes Claude. The VM receives a
placeholder and Borderguard substitutes the real credential only on approved
provider requests. Start a new session after changing accounts.

Login is a host CLI operation. It neither grants network access nor exposes
a login tool to MCP clients. Enable the providers in the
[host configuration](#host-configuration) before starting live sessions.

To register the [local desktop integration](https://learn.chatgpt.com/docs/extend/mcp?surface=app)
after creating the TOML file, run the following once. This registers the installed server globally.

```sh
codex mcp add nanoagent \
  --env NANOAGENT_CONFIG="$HOME/.config/nanoagent/config.json" \
  -- "$(command -v nanoagent)" mcp
codex mcp get nanoagent
```

Other MCP clients can launch the same command and environment over stdio,
or run `just mcp` from the repository with those environment variables set.
Remove the registration with `codex mcp remove nanoagent`.

## Development builds and legacy images on Apple silicon

Skip this section for packaged nanoagent installations.

Install mise and Xcode Command Line Tools. From the repository root,
run the following with Docker available for the initial image build.

```sh
mise install
mise exec -- just setup
mise exec -- just setup-agents test-agents
```

`just setup-agents` builds the signed runner and `build/bin/nanoagent`.
Run `just nanoagent` after editing the server or its embedded guest bridge.
The host server runs without Python. Each VM gets a private read-only copy
of the bridge and runs it with the image's Python interpreter. The directory
`build/nanoagent/` contains the Linux Codex binaries only.

The [Justfile](../Justfile) reuses an existing `build/agent.nfs`. To refresh
the image after changing the guest Linux dispatcher, stop sessions using it
before running `./examples/build-agent`. Run `./src/nanoagent/build-codex` to
replace the guest Codex binaries. Keep host logins on the machine that uses
them.

## Boundary and tests

The [guest bridge](../src/nanoagent/guest/bridge.py) starts each CLI in its
own VM with in-guest CLI approvals disabled. The VM, host mounts and
Borderguard enforce the boundary. Each turn runs the CLI again with its
native continuation option. A dedicated stdio adapter exposes the declared
catalog. Guest HTTP POSTs to `http://nanoagent.invalid/rpc` terminate in
the [local relay](../src/borderguard/provider/agent.rs) when explicitly
attached. This mailbox works even with egress denied. The socket selects
the session. Guest messages cannot choose a host path, session ID, policy
or executable. All processes in the same VM can use that mailbox.

Run `mise exec -- just test-agents` for the Go race detector, VM lifecycle
and gateway checks, and Python MCP clients managed by uv. The clients test
concurrent VMs and both Linux CLIs through the Go server. The CLI tests use
temporary grants and a loopback stand-in with no real model traffic.

Borderguard records external decisions under `build/agent-sessions` with
body capture disabled. Cancellation kills the process group and can leave
an incomplete audit footer. The local mailbox has no persistent transcript.

## Composing workloads

An agent's parent-defined tools are one example of a connection between
workloads. A test environment could expose an MCP tool while keeping its
runner and database private. The [composable workloads proposal](composable-workloads.md)
explores how to describe MCP, HTTP and other interfaces directly, narrow
authority through layers of policy, and compose a group into a single
workload.

## Design direction for agent images

This is a proposal. The development recipe `just setup-agents` still
builds a shared Debian image from a checkout. The goal is for a fresh installation to run Claude Code
and Codex after host authentication, without Docker or a local build.

### What belongs where

| Owner | Responsibility |
| --- | --- |
| Image author | Package the Linux userspace, dependencies and installed tools. Supply defaults for the command, arguments, environment, user and working directory in the OCI image configuration. |
| Agent definition | Reference an image and describe how to start and resume the CLI, translate prompts and events, cancel turns, inject MCP tools, and request a provider and Borderguard catalog. |
| Host and spawner | Select trusted adapters and catalogs, enforce credential and egress policy, and grant mounts, tools, resource limits and session lifetime. An image or definition cannot expand those grants. |
| Nanokern | Boot the VM, provide the Linux personality and isolate each session's writes. Keep the personality's own runtime available even when the workload image has no Python. |

Claude Code and Codex are the first two examples. A definition can reuse
the image entrypoint and add the arguments needed for the session protocol.
Keep installation steps in the image build so we don't need a second
Dockerfile language in the agent definition.

### Pulling and producing images

The goal is to map immutable layers read-only and share their physical
pages across VMs. Each session already has a private writable overlay
in the host directory described under [Saved files](#saved-files).

On first use, resolve an OCI reference for the guest architecture, verify
the content against its digests and reuse it across sessions. Keep registry
credentials on the host. Whether to reuse a local provider, stream layers
into NanoFS, or mount indexed layers directly remains open. Measure cold
start time, repeated starts and extra disk usage before adding a layer
store. A separate local copy of every provider's blobs is costly.

Nanostore implements the first part for the pinned Python base. A general resolver
should compose independently configured read-only and writable stores.
Each pull should select exactly one destination from the writable stores.
Access to a store is a host decision and confers no access to other stores
or to the guest filesystems derived from the image.

OCI also gives us an output format. A build script or agent could boot a
base image, run installation commands, copy files, run tests and publish
only a successful result. For example, start from Debian, install Git and
an agent CLI, run the CLI's self-test, then export the changes as an OCI
layer over the original base. Discard the private overlay on failure.
Ordinary programs can express branches and retries. Dockerfiles remain
one way to build the input image.

The [NanoFS tools](../tools/nanofs) already export checkpoint differences
and create local OCI layouts. General registry pulls, publishing and a
programmable build API are future work. See also [filesystem transactions](nanofs-transactions.md).

## Experimental Alpine compatibility test

After `mise exec -- just setup`, run `mise exec -- just test-agents-alpine`.
The [test](../tests/agents-alpine) reuses `build/python-root` or creates it
with Docker from Alpine 3.22. It packs Python, Bash, BusyBox, the Linux
service and gateway DNS settings into a temporary NanoFS volume under
`build/alpine-agents.*/agent.nfs`. This takes about 45 MiB on disk before
the agent binaries. The test removes its temporary directory on exit.

The host fetches Linux ARM64 executables via npm. Each VM sees only its
selected CLI directory, mounted read-only. Alpine's `/usr/bin/claude`
links to `/opt/claude/claude` from the dedicated `claude-linux` directory.
Keep only the executable there. Codex uses `/opt/codex` as before.
Neither Node.js nor pnpm is needed inside this guest. The test exercises
the offline probe and both real CLIs with a loopback provider and test
credentials. It does not test live logins or replace the installed image.
