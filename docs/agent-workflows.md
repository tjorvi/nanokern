# Sandboxed agent sessions

[Nanoagent](../src/nanoagent/main.go) is a Go stdio MCP server on the host. Every
`start_session` boots a new nanokern VM with its own writable NanoFS overlay,
temporary storage, Borderguard instance, private mailbox and custom tools.
`send` continues the conversation in that VM. Cancel it to discard the
overlay. No changes are applied to the host checkout.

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

### Parent MCP API

| Tool | Behaviour |
| --- | --- |
| `capabilities()` | Return selectable policies and mount aliases. |
| `start_session(profile, task, network_policy, mounts, tools)` | Wait for guest startup and return a fresh `agent_id`. Repeating the call creates another sandbox. |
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
{"type":"tool_call","agent_id":"a","call_id":"c","tool":"request_design_decision","arguments":{"question":"Should we preserve the old file format?"}}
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

Set `NANOAGENT_CONFIG` to an absolute host TOML path outside guest mounts.
The Homebrew build also checks the default path below when the variable
is unset. Without a config only the offline probe is enabled. Save this in
`~/.config/nanoagent/config.toml` after adjusting the directory.

```toml
[network.claude]
agent = "claude"

[network.codex]
agent = "codex"

[mounts]
nanokern-docs = "/absolute/path/to/nanokern/docs"
```

Each named policy includes the agent's shipped Borderguard rules. Add a
stricter choice by configuring another name with independent layers.

```toml
[network.review]
agent = "claude"
[network.review.layers]
organization = "/absolute/path/to/org.egress.bg"
review = "/absolute/path/to/review.egress.bg"
```

Every layer must allow a request. Only offer policies the spawner is allowed
to choose. All aliases in the file are available to that spawner. Never
expose a credentials directory. Read-only still lets an agent send file
contents to its allowed model provider.

Mount targets are distinct direct children of `/work` with simple names.
The launcher exports each directory read-only under `/mnt` and creates
a visible symlink in the private `/work` overlay. Richer per-path policies
are deferred. Unknown sources, writes and extra mount options are rejected.

## Setup on Apple silicon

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

The host provider uses the existing Borderguard agents directory, normally
`~/.config/borderguard/agents`. Claude uses the existing `borderguard login claude`
grant and refresh implementation. For a dedicated Codex login use the
[official host CLI](https://learn.chatgpt.com/docs/auth) with a separate home.

```sh
CODEX_HOME="$HOME/.config/borderguard/agents/codex" codex -c 'cli_auth_credentials_store="file"' login
```

Nanoagent asks the [official app-server](https://learn.chatgpt.com/docs/app-server)
to refresh older Codex files at startup. Borderguard reads the access token
once per VM. Restart a session if its grant expires. The guest receives only
a per-VM placeholder. No login is available as a guest or parent MCP tool.
A separate nanotrust CLI and Keychain-backed leases remain future work.

To register the [local desktop integration](https://learn.chatgpt.com/docs/extend/mcp?surface=app)
after creating the TOML file, run the following once. This registers a
global server executing the current checkout, so keep that checkout trusted.

```sh
codex mcp add nanoagent \
  --env NANOAGENT_CONFIG="$HOME/.config/nanoagent/config.toml" \
  --env NANOAGENT_CODEX="$(command -v codex)" \
  -- "$PWD/build/bin/nanoagent" mcp
codex mcp get nanoagent
```

Other MCP clients can launch the same command and environment over stdio,
or run `just mcp` from the repository with those environment variables set.
Remove the registration with `codex mcp remove nanoagent`.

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
