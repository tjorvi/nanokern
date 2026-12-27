# nanokern

*Your microVM is not a computer.*<br>
**It’s a sandbox for one workload.**

A build. A test suite. A coding agent fixing a bug and running the tests. Most of these jobs are short-lived. Keep the artifact, the test report or the patch, then throw the VM away.

The host already manages memory and caches files. How much of that machinery do you need to build twice?

**nanokern** is an experimental microkernel built from scratch for microVMs on Apple Silicon Macs. It runs unmodified ARM64 Linux binaries, including Bash and CPython, without booting a Linux kernel.

**A guest process can extend the syscalls its children see.** In the
experimental [inherited service API](#inherited-syscall-services-experimental),
a launcher can give one subtree a hostname, another a private TCP/IP stack
and a third both. The programs inside those trees use ordinary Linux calls.

I’m looking for a handful of early experimenters. [Boot it](#quick-start), bring a workload and [tell me what breaks](https://github.com/tjorvi/nanokern/issues).

> Development is heavily AI-assisted. The system has [known gaps](TODO.md) and hasn’t been [hardened for hostile workloads](THREAT_MODEL.md).

## Run Claude Code and Codex with nanoagent

**[Homebrew](https://github.com/tjorvi/nanokern/blob/v0.1.18/README.md#install-with-homebrew)** · **[mise](https://github.com/tjorvi/nanokern/blob/v0.1.18/README.md#install-with-mise-on-apple-silicon)** · **[Host configuration](https://github.com/tjorvi/nanokern/blob/v0.1.18/docs/agent-workflows.md#host-configuration)** · **[MCP API](https://github.com/tjorvi/nanokern/blob/v0.1.18/docs/agent-workflows.md#parent-mcp-api)**

Install [v0.1.18](https://github.com/tjorvi/nanokern/releases/tag/v0.1.18) on Apple silicon with
`brew install tjorvi/tap/nanokern` or `mise use github:tjorvi/nanokern@0.1.18`.
Point your MCP client at **`nanoagent mcp`**. It waits for JSON-RPC on stdin.
Each `start_session` boots a fresh VM. Choose workspace mounts, network rules
and parent tools within the host’s configured permissions. Nanoagent keeps
[guest changes and conversation histories](https://github.com/tjorvi/nanokern/blob/v0.1.18/docs/agent-workflows.md#saved-files)
in a private host directory per agent. Existing names stay reserved after cancellation.

The first session pulls its runtime and selected CLI into
[nanostore](https://github.com/tjorvi/nanokern/blob/v0.1.18/docs/agent-workflows.md#on-demand-pulls-and-nanostore).
No checkout, Docker or separate guest setup is needed. Use `nanoagent pull`
to prefetch both CLIs or `nanoagent mcp --no-pull` to disable downloads.
Try the offline probe without credentials. For live agents, configure the
[host policies](https://github.com/tjorvi/nanokern/blob/v0.1.18/docs/agent-workflows.md#host-configuration)
and run `nanoagent login codex` or `nanoagent login claude` on the Mac.
Approve [sign-in](https://github.com/tjorvi/nanokern/blob/v0.1.18/docs/agent-workflows.md#provider-login-and-desktop-registration)
in your browser. No separate Borderguard or host agent CLI is required.

### Claude work SSO and Amazon Bedrock

For Claude work SSO, run `nanoagent login claude --sso --email you@company.com`.
The email hint is optional. Add `--force` to replace a saved login after
successful authorization.

For [Amazon Bedrock](https://docs.aws.amazon.com/bedrock/latest/userguide/inference-messages-api.html)
start the MCP server with a named AWS profile. Skip the first
command unless the profile uses IAM Identity Center.

```sh
aws sso login --profile work
AWS_PROFILE=work nanoagent mcp
```

If a desktop client starts nanoagent, set `AWS_PROFILE` in its MCP server
environment and restart the server. No Claude login or nanoagent config file
is required. Call `start_session` with a model enabled for your account.

```json
{
  "profile": "claude",
  "network_policy": "bedrock",
  "model": "us.anthropic.claude-sonnet-4-6",
  "task": "Reply with OK",
  "mounts": [],
  "tools": []
}
```

Setting `AWS_PROFILE` allows MCP callers to use the built-in `bedrock` policy
with that profile. It ignores `AWS_BEARER_TOKEN_BEDROCK` and looks for the
region in `AWS_REGION`, then `AWS_DEFAULT_REGION`, then the profile's `region`.
The SSO login region can differ. Use separate profile names for static keys
and SSO. Use IAM to restrict model access.

To pin the region and default model, add a policy in the host's
`~/.config/nanoagent/config.toml` (or the file named by `NANOAGENT_CONFIG`).
Any configured Bedrock policy or policy named `bedrock` disables the shortcut.

```toml
[network.work]
agent = "claude"
bedrock = { region = "us-east-1", model = "us.anthropic.claude-sonnet-4-6" }
```

For this policy, use `network_policy="work"` and omit `model`. Configured
policies prefer `AWS_BEARER_TOKEN_BEDROCK` when set. Unset it to use
`AWS_PROFILE`. The AWS profile and network policy names are independent.
With a profile, Borderguard signs Bedrock requests on the Mac
and refreshes temporary credentials on the next request within five minutes
of expiry. Use an [SSO session profile](https://docs.aws.amazon.com/sdkref/latest/guide/feature-sso-credentials.html)
for automatic SSO token renewal. Repeat the AWS login when the underlying
session expires. Named profiles with static keys or assumed roles also work.

For a short-lived bearer token, restart the MCP server with a fresh token
when it expires.

## Pull and inspect OCI images with nanostore

The v0.1.18 package includes `nanostore`. In a checkout run
`mise exec -- just nanostore` and use `build/bin/nanostore`.

```sh
nanostore pull alpine
nanostore ls
nanostore inspect alpine
nanostore path alpine
```

`pull` downloads a public image for Linux ARM64 and prints its absolute
[OCI layout](https://github.com/opencontainers/image-spec/blob/main/image-layout.md)
directory. `path` resolves that directory offline. It contains the index
and blobs, not an unpacked root filesystem. `inspect` checks the manifest
digest and prints the manifest as JSON. None of these commands starts a VM
or needs a daemon.

```sh
nanostore pull alpine:latest --platform linux/amd64 --store ./images
nanostore path alpine --from ./images --from default
nanostore inspect latest --from "$(nanostore path alpine)"
```

The default store is `$XDG_DATA_HOME/nanostore` or `~/.local/share/nanostore`.
Use one trusted `--store` for a pull. For reads, repeat `--from` to search
stores or standalone layouts in order. `ls` prints names, manifest digest
and path. A full `sha256:…` digest disambiguates duplicate tags.

Each pull selects one platform. Pulling the same name again updates its
relative link in `.refs/` after success. Older layouts remain available
by digest. Nanoagent can [reuse the same store](docs/agent-workflows.md#choosing-stores)
for its pinned Python base. Its guest tools and NanoFS files stay separate.

[Composable workloads and typed interfaces](docs/composable-workloads.md)
explores how a whole team could expose a single MCP tool while keeping
its internal services private.

## What makes nanokern different?

### Let the host allocate memory

I started nanokern to learn how microVMs work and how they talk to the host. What made me keep going was realizing I could ask the host for memory.

The kernel has a 256 MiB RAM pool, yet a Linux process can use gigabytes. The [host runner](src/runner/macos/HostMemory.swift) reserves a separate 8 GiB window that macOS backs on demand. When the guest frees pages, the runner tells macOS it can reclaim them while the VM keeps running.

### Share CPUs between busy VMs

macOS schedules the vCPU threads. Inside each VM, each vCPU picks work from its own queue and can steal from its peers. Threads can move between vCPUs, and several threads from one process can run at once.

By default a VM can use all the vCPUs you give it with `--cpus`. The optional [`tools/share-cpus` launcher](docs/elastic-scheduling.md) lets VMs share a CPU budget. Two busy four-vCPU guests can run two vCPUs each. When one finishes, the other can use all four again. Linux sees the same four CPUs throughout.

### One filesystem, many kernels

Multiple VMs and your Mac share a live workspace. Guests read files and walk directories directly in shared memory with zero VM exits. Save a file [on your Mac](tests/nanofs-host) or [in another VM](tests/nanofs-shared) and a sleeping process wakes up through ordinary `inotify`.

### Overlay anything, anywhere

Layer an OCI image over the root filesystem, give `/usr/local` its own writable overlay and punch a hole through a mount to expose the directory underneath. The VFS flattens nested lower layers. [Our test stacks 1,000 lower directories](tests/guest-io.c#L792).

### Inject credentials *across namespaces*

I used to wrap the Docker CLI to rewrite Dockerfiles on the fly so a build could fetch private dependencies. With nanokern, the build can send a placeholder from inside its own namespace. When the request goes through `nanogate`, [`borderguard` on the host](src/borderguard/crates/borderguard-host/src/upstream.rs#L145) swaps in the real token only for an approved destination. The token never enters the VM.

### Implement a Linux syscall in Python

An ordinary Python process inside the VM can handle syscalls for an entire process tree. Edit [the `getrusage` handler](src/nanolin/ext/process/resources.py#L80) and [start a fresh guest shell](#run-an-interactive-linux-shell-no-host-linux-service) to try it without recompiling the kernel.

## Benchmarks

These runs use a single VM with exclusive access to its `nanofs` image. The shared workspace above uses a host coordinator for writes.

![pnpm install benchmark: nanokern + nanofs vs Docker vs host-dir mount](docs/assets/bench-pnpm.svg)

![Filesystem microbenchmark: nanokern + nanofs vs Docker](docs/assets/bench-fs.svg)

### How is a microkernel beating Docker here?

Most of that speedup comes from **`nanofs`** — a filesystem designed for microVMs rather than bare-metal servers (see [below](#nanofs--a-filesystem-built-for-microvms)):

- **The "we're a microVM" cheat — skip crash-recovery work during disposable runs:** Linux (`ext4`) has to assume it's running on a server that could lose power at any millisecond and stay up for years, so it constantly does extra safety and housekeeping work on every write. A microVM runs a short-lived task on a cheap copy of an image — if it crashes halfway through `pnpm install`, nobody wants a half-baked `node_modules` recovered; you throw the copy away and retry. So `nanofs` stays fast and simple while the VM is running, saves cleanly on exit, and tidies up the image offline between runs.
- **Let macOS be the cache (zero VM exits):** `nanofs` maps one host file straight into the VM's memory, so macOS's own file cache does the caching automatically — reads and writes run at memory speed without bouncing back and forth to the host (**0** device exits vs. 304k on a host folder mount).
- **Hide 47,000 files from macOS:** Mounting a macOS folder directly triggers Spotlight, file watchers, and slow APFS hardlinks on every single file (`linkat` averaged 607 µs). Keeping the workspace inside one sparse host file drops that to **5.4 µs** — and lets you clone the whole workspace in ~1 ms.
- **Where Docker still wins (honestly):** Tiny read-only loops like `stat` (0.66×) and `open + read + close` (0.56×) are still faster in Linux's in-kernel cache than hopping to our userspace VFS.

Reproduce the filesystem microbenchmark yourself with `./bench/fs/run --docker` (baseline measured on Colima / Ubuntu 24.04, Linux 6.8, `ext4`/`overlay2`, `--cpus=1`).

---

## Why a microVM-dedicated kernel?

Consider what happens if a VM dies halfway through `pnpm install`. On a disposable workspace, you can discard the failed run and retry from a clean copy. That changes how much work the filesystem needs to do on every write.

| Property | Bare-metal computer | MicroVM | What that lets the OS do |
| --- | --- | --- | --- |
| **Lifetime** | Long-lived; must survive power loss at any millisecond | Short-lived; often a single disposable task on a cheap clone | Task-scoped durability (commit-or-abandon), work-fast / compact-offline FS, instant CoW checkpoints & rollback |
| **What's underneath** | Raw RAM and raw disks | A capable host OS with virtual memory and a unified page cache | Host-delegated memory (`MADV_FREE`), zero guest page cache (`mmap`-backed `nanofs`), zero-exit telemetry from outside (`nanostat`) |
| **Hardware** | Thousands of devices (ACPI, PCI, USB, GPUs) | Minimal virtual CPU + shared memory rings | Tiny EL1 microkernel, no driver zoo, page size matching the host |
| **Boundary** | Standalone machine on a LAN with raw NICs | Isolated sandbox whose every I/O path is mediated by the host | Zero host access by default, structured capability services (`nanogate` + host-held credentials), host-declared free-standing overlays |
| **Multiplicity** | One standalone box | Many ephemeral VMs running side by side on one host | Coherent multi-VM + host workspace sharing (`--nanofs-shared`, zero-copy RPC, cross-VM `inotify`, live NFSv3) |

---

## What actually runs on it today

Despite being an experimental microkernel with zero Linux code in EL1, unmodified AArch64 Linux binaries run on `nanokern` + `nanolin`:

- **Real dev & agent workflows:** `pnpm install` (47,000 files / 962 MiB — **faster than single-CPU Docker**), Node.js, Claude Code CLI, Python (including `asyncio` & `multiprocessing`), Go, GCC, Vim, `tmux`, interactive Bash with job control.
- **Full distros & package builds:** Alpine 3.22 (musl), Ubuntu 24.04 (glibc), and Nix (`nix-build` / `nix run`).
- **GUI & heavy tools:** FreeCAD and Blender rendering on a virtual display.
- **Containers and Kubernetes** use the guest dispatcher. The experimental split worker still needs managed networking before the [Kubernetes node test](#kubernetes-smoke-test) can pass on this branch.

---

## Architecture

![nanokern architecture overview](docs/assets/architecture.svg)

| Component | Directory | Role |
| --- | --- | --- |
| **`nanokern`** | `src/nanokern/`, `src/runner/` | Linux-agnostic EL1 microkernel, ABI, `limits.rs`, native EL0 runtime, and VMM runner (`src/runner/macos/`). |
| **`nanolin`** | `src/nanolin/core/`, `src/nanolin/ext/` | Linux personality: compiled EL0 Rust core (supervisor, VFS, vDSO) + programmable Python extension/dispatcher layer. |
| **`nanofs`** | `src/nanofs/` | Zero-cache, `mmap`-backed microVM filesystem with checkpoints, OCI layer export, multi-VM sharing, and NFSv3. |
| **`nanogate`** | `src/nanogate/` | Capability-based host service boundary (structured HTTP over shared-memory rings + host TLS endpoint). |
| **`nanoagent`** | `src/nanoagent/` | [Go stdio MCP server](docs/agent-workflows.md) for fresh Claude Code and Codex VMs with layered egress, workspace mounts and parent-defined tools. |
| **`borderguard`** | `src/borderguard/` | Pluggable `nanogate` egress provider: declarative policy engine (with multi-authority named policies), host-held credentials, and audit logging. |
| **`nanostat`** | `src/nanostat/` | Zero-exit external observability reading guest & host counters/histograms directly from RAM. |

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full design and [tests/test_architecture.py](tests/test_architecture.py) for the static verifier enforcing zero dependency cycles at every directory level.

---

## `nanofs` — a filesystem built for microVMs

`nanokern` supports composable mounts — including **host directory mounts** and in-memory `tmpfs` (also backed by RAM `nanofs`) — because different workloads want different tradeoffs. Building a filesystem *specifically* for microVMs turned out to be the star of the show.

General-purpose filesystems (`ext4`, APFS, XFS) are designed for a long-lived bare-metal machine that might lose power at any millisecond and has no host OS underneath it. `nanofs` takes five completely different options:

1. **One sparse host file, not a host directory mount**
   Mounting a macOS host directory directly hits a wall: APFS serializes hardlinks (`linkat`) and fires FSEvents, Spotlight, and EndpointSecurity on every file create/rename/close. On a 47,000-file `pnpm install`, a direct synchronous host-dir mount spent **52.5 s** in the VFS (`linkat` averaged 607 µs). Packing the filesystem into a single sparse host file hides all 47,000 files from APFS, clones in ~1 ms with `cp -c`, and lets the guest run metadata operations at memory speed.
2. **Zero guest page cache — the host cache *is* the page cache**
   The runner `mmap(MAP_SHARED)`s the sparse image and maps it straight into the EL0 VFS's address space via `hv_vm_map` (32 MiB L2 blocks, costing a single 16 KiB page table in EL1). Pages fault in lazily through macOS's unified buffer cache and are reclaimed automatically under pressure. Reads, `stat`, path walks, `readdir`, and single-VM writes require **zero VM exits** and no `virtio-blk` in the hot path. Programs [run straight from the image](src/nanofs/DESIGN.md#programs-run-from-the-image) too. Start many VMs on one image with `--nanofs base.nfs:/:overlay`: they share its pages in macOS's cache, and each keeps its changes in its own memory.
3. **Task-scoped durability (commit-or-abandon)**
   MicroVMs typically run short-lived tasks (an agent session, a build, a test suite) on cheap clones. Nobody wants a half-finished `node_modules` recovered after a crashed VM — you discard the clone and retry. Skipping mid-run `F_FULLFSYNC` barriers and WAL double-writes lets writes fly in host RAM, flipping the double-buffered superblock once on clean exit.
   For a private writable APFS image, add [`--nanofs-durable`](src/nanofs/DESIGN.md#experimental-durable-private-images) to publish a new image on sync and clean exit. This experimental mode pays for host flushes. The benchmark write figures above use the disposable default.

4. **Two-phase lifecycle: work-fast, optimize offline**
   Instead of paying for online B-tree rebalancing, extent coalescing, and tombstone reclamation during live execution, `nanofs` bump-allocates while the VM is running and leaves cleanup (compacting directories, defragmenting extents, deduplicating, punching holes) to an offline pass (`nanofs-tool compact`) between runs.
5. **MicroVM-native superpowers: checkpoints, OCI layers, and multi-VM sharing**
   - **Two checkpoint modes:**
     - *Lightweight (`--cow=off`):* Almost zero overhead; tracks per-inode checkpoint stamps so `nanofs-tool layer` can extract clean **OCI `.tar` layers** directly from any checkpoint diff (and `nanofs-tool apply` applies layers directly) — no `overlayfs` required.
     - *CoW rollbackable (`--cow=on`):* Preserves old pages and an inode undo log for **instant rollback** to any checkpoint (triggered manually, from inside the guest, on layer apply, or automatically on VM start/stop).
   - **Coherent multi-VM + macOS host sharing (`--nanofs-shared`):** Untrusted VMs map the image **read-only** for wait-free, zero-exit reads, while writes go over a zero-copy shared-memory RPC ring to a host coordinator (`nanofs-coord`) that linearizes `O_CREAT|O_EXCL` (`.git/index.lock` safe!) and broadcasts instant cross-VM/host `inotify` events via IRQ. A built-in **NFSv3 server** lets macOS host tools mount and edit the exact same live workspace simultaneously.

The [checkpoint test](tests/nanofs-ckpt) exports a run as an OCI layer, rolls back the image and reapplies the layer. An open question for experimenters is [whether a whole build could be a filesystem transaction](docs/nanofs-transactions.md).

See [src/nanofs/DESIGN.md](src/nanofs/DESIGN.md) for the full on-disk layout, benchmarks, and design notes.

### Build an OCI image in nanokern

On Apple silicon with `jq` installed, run [examples/build-oci](examples/build-oci) with a new output path.

```sh
./boot
./src/nanofs/coord/build
mise exec -- just nanostore
./examples/build-oci ./build/hello-alpine
build/bin/nanostore inspect latest --from ./build/hello-alpine
```

The example pulls `alpine:3.22` from Docker Hub, applies its layers to NanoFS and takes a checkpoint. Alpine's shell writes a greeting to `/etc/motd` inside the VM. The example appends the changes as a layer to a new OCI layout tagged `latest`, then boots a fresh read-only copy from that layout to verify the greeting. No Docker daemon is needed.

### Offline image tools

Use [tools/nanofs](tools/nanofs) with a stopped image or overlay. Choose a new output path or a new local Git branch. The first NanoFS export builds `build/nanofs-tool` if needed.

```sh
tools/nanofs pack ./rootfs root.nfs
tools/nanofs extract root.nfs ./copy
tools/nanofs oci root.nfs ./base
tools/nanofs overlay ./base ./changes ./updated
tools/nanofs git "$PWD:HEAD" ./changes vm-result -m "Apply VM edits"
```

`oci` and `overlay` write a local single-image OCI layout tagged `latest`. New images default to Linux arm64 with no startup command. An overlay keeps the base layers and runtime settings.

`git REPO:REV SOURCE NEW_BRANCH` writes one commit on top of the specified revision and prints its ID. It leaves the checkout, index and existing branches alone. Use the same commit ID for the VM's `--git` mount and the export if the branch might move. Git stores file contents, symlinks and executable bits. Empty directories, ownership and timestamps are omitted.

All three commands accept the same sources.

- A NanoFS image or an uncompressed layer tar named `*.tar`.
- A directory of changes with inline `.wh.NAME` deletion markers and `.wh..wh..opq` opaque directories. The tool also accepts `.ovlwh.NAME` and `.ovlwh..opq`.
- A stopped VM overlay directory containing `upper/` and `work/`. Pass their parent directly. Only upper entries and the corresponding deletions are exported. Use the original directories because the work metadata identifies directories by inode. For other names, pass the upper directory as the source and add `--workdir PATH`.

For a NanoFS input, use `--from ID` to export changes since a checkpoint, including `.wh.*` deletion markers. Use `--to ID` to stop at a historical checkpoint with continuous CoW history. Omit both for the current tree.

```sh
build/nanofs-tool list root.nfs
tools/nanofs extract root.nfs ./changes --from 1 --to 2
tools/nanofs oci root.nfs ./v1 --to 1
tools/nanofs overlay ./v1 root.nfs ./v2 --from 1 --to 2
tools/nanofs git "$PWD:main" root.nfs vm-checkpoint --from 1 --to 2
build/nanofs-tool layer root.nfs 1 --to 2 change.tar
```

---

## Other options for a microVM kernel

### 1. Host-delegated memory management
`nanolin` decides which virtual addresses a Linux process can use, with what permissions and which mappings it shares. EL1 assigns private pages from the host window and installs the mappings. When a process unmaps memory or exits, EL1 batches the freed page indices and the runner marks those pages reclaimable with `MADV_FREE`. The [page reuse test](tests/linux-reuse.c) cycles through 7 GiB of anonymous mappings in a 6 GiB private window and checks that reused pages read as zero.

I plan to let the host set a memory budget for each VM. With more information from the guest, the host could also take the requesting process, user or allocation rate into account. Those are ideas for future experiments.

### 2. Linux as a pluggable personality (`nanolin`)
The [Linux personality](src/nanokern/kernel/personality/linux.rs) decodes
`svc #0` and sends calls through profiling, seccomp, inherited handlers,
the VFS and the supervisor. Guest-installed handlers run as separate processes.
EL0 Rust implements the loader, futexes, signals, VFS and an optional
smoltcp worker. The vDSO handles clock reads without a trap.

- **The programmable layer lives in `src/nanolin/ext/` (Python):** Rarely-called Linux compatibility corners (netlink, cgroups, `/proc`, SysV IPC) and experimental microVM-native extensions run in a guest Python dispatcher — an ordinary Linux process inside the VM that binds its child tree via `BIND_SERVICE`, letting you prototype new syscalls or weird ideas in Python and port to Rust *only* when the profiler proves they matter.
- **Pragmatic, not dogmatic:** Running `nanolin` in EL0 gives extra isolation for agentic/untrusted workloads and keeps the EL1 kernel tiny, while the chain architecture means hot paths can move into EL1 if profiler numbers ever justify it. Every chosen table size and constant lives in [`src/nanokern/limits.rs`](src/nanokern/limits.rs) with its measured memory/time cost and overflow behavior.

### 3. Capability-based networking (`nanogate` + `borderguard`), with BYO options
By default, **nothing leaves the VM** — no virtual NIC, no raw sockets, no host filesystem. When a workload needs network access, you choose the boundary:
- **Structured HTTP (`nanogate`)** — The guest gateway resolves IPv4 names to `127.0.0.80` and translates HTTP into structured requests for the host provider. For intercepted HTTPS, the host runs TLS with a fresh CA per VM and keeps all server private keys. Nanolin presents the public CA through read-only `/certs`, distro paths and environment variables. Borderguard checks outbound requests before replacing credential placeholders on the host.
- **Pluggable providers (`borderguard` or BYO):** `nanogate` is policy-agnostic — you can write your own provider in ~50 lines of Rust, or use **`borderguard`** (included) for declarative semantic egress policies, **layered multi-authority named policies** (`--policy org=... --policy human=... --policy agent=...`, intersected with `denied_by` attribution), audit logging, and **host-held credentials** (real API keys never enter the VM; the guest only sees placeholders).
- **Lower-level networking (opt-in):** The goal isn't to be draconic. Secure-by-default structured HTTP covers most agent and build workloads, while opt-in raw networking fits right alongside it for workloads that genuinely need arbitrary TCP/UDP/ICMP.

### 4. Composable VFS mounts & free-standing overlays
Use `--git "$PWD:HEAD:/workspace"` to give the guest a read-only snapshot of a local Git revision. Repeat the flag to compare revisions, for example `--git "$PWD:main:/base" --git "$PWD:HEAD~1:/previous"`. Branches, tags and commit IDs work. The guest sees ordinary files, with no Git metadata or uncommitted changes. For a private writable view, use `--git "$PWD:HEAD:/workspace:overlay"`. See [the mount details](SPEC.md#linux-without-the-host-service) for storage costs.

To save edits to an existing experiment branch, use `--git "$PWD:experiment:/workspace:rw"`. A successful VM exit commits a changed tree only if the branch still points to its startup commit. The runner leaves your working files and index alone. Prefer an experiment branch that is not checked out, since advancing the current branch changes the commit that Git compares your index against.

Repeat `--nanofs`, `--guest-tmpfs`, `--mount` and `--git` together at distinct paths. Add `:overlay` to any of them for a temporary writable layer. For example, a VM can use `--nanofs root.nfs:/:overlay --nanofs data.nfs:/data:rw --git "$PWD:HEAD:/src:overlay" --guest-tmpfs /tmp`. Edits to `/data` persist. Other changes in this example disappear on exit. See [Nanoagent snapshot sources](src/nanoagent/SPEC.md#snapshot-sources) for named grants.

Use `--mount "$PWD:/workspace:rw"` to share a live Mac directory with the guest. Writes and deletions affect the Mac immediately. Use `:ro` for read-only access. You can repeat the flag at distinct guest paths and combine it with NanoFS and guest tmpfs. With a host mount, absolute program paths resolve inside the guest.

For example, after `./boot`, run a Linux binary from a read-only directory with a writable working tree at `/data`.

```sh
./examples/build-linux linux-el0-files
work=$(mktemp -d)
build/nano --mount build:/bin:ro --mount "$work:/data:rw" --guest-tmpfs /ram \
    build/kernel.bin /bin/linux-el0-files -- write
cat "$work/dir/b"
```

The guest VFS resolves paths and sends [filesystem operations](SPEC.md#host-directory-mounts) to the Mac. No host Linux service is needed.

At startup, `--host-linux-service` lets the host compose a guest filesystem in order. Each `--overlay` or `--overlay-image` uses the view already visible at its target as the lower layer. A [pass-through hole](tests/test_overlay.py#L622) such as `--hole /workspace/shared` routes reads and writes to the underlying subtree, so changes there can outlive a disposable overlay.

At runtime, guests use [Linux-style overlay mounts](src/nanolin/core/vfs/overlay.rs#L129) with explicit lower directories and an optional writable upper and work directory. The EL0 VFS handles lookup, directory merging, whiteouts and copy-up for both kinds of overlay.

### 5. Zero-exit observability (`nanostat`)
Because the host already sees guest RAM, the kernel, VFS, supervisor, and runner write self-describing counters and log-bucket latency histograms into dedicated memory regions. `nanostat` reads them live from outside the VM with **zero VM exits** and **~1.5% overhead** — lining up guest syscall latencies, EL0 server times, and host VM exits in one view without eBPF, `ptrace`, or stopping the VM.

**Did the guest get the CPU time it needed?** `nanostat` shows the Mac runner PID, estimated host CPU contention and how much CPU each vCPU thread received. Match the PID to Activity Monitor, then look at the guest process groups below it. The [host and guest figures](SPEC.md#host-cpu-availability) measure different things.

To [profile a VM after it exits](tests/metrics), run `NANO_METRICS=build/run.jsonl ./boot`, then `./src/nanostat/nanostat build/run.jsonl`. Its `python` line says whether the run touched the Linux service's Python, and how much.

---

## Use cases

`nanokern` is a general microVM OS experiment, born of, inspired by, and built for a world full of AI agents — and its tradeoffs shine in a few concrete places:

- **Encapsulating AI agents:** A microVM is the ideal vessel to run an untrusted or autonomous agent safely — zero host access by default, structured HTTP egress via `nanogate` + `borderguard` (real API tokens stay on the host, with layered `org` / `human` / `agent` policies), and instant CoW checkpoints to roll back bad edits.
- **Execution vessels *used by* a bigger agent:** A microVM is equally good as a disposable tool an orchestrating agent spawns on demand — ~1 ms `cp -c` workspace clones, free-standing overlays, faster-than-Docker package installs, and `--nanofs-shared` so parallel worker VMs (and the host) collaborate coherently on the same repo.
- **Fast, isolated dev & CI environments:** Sub-second boot, Nix builds, and direct OCI layer export from `nanofs` checkpoints.
- **OS & microkernel experimentation:** A small, readable codebase where every chosen limit and its memory/time cost is documented in [`src/nanokern/limits.rs`](src/nanokern/limits.rs), and where you can prototype new Linux syscalls or experimental extensions in `src/nanolin/ext/` before porting hot paths to Rust.

---

## You can build your own kernel now

A separate point worth making on its own: **writing a kernel is no longer a multi-year bare-metal rite of passage.**

Once you only have to target a microVM — no ACPI, no PCI zoo, no GPUs, no 35 years of legacy hardware drivers — the surface area collapses. Whether you're a teenager experimenting on a laptop or a megacorp with a specific workload that general-purpose Linux fights against, building a kernel tailored to your workload is now genuinely within reach. `nanokern` is just one exploration of what that design space looks like.

---

## Quick start

Requires **macOS on Apple Silicon**, Xcode Command Line Tools, and [`mise`](https://mise.jdx.dev/). The runner uses `Hypervisor.framework` with one vCPU by default and experimental SMP via `--cpus N`.

```sh
mise install
mise exec -- just test
```

[.tool-versions](.tool-versions) pins the tools. Setup installs the Rust targets
and prepares a host Python environment with uv. `just test`, `just test-netns` and
`just test-k8s` run setup automatically. With mise activated in your
shell you can use `just` directly. Otherwise prefix the commands below with
`mise exec --`. Run `just` to list the [recipes](Justfile).

`just boot` runs `./boot` to build the kernel and sign the Swift runner. It
checks the exit status and the output of the parent/child example.

```text
hello from child
child exited with 42
```

| Command | What it does |
| --- | --- |
| `just build` | Boot and build NanoFS tools, nanogate and Borderguard |
| `just check` | Run host Python checks without a VM |
| `just test` | Build, check and run filesystem, inherited-service, networking, Borderguard, NanoStore and metrics tests |
| `just test-netns` | Test scoped networking, namespace isolation, policy and process provenance on one and four vCPUs |
| `just test-k8s` | Boot a single-node Kubernetes cluster and exercise pods, DNS, services, scaling and rollout |
| `just test-fs` / `just test-network` | Run a focused group of VM tests |
| `just bench` | Run the NanoFS microbenchmark |
| `just shell` | Open Alpine Bash with the Linux dispatcher in guest CPython |

The main suite needs neither Docker nor provider accounts. Initial tool and
dependency downloads require network access. The interactive shell needs a
running Docker daemon to build its Alpine root the first time.

### Inherited syscall services (experimental)

A guest can extend the system calls its children see. It opens a mailbox,
prepends a handler for a call number, then starts a child. A matching call
arrives with the caller's arguments and a single-use reply token. The handler
can answer or pass the call to the next handler. Fork and exec preserve the
client's chain. The service runs as an ordinary process and can itself use
the system calls it handles for its children.

For example, on a NanoFS root containing Linux ARM64 `/bin/uname`, run the wrapper like this.

```sh
build/nano --no-network --nanofs root.nfs:/:ro build/kernel.bin \
    withhostname=build/withhostname -- orchard /bin/uname -n
# orchard
```

[withhostname](src/nanolin/core/withhostname.c) is an ordinary guest program.
It answers `uname`, serves fixed hostname and domainname files under
`/proc/sys/kernel`, and refuses attempts to change them. Nesting another
wrapper overrides the view for that subtree. It recognises exact absolute
paths and stays alive until the command exits. This demonstrates a fixed
view. Mutable UTS namespaces and joining another namespace remain separate
work.

The [C API](src/nanokern/guest/services.h) includes bounded transfers and
descriptor-backed services. An [ordinary guest device](tests/el0-network/provider.c)
can return an fd and report readiness even in a build without smoltcp.
See also the [native Rust API](src/nanokern/guest/services.rs),
[five-process example](tests/el0-network/services.c) and
[service ABI](SPEC.md#inherited-services).

### Optional guest networking (experimental)

There are two builds. `NANO_INTERNET=0 ./boot` omits smoltcp and both
network launchers. The corresponding bundle also omits the DNS
and TCP gateway. The default `./boot` builds a separate EL0 network service.
Both builds keep Unix sockets. Run `tests/el0-network/run` after either build.

In the split build, guest networking is VM-wide by default. Use
`--no-network` to leave the service out at launch. With `--scoped-network`,
each process starts offline unless it inherits an enabled binding. To run a
program from a guest disk under the wrapper, use the loose runner as follows.

```sh
build/nano --scoped-network --nanofs root.nfs:/:ro build/kernel.bin \
    withnetwork=build/withnetwork -- /bin/my-program
```

For selective opt-in inside a guest, put `build/withnetwork` on the disk
as `/bin/withnetwork` and run `withnetwork PROGRAM [ARG ...]` from an
unwrapped parent. Each wrapper reserves its own mailbox. Its first internet
socket starts a separate EL0 smoltcp process with private loopback and packet
buffers. Children inherit that worker across fork and exec. Independent
trees can listen on the same port. Mailboxes and worker processes are
allocated on demand and released when their last clients exit.

With both guest executables installed on the disk, either order works.

```sh
withnetwork withhostname orchard /bin/my-program
withhostname orchard withnetwork /bin/my-program
```

A single-threaded guest with an empty descriptor-service slot can request
its own fresh stack. The service API cannot select a running stack by ID.
Use the zero build or `--no-network` to omit the supplied stack entirely.
An ordinary guest can still implement a device or protocol in its own tree.

### Adding network namespaces

For loopback TCP and UDP, `withnetwork` is enough. It works without Python.
To give a process tree its own Linux network namespaces, interfaces, routes
and nftables rules, add [withnetns](src/nanolin/core/withnetns).

```sh
build/nano --scoped-network --nanofs root.nfs:/:ro build/kernel.bin \
    withnetwork=build/withnetwork -- /bin/withnetns /bin/my-program
```

The guest disk needs `build/withnetns` at `/bin/withnetns`, Linux ARM64
Python at `/usr/bin/python3` and `src/nanolin/ext` at `/linux/service`.
With both wrappers on the disk, run `withnetwork withnetns PROGRAM`.

`withnetwork` installs a fresh stack and execs `withnetns` in the same
process. That process can manage the stack it installed. A forked child
inherits use of the stack and cannot take over its management. The wrapper
runs the existing Python guest dispatcher, including its other Linux
handlers, and starts the program beneath it. The separate smoltcp worker
moves data and consults the dispatcher for new flows when rules are active.

Two such trees can reuse the same addresses, ports and abstract Unix socket
names. Neither gets a route outside the guest. The gateway still requires
VM-wide networking. `just test-netns` builds a disposable guest using only
the pinned Alpine packages from [the fixture list](tests/k8s.lock).
See the [routing tests and limitations](tests/el0-network/README.md).

### Kubernetes smoke test

Run `just test-k8s` after `mise install`. The first run downloads about
567 MiB of [pinned Linux ARM64 fixtures](tests/k8s.lock) into
`build/k8s/`. Subsequent runs verify the cached files by SHA-256 and
fetch only missing or damaged files. No Docker daemon, host Kubernetes
installation or kubeconfig is needed.

The [node test](tests/python-node.py) creates a fresh 4 GiB sparse NanoFS
disk and a temporary service-account key. It runs under `withnetwork withnetns`,
boots Kubernetes 1.31.2, waits for the node to become ready, runs workloads
through containerd and runc, then checks CoreDNS and a rolling deployment. Look for
`node checks passed`. The test removes its disk and key on exit.

### Bundle the guest runtime

```sh
just test-bundle
build/nanokern hello
```

`just bundle` builds an ad-hoc signed Apple silicon executable containing
the kernel, Linux supervisor, VFS, gateway and native smoke test. `just test-bundle` also moves
a copy away from the build tree and checks native and Linux workloads.
Applications, filesystem images and host services remain separate. To use
the built-in gateway behind Borderguard with an existing agent image, run

```sh
build/borderguard/release/nano-borderguard --sessions build/workload-sessions \
  gateway build/nanokern --bundled --nanofs build/agent.nfs:/:overlay \
  --guest-tmpfs /tmp @gateway -- /usr/bin/python3 /linux/service/guest.py /bin/bash -c 'node --version'
```

For loose development images keep using `build/nano build/kernel.bin ...`.
See the [mapping details](SPEC.md#bundled-guest-images).

### Check a VM boot

After `just bundle`, run `build/nanokern doctor`. The commands below use
the installed command name. The doctor command requires nanokern
v0.1.2 or later.

```sh
nanokern hello
nanokern doctor
nanokern doctor --verbose
```

`hello` boots a native parent and child. The child sleeps for 20 ms, writes
to a pipe and exits with status 42. The parent prints the message, checks
the child's status and exits 0. Use `hello --no-sleep` to skip the timer.
If the test stalls, the runner reports its last stage, requests CPU samples
and exits 124 after six seconds. The timeout only applies to `hello`.

Starting in v0.1.4, an unexpected guest kernel exception that reaches
the fatal handler reports the fault and exits with status 1 immediately.
For synchronous faults, the short code identifies the faulting instruction.

`doctor` runs the no-sleep control and repeats the original test with
mapped and copied kernel pages. It checks exit status and guest output.
Starting in v0.1.3, a timeout includes a short location when the CPU
responds. `K-` identifies an instruction in the guest kernel and `P-` one
in a guest program. The offset is specific to the build. It tells you
where the CPU was sampled, which may differ from the cause of the stall.
Use `--verbose` to include raw registers and startup traces. The
report includes the host OS and chip, checks installed helpers and flags
missing optional guest data separately. It needs no login, network or
Linux image. Missing optional data alone leaves the exit status at 0.

### Install with mise on Apple silicon

Install v0.1.18 from GitHub Releases with the
[GitHub backend](https://mise.jdx.dev/dev-tools/backends/github.html)
in a project that uses nanokern.

```sh
mise use github:tjorvi/nanokern@0.1.18
mise exec -- nanokern hello
mise which nanoagent
```

One tool provides both commands from `bin/`. Borderguard stays private in
`libexec/`. Use `mise use -g` for a user-wide installation.

For a local build, run `just package` in this checkout. Copy the generated
`build/dist/nanokern.mise.toml` into an empty project as `mise.toml` or merge
its tool entry into an existing config. Run `mise install` there. This uses
the [HTTP backend](https://mise.jdx.dev/dev-tools/backends/http.html) with
a local file URL and a pinned SHA256 digest. Keep the archive in place for
reinstalls. The same guest data setup below works with either package manager.

`just test-package` checks both mise backends in separate temporary directories.
It serves a release fixture on loopback and runs the workload and MCP tests
with the commands installed by mise's GitHub backend.

### Install with Homebrew

```sh
brew install tjorvi/tap/nanokern
nanokern hello
```

Run `nanoagent mcp` directly. The separate guest data below is for
`nanokern workload` and legacy images.

#### Build a local tap for development

On Apple silicon, after the build setup above, run

```sh
just package
./packaging/install-local
nanokern version
nanokern hello
nanokern catalog
```

This creates a local tap called `nanokern/local` backed by this checkout.
This development formula links `nanokern`, `nanoagent` and `nanostore`.
The runner and MCP server use the same private `libexec/nano-borderguard`
and `share/nanokern/borderguard/{catalog,schemas}` in the installed keg.
The archive contains no host Python runtime, credentials or guest filesystem.

For `nanokern workload` or a legacy agent image, seed the user data directory once from
an existing `just setup-agents` build. Stop any sessions writing to the
source image first.

```sh
./packaging/install-agent-data
nanokern workload "$PWD" node --version
codex mcp add nanoagent -- "$(command -v nanoagent)" mcp
```

The installer copies only `agent.nfs` and the two Linux Codex binaries into
`~/.local/share/nanokern` (override with `NANOKERN_DATA_HOME`). It refuses
to overwrite existing data. Installed nanoagent defaults to
`~/.config/nanoagent/config.json`. See the [agent guide](docs/agent-workflows.md)
for mount aliases, policies and logins.

`just test-package` exercises a relocated archive after `just setup-agents`.
Run `./tests/package "$(brew --prefix)/bin"` to test the linked commands.
To remove the local installation, run `brew uninstall nanokern` then
`brew untap nanokern/local`. User data stays in place.

`just package` writes the arm64 tarball, `SHA256SUMS` and a formula under
`build/dist/`. The formula installs the prebuilt archive directly. Set
`NANOKERN_RELEASE_URL` to the HTTPS directory containing the tarball when
generating a formula for a remote tap. Packaging does not publish anything.

### Publish a release

On Apple silicon, sync `main` with origin and run `just release-check vX.Y.Z`.
Write a title on the first line of `build/notes.md`, then a blank line and
Markdown release notes. Run `just publish vX.Y.Z build/notes.md` to bump versions,
test the package, push the release commit and tag, publish verified GitHub
assets and update Homebrew. If publication stops after saving
`build/dist/vX.Y.Z/release.json`, inspect the remote state and run
`just publish-resume vX.Y.Z` from the release commit to reuse the tested files.

### Run a real project on another Mac

Start Docker for the initial Debian image build. Run from the checkout root.

```sh
just setup-agents test-agents
just workload /path/to/project node --version
just workload /path/to/project python3 -m unittest discover
just workload /path/to/project bash -c 'cp -R . /work/project && cd /work/project && node --test'
```

`setup-agents` builds the Go MCP server and prepares the Linux Codex binaries and
the image containing Node, Python and Claude Code. It reuses existing assets.
`test-agents` uses local stand-ins with test credentials. See the
[agent setup guide](docs/agent-workflows.md) for live logins and `just mcp`.

Each `workload` invocation runs the supplied command in a new VM at
`/workspace`. The selected Mac directory is read-only. Use a dedicated
directory without secrets. The guest can write to `/work` and `/tmp`, and
those changes disappear on exit. External HTTP is denied by default.
The command's exit status propagates to the recipe.

For an actual npm registry fetch, run `just pnpm-install /path/to/project`.
This copies the project's manifest, lockfile and optional workspace file
into a disposable image and runs a frozen install with lifecycle scripts
disabled. Its egress policy permits npm package metadata, tarballs and signed
provenance reads. It leaves the host's dependencies untouched. Both workload
recipes retain Borderguard audits in `build/workload-sessions/` with body
capture disabled.

More examples (Nix, Alpine, Ubuntu, Go, Claude Code + `borderguard`, and Kubernetes) live in [`examples/`](examples/), and reproducible benchmarks live in [`bench/`](bench/).

---

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md) — Design principles, EL1/EL0 split, syscall chains, host services, and observability.
- [THREAT_MODEL.md](THREAT_MODEL.md) — Trust boundaries, adversary model, enforced security properties, and explicit non-goals.
- [src/nanofs/DESIGN.md](src/nanofs/DESIGN.md) — Deep dive into `nanofs` layout, benchmarks, checkpoints, and multi-VM sharing.
- [Sharing CPUs across microVMs](docs/elastic-scheduling.md) — Try the launcher, choose a budget and understand its limits.
- [SPEC.md](SPEC.md) — Machine memory map, catalog format, syscall ABIs, and wire protocols.
- [src/nanokern/limits.rs](src/nanokern/limits.rs) — Every chosen size and count in the guest, with its cost in memory/time and overflow behavior.
- [TODO.md](TODO.md) — Known gaps and what's next.

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
