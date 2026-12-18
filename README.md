# nanokern

*Your microVM is not a computer.*

**AI agents** are mostly fine behind zero-friction vendor classifiers — until you want real, deterministic isolation, both as a sandbox to run an agent inside and as a disposable execution vessel it can spawn on demand. If that's you, `nanokern` is an experimental OS stack built from scratch for microVMs: a freestanding microkernel, a Linux personality (`nanolin`), a zero-cache filesystem (`nanofs`), and a capability-based host gateway (`nanogate`) with declarative egress policy (`borderguard`).

<details>
<summary>Not sure whether you need this? Click here and make up your own mind.</summary>

- **Transparent, deterministic, and yours:** Classifiers are opaque, probabilistic, and vendor-controlled. Here, nothing leaves the VM by default, real API credentials stay on the host, and egress is governed by explicit, inspectable rules you own (`borderguard` — or your own provider) with a full audit log.
- **Cheap blast radius & instant undo:** Clone a workspace in ~1 ms (`cp -c`), take CoW checkpoints before risky edits, roll back cleanly if an agent goes sideways, or discard the clone.
- **Without the usual VM tax:** The main reason people skip VMs on macOS is slow host mounts and bloated images; `nanofs` runs a 47,000-file `pnpm install` faster than single-CPU Docker (Colima, Linux 6.8 `ext4`/`overlay2`).

</details>

> **Status: Experimental & heavily AI-assisted.**
> Yes, a lot of this was vibe-coded — steered by systems engineering, profiler measurements, and strict architectural boundaries. It currently targets a single vCPU on Apple Silicon macOS (`Hypervisor.framework`), has plenty of [known gaps](TODO.md), and is not hardened for hostile multi-tenant production. It *does* run real workloads (including `pnpm`, Nix, Claude Code, FreeCAD, and Kubernetes) and beats single-CPU Docker (Colima, Linux 6.8 `ext4`/`overlay2`) on filesystem-heavy tasks.

---

## Why a microVM-dedicated kernel?

General-purpose OS kernels assume a standalone bare-metal computer: arbitrary hardware, untrusted multi-user persistence, and 10-year uptimes. A microVM is neither standalone nor a generic computer — it's **a workload** (one that happens to be able to run a full Linux or custom environment, like a container) and **a cog in a larger system** that surrounds it:

| Property | Bare-metal computer | MicroVM | What that lets the OS do |
| --- | --- | --- | --- |
| **Lifetime** | Long-lived; must survive power loss at any millisecond | Short-lived; often a single disposable task on a cheap clone | Task-scoped durability (commit-or-abandon), work-fast / compact-offline FS, instant CoW checkpoints & rollback |
| **What's underneath** | Raw RAM and raw disks | A capable host OS with virtual memory and a unified page cache | Host-delegated memory (`MADV_FREE`), zero guest page cache (`mmap`-backed `nanofs`), zero-exit telemetry from outside (`nanostat`) |
| **Hardware** | Thousands of devices (ACPI, PCI, USB, GPUs) | Minimal virtual CPU + shared memory rings | Tiny EL1 microkernel, no driver zoo, page size matching the host |
| **Boundary** | Standalone machine on a LAN with raw NICs | Isolated sandbox whose every I/O path is mediated by the host | Zero host access by default, structured capability services (`nanogate` + host-held credentials), host-declared free-standing overlays |
| **Multiplicity** | One standalone box | Many ephemeral VMs running side by side on one host | Coherent multi-VM + host workspace sharing (`--nanofs-shared`, zero-copy RPC, cross-VM `inotify`, live NFSv3) |

Currently runs on **Apple Silicon macOS** (`Hypervisor.framework`), with a **Linux KVM** runner as a natural next step — the core architecture (`mmap`-backed storage, host-delegated memory, shared-memory services, and zero-exit metrics) carries over directly.

---

## What actually runs on it today

Despite being an experimental microkernel with zero Linux code in EL1, unmodified AArch64 Linux binaries run on `nanokern` + `nanolin`:

- **Real dev & agent workflows:** `pnpm install` (47,000 files / 962 MiB — **faster than single-CPU Docker**), Node.js, Claude Code CLI, Python (including `asyncio` & `multiprocessing`), Go, GCC, Vim, `tmux`, interactive Bash with job control.
- **Full distros & package builds:** Alpine 3.22 (musl), Ubuntu 24.04 (glibc), and Nix (`nix-build` / `nix run`).
- **GUI & heavy tools:** FreeCAD and Blender rendering on a virtual display.
- **Containers & Kubernetes:** Full Linux namespaces, cgroups v2, seccomp, veth/bridge CNI networking, `runc`, `containerd`, `etcd`, and a Kubernetes 1.31 control plane + `kubelet` running pods with CoreDNS.

---

## Benchmarks

![pnpm install benchmark: nanokern + nanofs vs Docker vs host-dir mount](docs/assets/bench-pnpm.svg)

![Filesystem microbenchmark: nanokern + nanofs vs Docker](docs/assets/bench-fs.svg)

### How is a microkernel beating Docker here?

Most of that speedup comes from **`nanofs`** — a filesystem designed from scratch for microVMs rather than bare-metal disks (see the [`nanofs` spotlight](#nanofs--a-filesystem-built-for-microvms) below):

- **The "we're a microVM" cheat — task-scoped durability & offline compaction:** General-purpose filesystems (`ext4`, APFS) must assume a bare-metal machine that can lose power at any millisecond and stay up for years, so they pay for journaling/WAL double-writes, mid-run `fsync` barriers, and online B-tree/extent juggling during every build. A microVM runs a disposable task on a ~1 ms `cp -c` clone — nobody wants a half-finished `node_modules` recovered after a crash; you discard the clone and retry. `nanofs` exploits that directly: bump-allocate while live with zero mid-run sync barriers, flip the superblock once on clean exit, and push compaction/defragmentation to an offline pass (`nanofs-tool compact`) between runs.
- **Zero VM exits on the filesystem hot path:** `nanofs` `mmap`s a single sparse host file directly into the EL0 VFS's address space via `hv_vm_map`. macOS's unified buffer cache *is* the page cache — reads, writes, `stat`, `linkat`, and `renameat` run at memory speed with **0 device exits** (vs. 304k exits on a host-dir mount).
- **No APFS or `virtio-blk` tax:** Hiding 47,000 files inside one sparse host file skips APFS's serialized `linkat` (607 µs → **5.4 µs**), Spotlight, FSEvents, and EndpointSecurity — with no virtual block queue in the way.
- **Low-overhead EL1/EL0 fast path:** 16-bit hardware ASIDs (no TLB flush on context switch), lazy FP/NEON switching, a zero-trap vDSO for `clock_gettime`/`gettimeofday`, zero-copy direct I/O, and `AT_HWCAP` exposing ARMv8 crypto/CRC32/atomics.
- **Where Docker still wins (honestly):** Tiny read-only loops like `stat` (0.66×) and `open + 4K read + close` (0.56×) still pay the EL0 VFS hop compared to Linux's in-kernel dcache — which is exactly the kind of tradeoff `nanostat` makes visible.

Reproduce the filesystem microbenchmark yourself with `./bench/fs/run --docker` (baseline measured on Colima / Ubuntu 24.04, Linux 6.8, `ext4`/`overlay2`, `--cpus=1`).

---

## Architecture

![nanokern architecture overview](docs/assets/architecture.svg)

| Component | Directory | Role |
| --- | --- | --- |
| **`nanokern`** | `src/nanokern/`, `src/runner/` | Linux-agnostic EL1 microkernel, ABI, `limits.rs`, native EL0 runtime, and VMM runner (`src/runner/macos/`). |
| **`nanolin`** | `src/nanolin/core/`, `src/nanolin/ext/` | Linux personality: compiled EL0 Rust core (supervisor, VFS, vDSO) + programmable Python extension/dispatcher layer. |
| **`nanofs`** | `src/nanofs/` | Zero-cache, `mmap`-backed microVM filesystem with checkpoints, OCI layer export, multi-VM sharing, and NFSv3. |
| **`nanogate`** | `src/nanogate/` | Capability-based host service boundary (structured HTTP over shared-memory rings + guest TLS gateway). |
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
   The runner `mmap(MAP_SHARED)`s the sparse image and maps it straight into the EL0 VFS's address space via `hv_vm_map` (32 MiB L2 blocks, costing a single 16 KiB page table in EL1). Pages fault in lazily through macOS's unified buffer cache and are reclaimed automatically under pressure. Reads, `stat`, path walks, `readdir`, and single-VM writes require **zero VM exits** and no `virtio-blk` in the hot path.
3. **Task-scoped durability (commit-or-abandon)**
   MicroVMs typically run short-lived tasks (an agent session, a build, a test suite) on cheap clones. Nobody wants a half-finished `node_modules` recovered after a crashed VM — you discard the clone and retry. Skipping mid-run `F_FULLFSYNC` barriers and WAL double-writes lets writes fly in host RAM, flipping the double-buffered superblock once on clean exit.
4. **Two-phase lifecycle: work-fast, optimize offline**
   Instead of paying for online B-tree rebalancing, extent coalescing, and tombstone reclamation during live execution, `nanofs` bump-allocates while the VM is running and leaves cleanup (compacting directories, defragmenting extents, deduplicating, punching holes) to an offline pass (`nanofs-tool compact`) between runs.
5. **MicroVM-native superpowers: checkpoints, OCI layers, and multi-VM sharing**
   - **Two checkpoint modes:**
     - *Lightweight (`--cow=off`):* Almost zero overhead; tracks per-inode checkpoint stamps so `nanofs-tool layer` can extract clean **OCI `.tar` layers** directly from any checkpoint diff (and `nanofs-tool apply` applies layers directly) — no `overlayfs` required.
     - *CoW rollbackable (`--cow=on`):* Preserves old pages and an inode undo log for **instant rollback** to any checkpoint (triggered manually, from inside the guest, on layer apply, or automatically on VM start/stop).
   - **Coherent multi-VM + macOS host sharing (`--nanofs-shared`):** Untrusted VMs map the image **read-only** for wait-free, zero-exit reads, while writes go over a zero-copy shared-memory RPC ring to a host coordinator (`nanofs-coord`) that linearizes `O_CREAT|O_EXCL` (`.git/index.lock` safe!) and broadcasts instant cross-VM/host `inotify` events via IRQ. A built-in **NFSv3 server** lets macOS host tools mount and edit the exact same live workspace simultaneously.

See [src/nanofs/DESIGN.md](src/nanofs/DESIGN.md) for the full on-disk layout, benchmarks, and design notes.

---

## Other options for a microVM kernel

### 1. Host-delegated memory management
Traditional VMs carve out a fixed guest RAM pool, run a full guest page allocator, and then bolt on balloon drivers and virtio-mem to negotiate memory back to the host.

`nanokern` flips this around: `nanolin` decides virtual address space policy (`mmap`, `mprotect`, copy-on-write, demand-fill), while the host runner backs a large guest physical window lazily from macOS. When pages are unmapped or a process exits, EL1 batches freed page indices into a discard list and the runner immediately returns them to the host via `MADV_FREE`. No ballooning, no double accounting, and Linux workloads can grow well beyond the small EL1 RAM pool.

### 2. Linux as a pluggable personality (`nanolin`)
EL1 has no idea what a Linux syscall is. Every process runs with a composable syscall handler chain (like HTTP middleware: profiler → seccomp → VFS → supervisor).
- **Hot paths live in `src/nanolin/core/` (Rust + vDSO):** ELF loading, futexes, signals, VFS, a vDSO for `clock_gettime`/`gettimeofday` that never traps, and `smoltcp` container networking where bridges, veth pairs, and `nftables` rules are boiled down into flat namespace-to-namespace tables (zero virtual-wire hops and zero per-packet rule cost).
- **The programmable layer lives in `src/nanolin/ext/` (Python):** Rarely-called Linux compatibility corners (netlink, cgroups, `/proc`, SysV IPC) and experimental microVM-native extensions run in a guest Python dispatcher — an ordinary Linux process inside the VM that binds its child tree via `BIND_SERVICE`, letting you prototype new syscalls or weird ideas in Python and port to Rust *only* when the profiler proves they matter.
- **Pragmatic, not dogmatic:** Running `nanolin` in EL0 gives extra isolation for agentic/untrusted workloads and keeps the EL1 kernel tiny, while the chain architecture means hot paths can move into EL1 if profiler numbers ever justify it. Every chosen table size and constant lives in [`src/nanokern/limits.rs`](src/nanokern/limits.rs) with its measured memory/time cost and overflow behavior.

### 3. Capability-based networking (`nanogate` + `borderguard`), with BYO options
By default, **nothing leaves the VM** — no virtual NIC, no raw sockets, no host filesystem. When a workload needs network access, you choose the boundary:
- **Structured HTTP (`nanogate`):** Instead of handing an untrusted workload raw packets and trying to firewall them, HTTP itself crosses a shared-memory ring (`src/nanogate/window.rs`) as structured requests and responses. Inside the guest, an unprivileged Linux `gateway` process resolves IPv4 names to `127.0.0.80`, mints an **ephemeral per-VM CA in memory** (its key never touches disk and is worthless outside that VM), mounts `/certs` over distro CA paths without mutating the root volume, and translates HTTPS into structured host exchanges (with criteria-based TLS passthrough when needed) — so unmodified tools (`pnpm`, `curl`, `claude`) work out of the box.
- **Pluggable providers (`borderguard` or BYO):** `nanogate` is policy-agnostic — you can write your own provider in ~50 lines of Rust, or use **`borderguard`** (included) for declarative semantic egress policies, **layered multi-authority named policies** (`--policy org=... --policy human=... --policy agent=...`, intersected with `denied_by` attribution), audit logging, and **host-held credentials** (real API keys never enter the VM; the guest only sees placeholders).
- **Lower-level networking (opt-in):** The goal isn't to be draconic. Secure-by-default structured HTTP covers most agent and build workloads, while opt-in raw networking fits right alongside it for workloads that genuinely need arbitrary TCP/UDP/ICMP.

### 4. Composable VFS mounts & free-standing overlays
In Linux, assembling a custom filesystem view for a microVM usually means an initramfs, `pivot_root`, and fighting `overlayfs` constraints. In `nanolin`, **overlay lookup, directory merging, whiteouts, and copy-up live directly in the VFS mount table** over a backend-agnostic interface.

That gives you a flexible, host-declared "microVM fstab": you can place **free-standing overlays** anywhere in the guest tree, mixing completely different storage backends — for example, a read-only OCI image or `nanofs` base layered under a `tmpfs` scratch upper, a host directory mount at `/workspace`, and explicit `--hole` masks to hide paths — all composed cleanly from startup flags (and matching Linux `mount` semantics at runtime) without any container-runtime gymnastics inside the guest.

### 5. Zero-exit observability (`nanostat`)
Because the host already sees guest RAM, the kernel, VFS, supervisor, and runner write self-describing counters and log-bucket latency histograms into dedicated memory regions. `nanostat` reads them live from outside the VM with **zero VM exits** and **~1.5% overhead** — lining up guest syscall latencies, EL0 server times, and host VM exits in one view without eBPF, `ptrace`, or stopping the VM.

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

Requires **macOS on Apple Silicon**, Xcode Command Line Tools, and [`mise`](https://mise.jdx.dev/).

```sh
mise install rust@1.98.1 uv zig@0.17.0
mise exec rust@1.98.1 -- rustup target add --toolchain 1.98.1 aarch64-unknown-none-softfloat
./boot
```

`./boot` compiles the EL1 Rust kernel and example apps, builds and signs the Swift `Hypervisor.framework` runner with the hypervisor entitlement, and boots the default native parent/child pipe example:

```text
hello from child
child exited with 42
```

### Run an interactive Linux shell (no host Linux service)

```sh
./examples/build-python
./examples/guest-shell
```

This boots Alpine's Bash, BusyBox, and the EL0 Python dispatcher inside the VM with a writable `tmpfs` at `/tmp`, full Unix98 PTY job control (Ctrl-Z, `bg`, `fg`, Ctrl-C, resize), `/proc`, and loopback TCP/UDP — with zero host network access.

### Run tests & benchmarks

```sh
./tests/nanofs
./tests/nanofs-ckpt
./tests/nanofs-shared
./tests/http-service
./tests/borderguard
./bench/fs/run
```

More examples (Nix, Alpine, Ubuntu, Go, Claude Code + `borderguard`, and Kubernetes) live in [`examples/`](examples/), and reproducible benchmarks live in [`bench/`](bench/).

---

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md) — Design principles, EL1/EL0 split, syscall chains, host services, and observability.
- [THREAT_MODEL.md](THREAT_MODEL.md) — Trust boundaries, adversary model, enforced security properties, and explicit non-goals.
- [src/nanofs/DESIGN.md](src/nanofs/DESIGN.md) — Deep dive into `nanofs` layout, benchmarks, checkpoints, and multi-VM sharing.
- [SPEC.md](SPEC.md) — Machine memory map, catalog format, syscall ABIs, and wire protocols.
- [src/nanokern/limits.rs](src/nanokern/limits.rs) — Every chosen size and count in the guest, with its cost in memory/time and overflow behavior.
- [TODO.md](TODO.md) — Known gaps and what's next.

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
