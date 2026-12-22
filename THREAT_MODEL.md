# Threat Model

> **Status:** `nanokern` is experimental and has not undergone an independent security audit. It is designed today as a **single-tenant developer and AI-agent sandbox** on Apple Silicon macOS — not as a hardened multi-tenant cloud hypervisor.

This document states what `nanokern` protects, what adversary it assumes, which boundaries are enforced in code today, and what is explicitly out of scope.

---

## 1. Assets to protect

1. **Host filesystem & personal data** outside explicitly shared workspaces or mounts.
2. **Real credentials & API tokens** (e.g., Anthropic, GitHub, npm) — the guest must never see or exfiltrate them.
3. **Host network & internal services** (localhost, LAN, cloud metadata, arbitrary external hosts).
4. **Host availability & integrity** of the macOS runner, `nanofs-coord`, and `borderguard` processes.
5. **Workspace integrity** (ability to roll back or discard unwanted agent edits cleanly).

---

## 2. Trust boundaries

| Layer | Trust level | Runs as | What it can access |
| --- | --- | --- | --- |
| **Host services** (`runner`, `nanofs-coord`, `borderguard`, `nanostat`, optional `share-cpus`, `nanoagent`) | Trusted (TCB) | macOS host processes | Host OS, provider credentials (Borderguard and the host login clients), backing sparse image files, audit logs. |
| **EL1 microkernel** (`src/nanokern/kernel/`) | Trusted inside VM | Guest EL1 | VM RAM, page tables, GICv3, trap/syscall chains. Zero Linux semantics. |
| **EL0 Linux personality** (`nanolin`, `nanogate/gateway`) | Semi-trusted (defense-in-depth) | Guest EL0 | Guest VFS, `nanofs` image mapping, `nanogate` HTTP ring (gateway only). Compromise should not breach the host boundary. |
| **Guest workload / AI agent** | **Untrusted** | Guest EL0 | Only its own address space, explicitly mounted files, and whatever host service is attached. |

---

## 3. Adversary model

We assume a **compromised or prompt-injected guest process / AI agent** executing arbitrary AArch64 instructions inside the microVM (including arbitrary syscalls, malformed memory pointers, concurrent race attempts, and direct attempts to talk to host services or escape mounts).

We assume the **host OS, `Hypervisor.framework`, runner binary, `nanofs-coord`, and `borderguard` policies** are trusted.

---

## 4. Enforced security properties

### Hardware & default-deny VM boundary
- **Stage-2 memory isolation:** Guest execution runs inside `Hypervisor.framework` (`src/runner/macos/`). The guest cannot read or write host memory outside explicitly mapped regions.
- **Zero host access by default:** Unless explicitly configured on the CLI, a VM has no network interface, no host filesystem mounts, and no host service channels.

### Agent sessions

The optional nanoagent server trusts its stdio spawner with every policy and
mount alias in its host configuration. Use separate server processes and
configurations for mutually untrusted spawners. The guest CLI runs unattended.
Treat the whole VM as one principal, including every program it launches.
Any of them can issue a declared parent tool call or report a message through
that VM's mailbox. The spawner decides how to respond. Never treat a guest
message as approval to execute a host action. Read-only mounts protect against
writes but their contents can reach an allowed model provider. See the
[session protocol](docs/agent-workflows.md) for the lifecycle and limitations.

### Structured egress & host-held credentials (`nanogate` + `borderguard`)
- **HTTP is a service, not a raw socket:** When `nanogate` is attached, only structured HTTP requests and responses cross a dedicated shared-memory ring (`src/nanogate/window.rs`). Raw TCP/UDP/ICMP packets cannot leave the VM.
- **Hostile shared-memory contract:** The host provider treats the `nanogate` ring as untrusted memory — it keeps its own ring cursors privately, validates every length and slot state, copies request headers/bodies out before evaluating policy (preventing TOCTOU), rejects ambiguous/smuggled HTTP heads, and refuses protocol upgrades (e.g., WebSockets).
- **Real credentials never enter the VM:** `borderguard-host` holds real API tokens on the host and injects them only on matching outbound requests. The guest sees only inert placeholders (`tests/gateway` verifies no real token appears in guest files, env, or `/proc/*/environ`).
- **Unprivileged guest TLS gateway:** `src/nanogate/gateway/` runs as an ordinary Linux process inside the VM with an ephemeral, memory-only per-VM CA. Its private key never touches disk and is worthless outside that VM. Compromising the gateway grants no authority beyond the guest's own `nanogate` policy.
- **Layered multi-authority policies:** With `--policy NAME=FILE`, distinct named policies (e.g. `org`, `human`, `agent`) are **intersected** — every layer must allow a request. A lower-authority policy can narrow access, never widen it past a higher-authority policy.
- **Fail-closed audit barrier:** `borderguard-host/src/gate.rs` persists every decision to the audit journal *before* forwarding. If the audit write fails, admission stops immediately and the session fails closed.
- **SSRF protection:** `borderguard-host/src/upstream.rs` refuses connections to loopback, private, and link-local addresses (except in explicit `--stand-in` test mode, which refuses real tokens).

### Storage & multi-VM isolation (`nanofs`)
- **Single-file confinement:** A `nanofs` volume is one sparse host file; guest path traversal cannot reach host paths outside the image.
- **Read-only mapping in multi-VM shared mode (`--nanofs-shared`):** Untrusted VMs map the shared image read-only (`hv_vm_map` without write permission) and submit mutation RPCs over a bounded shared-memory ring to `nanofs-coord`, which validates and linearizes all writes on the host.
- **Instant recovery:** CoW checkpoints (`--cow=on`) and ~1 ms `cp -c` workspace clones bound the blast radius of destructive guest actions.

### Intra-VM isolation & observability
- **EL1/EL0 separation:** EL0 cannot read or write EL1 kernel memory, page tables, or MMIO. User mappings enforce W^X, and unprivileged guest processes cannot map or ring the `nanogate` doorbell (`tests/http-intruder.rs`).
- **Host-only observability (`nanostat`):** Metrics regions hold counters and latency histograms only (no paths, URLs, or payloads). The runner reads them from outside as untrusted input, validating all bounds and never dereferencing guest pointers outside declared regions.

---

## 5. Explicit non-goals & known gaps

- **Multi-tenant cloud isolation:** `nanokern` does not mitigate microarchitectural side channels (e.g., Spectre/cache timing) between co-resident untrusted tenants.
- **No formal security audit:** The codebase is experimental and heavily AI-assisted. Memory-safety or logic bugs in the Swift runner, `nanofs-coord`, `nanogate` framing, or EL1 kernel could lead to host DoS or VM escape.
- **CPU sharing.** A trusted host controller holding `NANO_CAPACITY_FD` can observe runnable work and change a VM's dispatch limit. A guest can influence that decision by making work runnable. The shared budget is advisory and the runner restores full capacity if updates stop. Do not rely on it for isolation or denial-of-service protection.
- **Intra-VM resource exhaustion:** Fixed guest tables (`src/nanokern/limits.rs`) and incomplete `rlimit`/cgroup enforcement mean a malicious guest can exhaust resources inside its own VM. Mitigate by bounding VM wall-clock lifetimes and discarding misbehaving VMs.
- **Covert channels through allowed endpoints:** `borderguard` enforces *which* endpoints, methods, and structured fields are allowed, not the semantics of free-text payloads (e.g., a prompt or PR description sent to an allowed API).
- **Opt-in escape hatches:** Mounting a host directory (`--mount`) exposes that directory's contents; opting into raw networking bypasses HTTP-level policy (and should not be combined with a filtering HTTP provider).

---

## 6. Reporting security issues

Because this project is experimental, please open a GitHub issue or contact the maintainer directly before relying on `nanokern` for sensitive workloads.
