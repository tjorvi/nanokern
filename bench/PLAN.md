# What does a disposable workspace cost on a Mac?

Proposed experiments, no results yet. Start with the time from asking for a clean workspace to getting a verified test result. Then isolate the costs of launching, doing the work, sharing edits and starting over.

## Who runs what

| Target | Private workspace | Live Mac workspace | Role |
| --- | --- | --- | --- |
| Native macOS arm64 | Fresh APFS clone of the prepared tree | Ordinary APFS directory | What the developer could do locally, without VM isolation |
| nanokern | Fresh clone of a prepared exclusive nanofs image | Shared nanofs with the Mac mounted via the coordinator's NFSv3 server | System under test |
| Apple `container` | Fresh container from a prepared local arm64 image, writing to its own filesystem | Bind mount of the same APFS fixture | Primary Linux comparison, one VM per container |
| Docker on Colima | Fresh container in an already running Linux VM | Bind mount of the same APFS fixture | Secondary comparison for an existing developer setup |

The private case requires isolation from edits to the original, a usable result and disposal. The live case requires a normal macOS editor to see the same files as the worker. Never rank a private guest filesystem against a host mount as if they provided the same service. Also measure nanokern's direct host-directory mount with `--host-linux-service` at one vCPU as a diagnostic. Record the actual filesystem, mount options and transport inside each guest. Where available, try a named Linux volume and tmpfs as separately labeled controls.

Use a current stable [Apple Container release](https://github.com/apple/container/releases/latest) and publish its version, kernel and image digest. Use its [documented resource and mount options](https://github.com/apple/container/blob/main/docs/command-reference.md). Apple [starts a lightweight VM per container](https://github.com/apple/container/blob/main/docs/technical-overview.md). A warm Colima daemon already has its VM. Report the two lifecycles explicitly.

## First publication

### 1. How long until a real test passes?

Use one public, pinned TypeScript project with a frozen pnpm lockfile, a deterministic test and no required install scripts. Publish the fixture commit, patch, expected test count and checksums before collecting results. Start with the original 47,000-file fixture if redistributable. Otherwise establish a new baseline and publish its actual file count. Exclude platform-specific optional packages from the common fixture or disclose differences.

Prepare the project and populated package store once per target, with no `node_modules`. Put the store and destination on the same filesystem. Preinstall the same Node and pnpm releases, disable network access for the trial and run [offline](https://pnpm.io/cli/install).

1. From a ready runtime, request a disposable copy and start the worker.
2. Run `pnpm install --offline --frozen-lockfile --ignore-scripts`.
3. Apply the same small source patch, type-check and run the fixed test selection.
4. Emit a result marker with the verified test count and output digest. Close the worker and dispose of the workspace. Check that the original tree is unchanged.

**Headline:** host wall time from request to verified result. Also report time through cleanup, workspace creation, first output, install, type-check and test. Charge nanokern for the APFS image clone and guest dispatcher startup. Time the prebuilt runner, never `./boot` compilation. Include a tiny static helper that prints and exits as a separate launch control. Record first use after service startup and one-time image preparation separately.

Run the install twice as separate experiments with clean destinations. Use each platform's default package import strategy for the user experience, then force hard links on all supporting targets to compare like operations. Verify the import method with inode/link checks and record fallbacks. The existing [gateway install](../tests/gateway) uses the live registry and is a separate network experiment.

### 2. What does a running developer loop cost?

Keep one worker alive with dependencies installed. Alternate a patch and its inverse. For each change run a fixed `git status --porcelain`, a text search with a known match count, and an incremental type-check with the compiler cache retained. Verify the changed paths and diagnostics. Time each step and the full loop. Run on both private and live storage. Include a preloaded CPU-only computation with a known answer to distinguish runtime differences from file access costs.

Use the [filesystem microbenchmark](fs/fsbench.c) to explain the results. Compile one static Linux arm64 binary for all guests and the same source with equivalent optimization for Darwin. Separate creation, hard links, rename, unlink, stat, read and sequential I/O. Its reads currently follow writes, so label them warm. Add a read-only traversal of a separately prepared tree. Verify file contents, counts and error returns outside the timed loops. Keep losing operations visible.

### 3. How soon does another worker see a save?

Run Mac → guest and guest → guest separately. Give each participant a distinct VM in the latter test. Label two containers inside one Colima VM as a separate topology. Include native process → process on APFS as a reference.

- Arm the watcher and wait for readiness. Replace a file by writing a temporary sibling and renaming it, then repeat with in-place writes. Watch the directory. Include a sequence number and content digest.
- Start a monotonic timer at the writer just before the save. Stop it when the writer receives an acknowledgement that the reader observed the correct bytes. Use the same independent acknowledgement channel where possible. Publish its echo cost separately. If only a file reply is portable, label the result **save → verified file reply round trip** and include the return write. Never subtract unrelated guest clocks.
- Use native notifications on macOS and inotify inside Linux guests. Report missed changes, stale reads, timeouts and overflow alongside latency. For bursts, check convergence to the final version because events can coalesce. If notifications fail, measure polling separately with interval and idle CPU disclosed.
- Compare shared nanofs with Apple bind mounts. Add a common NFS export for Linux clients where supported. Measure local reads while a peer edits unrelated files and contention on the same directory. Include an exclusive-create race with a verified final count. Use [the VM test](../tests/nanofs-shared) and [host test](../tests/nanofs-host) as correctness gates.

## Follow-up experiments

**Checkpoint to clean rerun.** Begin with the same populated project. Save a base, change a small subset of files, build, then restore the base and verify contents, modes, hard links and deletions. Repeat with broad rewrites. Compare nanofs CoW rollback, discarding and recloning a nanofs image, an APFS tree clone, and recreating an Apple container from a prepared image. Report retained-history rollback separately from reset by replacement. Add Linux OverlayFS fresh uppers and Btrfs snapshots in a dedicated Linux VM if available. Record setup, first write, mutation, reset, next usable run and eventual compaction. Compare CoW on and off for mutation overhead only. Never infer checkpoint cost from the install chart.

**How many parallel agents fit?** Hold the job queue and total CPU budget fixed. Compare a single worker with a pool of smaller independent workers on the same jobs. Separately sweep one-vCPU workers until throughput plateaus or memory pressure rises. Report verified jobs/minute, median and tail completion time, peak host memory pressure, swap growth and worker failures. Use a separate run for a shared read-only dependency tree with private output directories.

**Space and lifetime.** Sample host free bytes before preparation, after cloning, after edits, at peak, after cleanup and after compaction on a quiet volume. Report logical bytes and allocated blocks separately. APFS clones can share blocks even when each copy looks large to `du`. Measure group cleanup directly. Include runtime caches, backing images and coordinator costs. Check that mounts and workers are gone before cleanup. Never remove unrelated images or caches.

## Measurement rules

- **Machine.** Initial target is an M1 Pro with 8 performance cores, 2 efficiency cores and 32 GiB RAM. Record macOS build, power mode, thermal pressure, free space, swap, guest kernel versions, repo SHA and dirty state. Use AC power and pause unrelated builds. Stop idle competing VMs for isolated runs.
- **Resources.** Start with one worker and one vCPU per VM, then four vCPUs for the real workload. Control application worker counts on every target. macOS is a native reference with matching job counts and no VM CPU cap. Docker CPU quota differs from VM sizing. Record both. Match memory where enforceable, disclose differences and measure actual pressure. Keep the main comparison out of swap.
- **Inputs.** Build the Linux roots from the same pinned arm64 artifacts. Verify executable hashes, fixture manifests, tool versions, environment, file counts, case sensitivity and permissions. Use native Darwin builds for the host. Do a clean checkout for fixtures. Never copy the working repo's ignored build tree.
- **Timing.** Use a host monotonic clock for user-visible durations. Keep CLI launch, guest work and teardown distinguishable. Prepare images and pull dependencies outside the timed run. Separate warm service, fresh workspace and warm repeated work. A new VM can still have a warm host page cache. Reserve “cold” for a documented cache reset. Compare disposable runs with disposable runs. Report any sync and persistence guarantees separately.
- **Sampling.** Pilot for correctness, freeze the protocol, then randomize target order within repeated blocks. Start with 2 warmups and 10 measured blocks for long jobs. Report medians, individual samples and paired ratios with uncertainty. For launch use at least 100 samples for p95. For notification tails use at least 1,000 saves across multiple sessions and report p50/p95/p99 by session. Keep failures and timeouts in the denominator. Repeat close results on another day.
- **Accounting.** Host wall time is primary. Report complete host CPU and memory costs only where helpers, coordinator, VM and runtime services can be attributed consistently. Record with every nanokern result how much of it went through the Python service ([python_use.py](mac/python_use.py)). Use nanostat's other numbers for diagnosis in separate instrumented runs. The [earlier pnpm numbers](../src/nanofs/DESIGN.md) are CPU seconds. Do not mix them into new wall-time charts.
- **Publication.** Save one raw record per trial with run ID, target, configuration, fixture digest, cache state, timing boundaries, verification, exit status and failure reason. Publish scripts, inputs, raw records and chart generation together. Show unsupported cases explicitly. Keep Colima in the tables even if the headline plot covers only macOS, Apple and nanokern.
