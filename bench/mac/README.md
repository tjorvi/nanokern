# Disposable workspace experiments on Apple silicon

See [the measurements and caveats](RESULTS.md) and [raw trials](results/). These are small end-to-end experiments. They do not measure crash durability or native CPU efficiency.

## Reproduce

From the repository root, use the [project prerequisites](../../README.md#quick-start) plus Node 24.7.0, Apple Container, a running Docker daemon on Colima, Git, and macOS NFS client support. Put the intended `container` CLI and Node first on PATH. Check `container --version` and `container system status` for mismatched installations. The run uses temporary local NFS ports 20499, 20591 and 20592. Leave them free.

Use an existing arm64 `nano-agent:latest` Docker image from [examples/build-agent](../../examples/build-agent). The base image recipe is mutable. Record its digest and versions with any new measurements. The [preparation script](prepare) exports its Debian userspace, omits global Node packages, substitutes the same Linux Node binary on all guest targets and downloads pnpm and the locked fixture dependencies. This setup needs network access. Timed installs run offline.

```sh
RESULT_DIR="$PWD/build-results-$(date +%s)" ./bench/mac/replay
```

Use a fresh results directory. The replay builds a temporary runner with mise, runs the shared filesystem checks, uses a dedicated temporary workspace and removes its own tagged images on exit. It does not prune global caches or manage daemon lifetimes. The replay skips four-CPU Docker trials because the measured Colima VM only had two CPUs. An interrupted run may require checking for mounts and containers before removing its files.

To summarize the checked-in data, run

```sh
mise exec uv -- uv run --offline bench/mac/report.py
```

Set `RESULT_DIR` for a different set of measurements. [run.py](run.py) times the request from macOS through receipt of the checked result. [job.cjs](job.cjs) measures stages inside each worker. [notify.py](notify.py) starts the two peers in [save.c](save.c). Save samples are triples of sequence number, write duration in microseconds and total round trip in microseconds. The total includes the write.

## I/O threads

The job limits Node to one file I/O thread on every target. Set `IO_THREADS=1,default` to also run with Node's default, in the same blocks.

## Python

Every nanokern trial records how much of it went through the Linux service's Python: how long that took to start, how many messages it handled, how long it was busy and how long calls waited for it. The scripts print it with each result and [report.py](report.py) prints the median run's. [python_use.py](python_use.py) gets it from `NANO_METRICS`, as `nanostat` shows it in full. "Not touched" means no Python at all, and "not counted" a result from before this was recorded. In 20 pairs of a 1.1 s git and ripgrep job, recording it made no measurable difference (0.9%, within the noise).

## Memory

[run.py](run.py) and [load.py](load.py) record the peak memory of each trial, sampled every 10 ms from outside by [memory.py](memory.py).

| Target | `footprint` counts | Also recorded |
| --- | --- | --- |
| Native | The job and its descendants | `file_cache`: pages of the trial's workspace in macOS's cache |
| nanokern | The runner, so the whole VM, and the file coordinator if any | `file_cache`: pages of the trial's image in macOS's cache |
| Apple Container | The trial's VM, its runtime helper and the CLI, without the shared daemons | |
| Docker | The whole Colima VM | `container_peak`: the container's own peak from its cgroup. `vm_before`: the VM before the trial |

Footprint is what Activity Monitor shows as Memory. It leaves out macOS's cache of files. Apple's and Docker's guests cache files in their own RAM, so their page cache is inside the footprint. Add `file_cache` to nanokern's footprint for the closest comparison. On this setup macOS did not cache Apple's disk image. Checked with a program that touches 400 MB and writes 300 MB, the four targets gave 401 + 300, 413 + 300, 935 and 710 MB.

Docker has no fair single number. Its VM is shared, starts before the trial and does not shrink, so the footprint says what a developer pays for having Docker and `container_peak` roughly what the job added.

Run one trial at a time: an Apple VM is recognized by being new. Set `BEFORE` to the build directory of another nanokern version (`BUILD_DIR=... ./boot` in its checkout) to measure it as the target `before` in the same blocks. `load.py` adds it by itself, `run.py` takes it as an argument. For the data of this run, set `RESULT_DIR=bench/mac/results/memory` when running `report.py`.

## Fixture and validation

The [lockfile](pnpm-lock.yaml) pins 70 packages. [job.cjs](job.cjs) generates 128 numbered TypeScript modules and a program that imports them. The clean case installs from the prepopulated local store, edits one module, compiles and executes the generated JavaScript. The sum must change from 8128 to 8449. The loop alternates this edit and its inverse, verifies Git's changed file list and 128 search hits, runs incremental TypeScript and checks the sum each time. Only the compiler uses the installed dependencies during the build. This controlled fixture is smaller and simpler than a real application.

The `mac` row duplicates the tool and store trees as well as the project. The `native` row clones the project alone, reusing an existing tool and package store. The latter is closer to a developer's normal workflow. Host Git runs natively. The same Linux userspace serves all guest targets. The private guest and live nanofs cases use a single full image. In the bind-mount loop, dependencies and toolchain stay in guest storage while the source, Git metadata and compiler output live on the Mac.

## CPU, storage and network workloads

Run this suite independently of the TypeScript jobs. It expects the two runtimes to be running with local arm64 images `ubuntu:latest` in Apple Container and `alpine:3.22` in Docker. The containers only use those images for a writable root. Both execute [the same static Linux binary](load.c) as nanokern. For the optional guest-to-host HTTP benchmark, build the provider with `./src/borderguard/provider/build` first.

```sh
export RESULT_DIR="$PWD/load-results-$(date +%s)"
./bench/mac/replay-load
mise exec uv -- uv run --offline bench/mac/report.py
```

The [driver](load.py) randomizes launch order in each block. Blocks −2 and −1 are warmups. Each fresh process times the following stages using its monotonic clock. All byte counts refer to application payload.

- **CPU.** Render a 1536 × 1024 Mandelbrot image with at most 600 iterations per pixel. Split alternating rows between one or four threads, including thread start and join. Check a weighted iteration sum against 194567086931085. Both builds disable floating-point contraction. No image encoding or output is timed.
- **Bulk storage.** Write eight 64 MiB files in 128 KiB chunks with block IDs. Close, reopen and immediately read and compare all 512 MiB. Timings include open and close, and reads include validation. Cleanup is outside the measurement. This is a buffered, warm workload without an explicit sync barrier. It does not measure sustainable physical SSD throughput or power-loss durability.
- **Separate small writes and reads.** In fresh workspaces, create 4,096 files across 64 directories. Time each temporary create, 512-byte write, close and rename together. Keep every file until a second pass has timed stat, open, read, close and byte verification per file in creation order. Each payload includes its file index. Phase totals include path formatting. Per-file samples exclude it. Cleanup follows both timers. The report gives the median of each statistic across runs. `slowest_pct_ms` sums the slowest 40 samples per phase (1% rounded down). See `split.jsonl`.
- **Mixed storage.** Perform 4,096 serial saves across 64 directories. Each sample creates a temporary file, writes 512 bytes, closes, renames, stats, reopens, reads, closes, verifies and unlinks. Time the whole sequence. The timer excludes path formatting. The one-worker configuration runs the storage tests on private filesystems.
- **Write results marked \*.** All storage tests use buffered I/O without explicit barriers. Default private NanoFS acknowledges guest `fsync` and `fdatasync` without waiting for a host flush. A clean exit updates the superblock. These tests measure when the application can continue and give no guarantee of recovery after a crash.
- **Bulk TCP.** Two threads in one environment transfer 256 MiB over an established IPv4 loopback connection in 128 KiB chunks. The receiver checks every byte and replies once. Time through that reply.
- **Chatty TCP.** On the same connection with TCP_NODELAY, exchange 64-byte messages with a sequence number, one outstanding request at a time. Discard 100 warmup exchanges. Measure 10,000 verified round trips. Both TCP tests use two threads regardless of vCPU count. On macOS these threads can run on separate cores. The four-worker configuration skips storage before TCP, so use the CPU sweep for compute scaling only.
- **Guest-to-host HTTP.** The [optional probe](http.rs) uses the existing native nanogate client and Borderguard's [local test upstream](../../tests/borderguard-upstream.py). It warms one request, downloads a verified 256 MiB response, then waits for each of 1,000 separate 1 KiB responses in sequence. Guest counter ticks bracket each phase. This includes the policy, provider and Python server costs. The stand-in handles the registry URLs locally. It does not contact npm or measure public TLS performance.

The [raw load records](results/load.jsonl) contain elapsed milliseconds and per-run latency percentiles in microseconds. The [HTTP records](results/http.jsonl) contain guest counter frequency and elapsed ticks. Report medians of per-run rates and percentiles. Never aggregate CPU, storage and networking into one score.

### Large offline install and workspace reset

Run `FIXTURE=large RESULT_DIR="$PWD/large-results" ./bench/mac/replay` with the same prerequisites. Point `RESULT_DIR` at the output when running `report.py`. The [larger fixture](large/package.json) adds React, React DOM and react-scripts, with a compatible TypeScript version. Install scripts stay disabled. The timed job uses the same generated TypeScript modules, local store, verification and launch boundaries as the small fixture. The replay uses one warmup and five measured randomized blocks at one worker. The native host reuses its tools and store.

[checkpoint.py](checkpoint.py) runs separately against the populated NanoFS image. Each block starts both methods from fresh APFS clones and alternates order. It times the checkpoint command, a complete VM run of the split test, reset, then a second verified run. The second run must recreate every directory exclusively. The timer includes CLI overhead for both reset methods. CoW configuration and final cleanup are outside the timers. Two warmup blocks precede ten measured blocks.

### First write after a checkpoint or clone

Run `RESULT_DIR="$PWD/overwrite-results" ./bench/mac/replay-overwrite` on APFS. The [driver](overwrite.py) builds each baseline independently, with two warmup blocks and ten measured blocks in randomized order. Each guest gets a fresh 1 GiB NanoFS image containing a populated 128 MiB file. One arm enables rollback and takes a checkpoint. Another keeps the original and writes to an APFS clone of the image. The control rewrites its original image. Two native controls run the same C workload against an APFS file directly.

Each pass checks every byte before timing. It overwrites 4 KiB every 64 KiB in the first half, then overwrites the second half sequentially in 128 KiB chunks. It verifies all bytes afterward. A fresh process repeats the same offsets with different data. Setup, clone, checkpoint, verification, host fsync between stages and rollback are outside the write timers. After both passes, the driver verifies the original contents through rollback or by reading the retained clone source.
