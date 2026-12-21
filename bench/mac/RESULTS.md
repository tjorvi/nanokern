# Disposable workspaces on an M1 Pro

**nanokern reached the first verified result sooner than Apple Container.** At one vCPU the two spent almost exactly the same time inside the job. At four vCPUs Apple ran the job itself faster. In both cases nanokern spent less time getting from the host request to the running workload and back.

[Reproduce the tests](README.md) · [Raw data](results/) · [Summary script](report.py)

## Follow-up after the VFS and NanoFS fixes

The numbered sections below preserve the original measurements. The follow-up uses the same Mac. All timings here used disposable storage. Asterisks mark NanoFS writes that skip host flush barriers. The experimental durable mode is excluded.

### A larger pnpm install

[Five measured runs per target](results/large.jsonl) after one warmup, one vCPU per VM and a native host reference. Times are medians in milliseconds. The last column includes workspace setup and launch, ending as soon as the correct test result reaches the host.

| Runtime | Offline install | Install, compile and test | Request to result |
| --- | ---: | ---: | ---: |
| macOS, existing store | 4,170 | 4,631 | 4,809 |
| nanokern | 3,250\* | 4,049 | 4,436 |
| Apple Container | 3,599 | 4,381 | 5,204 |
| Docker on Colima | 12,907 | 13,708 | 13,834 |

The [React tooling fixture](large/package.json) installed 1,237 packages during preparation, with 36,575 regular file paths in the host dependency tree. This is a new fixture. The older 822-package registry test used a different project. All timed installs used the frozen lockfile, offline store and disabled lifecycle scripts. The generated TypeScript check exercises a small part of that tree. Apple had a name collision before one launch. The raw log retains the failed launch and a separate retry, and the driver now assigns unique names. This exploratory run overlapped some builds and diagnostics. Treat the gap to Apple as preliminary.

### Small files and notifications

The VFS now probes the thread's hash bucket for redirects. NanoFS bounds pin checks by the highest open handle. The [final split runs](results/split-optimized.jsonl) measured 5.62 µs\* per write and 5.04 µs per read at p50, down from 16.25 µs\* and 15.19 µs. The full passes took 27.14 ms\* and 21.67 ms. These runs include the page initialization fix below.

When rename grew a directory into a hash table, the shared coordinator could erase the source in the old page and leave two names for one file. Later renames could then succeed without moving anything. The coordinator now resolves the live source after insertion. A regression test fills the directory exactly before rename.

[Four repeat sessions per configuration](results/saves-fixed.jsonl) completed 1,000 of 1,000 round trips each. Mac → VM medians were 1.93 ms in place and 3.58 ms on replacement. VM → VM medians were 0.27 and 0.42 ms. In earlier diagnostics one host save took 2.07 seconds before the acknowledgement wait. The reader now retries event waits within its existing 15-second deadline and the writer allows 1.5 seconds for the reply after saving. Reported round trips still include the entire save. All final round trips were under 400 ms.

### Checkpoint versus APFS clone

[Ten paired resets](results/checkpoint.jsonl) used a populated 3 GiB logical image with the large fixture. A manual NanoFS checkpoint took 4.30 ms. After the split workload, rollback took 4.88 ms versus 3.91 ms to delete and reclone on APFS. These include command startup. A second verified VM run took 71.77 ms after rollback and 82.21 ms after recloning. The methods have different history semantics. These numbers give no evidence that rollback itself beats APFS cloning.

This test exposed stale directory entries after rollback. Rewinding the allocator can expose previously written pages. Allocators now initialize reused pages before treating them as empty.

### First overwrite after preserving a version

The two guest strategies preserve the same starting bytes. One checkpoints inside NanoFS. The other clones the whole image with APFS and leaves NanoFS checkpointing off. Each run first reads the entire file. Times are median milliseconds for buffered writes across [ten randomized blocks](results/overwrite.jsonl). Lower is better.

| Storage | 4 MiB scattered, first | Repeat | 64 MiB sequential, first | Repeat |
| --- | ---: | ---: | ---: | ---: |
| NanoFS checkpoint\* | 2.25 | 2.02 | 19.74 | 19.30 |
| APFS clone of NanoFS image\* | 4.64 | 3.66 | 19.28 | 19.39 |
| NanoFS without snapshot\* | 4.02 | 1.51 | 19.29 | 7.05 |
| Native APFS file clone | 4.44 | 3.81 | 7.37 | 7.02 |
| Native APFS file | 4.77 | 4.65 | 7.58 | 7.67 |

\* Disposable NanoFS. No timer includes a durability barrier. The checkpoint won the first scattered pass in all ten pairs and the sequential pass in five. The scattered result also beats the unsnapshotted first pass, so attributing the entire gap to APFS cloning would be misleading. Native APFS uses a different I/O path. See [method](README.md#first-write-after-a-checkpoint-or-clone).

### TCP profiling

Three diagnostic one-vCPU runs of the 256 MiB loopback stream with temporary VFS timing probes took a median 156.2 ms. The VFS used 68 ms including 33.3 ms driving the TCP stack and 26.0 ms transferring bytes between the application and socket buffers. Replacing full verification with a first-byte check reduced the median to 68.9 ms. This diagnostic isolates validation overhead. Keep the fully checked trials for cross-runtime comparisons.

## 1. A fresh workspace to a passing check

Median milliseconds over ten clean workspaces per configuration, after two warmups. Lower is better. Each job installs 70 packages offline with pnpm, edits a TypeScript module, compiles 128 modules plus the entry point and checks the program's output. This is a generated fixture with one deterministic check. The older 47,000-file install is a different workload.

| Target | Install | Compile | Test | Job | Request to result | Through cleanup |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| macOS, reuse tools and store | 715 | 374 | 54 | 1,177 | 1,333 | 1,561 |
| macOS, also clone tools and store | 740 | 376 | 54 | 1,176 | 2,180 | 2,732 |
| nanokern, 1 vCPU | 656 | 785 | 44 | 1,479 | 1,896 | 1,924 |
| Apple Container, 1 vCPU | 635 | 812 | 25 | 1,471 | 2,268 | 2,329 |
| Docker on Colima, quota 1 | 1,691 | 802 | 40 | 2,549 | 2,692 | 2,786 |
| nanokern, 4 vCPUs | 576 | 521 | 50 | 1,142 | 1,572 | 1,593 |
| Apple Container, 4 vCPUs | 511 | 486 | 27 | 1,028 | 1,936 | 2,023 |

Each column is a separate median. The job clock starts inside Node. The request clock starts before copying a workspace or launching the container CLI and ends on receipt of the verified output. It includes CLI and runtime startup, loading Node and output delivery. Cleanup includes process exit and waiting for the CLI or removing the local copy. Background runtime work can continue after CLI exit.

Relative to Apple, nanokern used **16.8% less request-to-result time** at one vCPU and **18.4% less** at four. These are medians of paired reductions within randomized blocks. Approximate 95% paired bootstrap intervals were 12.4–18.2% and 15.7–20.6%. They describe variation within one session on this machine.

The APFS copy of the entire native fixture took 984 ms versus 7 ms for an APFS clone of one sparse nanofs image. These are different units of copying. A native developer can reuse the toolchain and package store. Use the first row for that workflow. Native macOS has no VM isolation or CPU limit. Its timing is a reference rather than a matched vCPU experiment.

A [hard-link control](results/links.jsonl) forced the same import method on all targets. The sampled TypeScript file had two links in every control run. It had one on native macOS with automatic import. Across three measured trials each, median install times with forced hard links were 1,114 ms native, 669 ms nanokern, 647 ms Apple and 1,755 ms Colima. These exploratory one-CPU guest controls reinforce how much the import strategy matters on macOS.

## 2. Edit, inspect, compile and test again

Each worker stays up, installs once and primes the compiler cache. The loop alternates a patch and its inverse. Each timed iteration verifies the changed paths, checks a Git search for exactly 128 hits, incrementally compiles and checks the new sum. Median milliseconds from ten iterations after two warmups in one session per configuration. Small gaps warrant independent repeats.

| Target | Workspace | Git status | Git grep | Compile | Test | Full loop |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| macOS | APFS | 19.4 | 17.5 | 269.8 | 52.1 | 359.4 |
| nanokern, 1 | Private | 9.7 | 7.8 | 555.6 | 45.4 | 619.6 |
| Apple, 1 | Private | 1.8 | 1.6 | 577.9 | 24.0 | 605.5 |
| Colima, 1 | Private | 2.5 | 2.2 | 597.2 | 37.0 | 650.2 |
| nanokern, 1 | Live | 10.5 | 9.2 | 557.5 | 49.6 | 627.4 |
| Apple, 1 | Live | 35.9 | 21.0 | 565.1 | 71.5 | 692.3 |
| Colima, 1 | Live | 38.5 | 23.5 | 618.5 | 78.8 | 773.6 |
| nanokern, 4 | Private | 11.1 | 15.8 | 382.6 | 51.5 | 464.8 |
| Apple, 4 | Private | 2.0 | 1.8 | 303.7 | 23.8 | 330.8 |
| nanokern, 4 | Live | 13.0 | 16.9 | 386.5 | 51.9 | 471.9 |
| Apple, 4 | Live | 38.1 | 15.6 | 342.9 | 76.0 | 476.0 |

At one vCPU the private Git operations were faster in Apple Container. With host access enabled, the same operations were faster in shared nanofs. At four vCPUs Apple finished the private loop 134 ms sooner. The live loops were within 1% of one another. The compiler dominated this small project. Source, Git metadata and build output were on the live mount. Dependencies stayed inside the Linux environment. The worker performed the edits and the Mac checked the final file after the loop.

## 3. How soon can another worker verify a save?

The writer saves a 1 KiB sequence-numbered document. The reader waits for a change, verifies every word and writes an acknowledgement. The writer checks the acknowledgement and stops its own monotonic clock. One save is outstanding at a time. An in-place save overwrites the existing file. A replacement writes a sibling and renames it over the document.

**This measures a file round trip**, including the save, wakeup or poll, verification, return write and acknowledgement polling. No cross-VM clock synchronization is needed. The writer requests a 50 µs sleep between acknowledgement checks. The reader uses inotify in Linux, kqueue on macOS or a separate polling run with a requested 1 ms sleep. Polling can still encounter stale data. These are different delivery mechanisms.

| Writer → reader | Reader mode | In place p50 | Replace p50 | Completed in place / replace |
| --- | --- | ---: | ---: | ---: |
| Mac → Mac | kqueue | 0.37 ms | 0.86 ms | 1,000 / 1,000 |
| Mac → nanokern | inotify | 2.24 ms | **stalled** | 1,000 / 170 before stalls |
| Mac → nanokern | polling | — | 6.78 ms | — / 24 |
| Mac → Apple | polling | 1.88 ms | 1,001 ms | 1,000 / 24 |
| Mac → Colima | polling | 1.28 ms | 999 ms | 1,000 / 24 |
| nanokern VM → another VM | inotify | 0.42 ms | 0.46 ms | 1,000 / 1,000 |
| Apple VM → another VM | polling | 2.62 ms | 1,001 ms | 24 / 24 |
| Colima container → another in the same VM | inotify | 0.99 ms | 1.39 ms | 1,000 / 1,000 |

Four sessions per measured cell. Fast paths used 250 sequential saves per session. After preliminary 250-replacement polling runs exceeded the 40-second watchdog on Apple and Colima, the polling controls for replacement and Apple VM-to-VM used six saves per session. The table pools successful samples. A dash means unmeasured. See [the event and polling records](results/saves.jsonl) for individual sessions.

**Reliability matters more than a fast median.** All four Mac → nanokern replacement sessions stalled after 42 or 43 successful acknowledgements. Each stopped at the first failure. The remaining saves were never attempted. A separate [64-save polling check](results/diagnosis.jsonl) completed. See the follow-up above for the fix and repeat runs. In contrast, between nanokern VMs, all 2,000 event-driven checks passed. Round-trip p95 was 1.65 ms in place and 1.56 ms on rename.

In the instrumented Mac → nanokern repeat the reader timed out waiting for save 43. A direct read at timeout verified all the expected bytes. Investigate notification delivery and the wait loop before relying on a long-running watcher. The diagnostic is separate from the timed samples.

For Mac → Apple, Mac → Colima and Apple → Apple, both event probes for each save style timed out on the first save. The table shows separate polling results for these pairs. Replacing a file was markedly different from overwriting its contents. The Mac's median rename save to the Apple bind mount took 0.36 ms, yet the complete exchange took about a second. This setup measures visibility and reply behavior on these specific mounts. It cannot isolate the source of the delay or predict all VirtioFS configurations.

## 4. CPU, storage and networking

These [independent workloads](README.md#cpu-storage-and-network-workloads) measure work **inside** a running process. Each column reports the median of ten fresh runs after two warmups. The 84 launches include seven configurations per randomized block. All passed their correctness checks. [Raw trials](results/load.jsonl)

### CPU rendering

The same Mandelbrot frame and iteration sum on every run. Guest vCPU count matched the number of rendering threads except that Docker used a quota. Host threads ran without a CPU cap.

| Runtime | One thread | Four threads | Speedup |
| --- | ---: | ---: | ---: |
| Native macOS | 814.5 ms | 221.6 ms | 3.68× |
| nanokern | 826.7 ms | 216.7 ms | 3.81× |
| Apple Container | 827.9 ms | 213.2 ms | 3.88× |
| Docker on Colima | 833.4 ms | — | — |

The Linux guests executed the same static arm64 binary. Native macOS used Apple clang on the same source. The small differences between nanokern and Apple do not establish a general CPU advantage.

### Private storage

One worker. Higher throughput is better. Lower latency is better. Each latency column is the median of the corresponding within-run percentile.

| Runtime | Buffered write MiB/s | Warm verified read MiB/s | Small-file p50 | Small-file p99 |
| --- | ---: | ---: | ---: | ---: |
| Native macOS | 3,954 | 9,151 | 190.50 µs | 456.50 µs |
| nanokern | 4,031\* | 2,403 | 37.92 µs\* | 61.65 µs\* |
| Apple Container | 2,199 | 1,801 | 5.96 µs | 16.83 µs |
| Docker on Colima | 4,773 | 2,489 | 22.79 µs | 71.42 µs |

\* **Buffered writes only.** No runtime received an explicit sync request in these tests. Default private NanoFS also acknowledges guest `fsync` and `fdatasync` without waiting for a host flush. Clean exit updates the superblock. The write and mixed timings include no durability guarantee.

**Bulk.** Write 512 MiB, close, reopen and read it back with byte verification. No flush barrier. These timings include the effects of caching and deferred writes. Native write throughput ranged from 1,931 to 5,585 MiB/s. Avoid ranking physical disks from these numbers.

**Mixed small files.** Create, write 512 bytes, close, rename, stat, reopen, read, close, verify and unlink. Repeat 4,096 times. Apple took about one sixth of nanokern's median time per sequence. This mix immediately removes each file. An install retains a large tree and makes hard links, so the two experiments exercise different behavior.

#### Separate small-file passes

Each fresh workspace keeps all 4,096 files until verification finishes. Each write creates a temporary file, writes 512 bytes, closes it and renames it. Each warm read stats, opens, reads, closes and checks the bytes. The phase totals include path formatting. The per-file samples exclude it. Deletion is outside both passes. These are medians across ten measured runs per runtime after two warmups. [Raw trials](results/split.jsonl)

| Runtime | Write p50 | Write p99 | Write pass | Warm read p50 | Warm read p99 | Read pass |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Native macOS | 136.00 µs | 333.00 µs | 615.24 ms | 23.00 µs | 43.00 µs | 95.16 ms |
| nanokern | 16.25 µs\* | 36.60 µs\* | 72.21 ms\* | 15.19 µs | 19.12 µs | 64.76 ms |
| Apple Container | 4.35 µs | 39.90 µs | 130.27 ms | 1.96 µs | 7.88 µs | 10.64 ms |
| Docker on Colima | 16.08 µs | 41.42 µs | 74.03 ms | 3.54 µs | 6.06 µs | 16.49 ms |

\* Buffered writes with the NanoFS flush caveat above. These runs used the original VFS without the experimental lookup optimizations.

Apple Container had the fastest median write. Its slowest write took 105.93 ms at the median across runs, enough to dominate the whole pass. Three separate diagnostic runs recorded a 103–105 ms pause on file 385 each time. The cause remains open. The p99 alone misses it.

### TCP loopback

One client and one server thread within the same environment. Native macOS can schedule both threads on separate cores, even in the single-worker configuration. The host row below uses that configuration. No virtual NIC, external server or gateway participates.

| Runtime | Verified 256 MiB stream, MiB/s | 64-byte echo p50 | p95 | p99 |
| --- | ---: | ---: | ---: | ---: |
| Native macOS | 5,149 | 19.00 µs | 36.00 µs | 55.00 µs |
| nanokern, 1 vCPU | 1,481 | 17.23 µs | 20.19 µs | 26.58 µs |
| Apple, 1 vCPU | 2,175 | 29.21 µs | 42.02 µs | 66.00 µs |
| Colima, quota 1 | 2,223 | 38.90 µs | 57.56 µs | 78.12 µs |
| nanokern, 4 vCPUs | 1,427 | 25.90 µs | 36.81 µs | 53.62 µs |
| Apple, 4 vCPUs | 2,451 | 28.94 µs | 39.31 µs | 62.92 µs |

**Bulk.** Apple moved more bytes per second than nanokern at both CPU settings. **Short messages.** On one vCPU nanokern completed the median echo in 17.23 µs versus Apple's 29.21 µs. The gap narrowed with four vCPUs. Each trial measured 10,000 sequential request/reply pairs on an established connection.

### HTTP across the VM boundary

The separate [nanogate and Borderguard test](http.rs) runs against a local Python stand-in. A verified 256 MiB response delivered **1,501 MiB/s**. A sequence of 1,000 one-KiB requests took **269 µs per request** (median of ten run averages). This includes policy checks and serving the requests. It is specific to nanokern's structured HTTP service and has no directly matched Linux baseline. [Raw guest counter readings](results/http.jsonl)

For these load tests only, Apple used the cached Ubuntu image (index `353675e2a41babd526e2b837d7ec780c2a05bca0164f7ea5dbbd433d21d166fc`) and Colima used Alpine 3.22 (image `49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f`). The executable was mounted read-only and all measured files went to the private root or an exclusive nanofs image. Linux binary SHA-256 `981c15a868e456d26aaa385ab1fe82daf4a4eb9b21d7187bceae7277ea96ee56`.

## Scope and controls for the workspace tests

- M1 Pro, 8 performance and 2 efficiency cores, 32 GiB, macOS 27.2.1 on APFS, AC power. Other services were running and the host already had swap in use. No cache flushes, CPU pinning or daemon restarts. Treat these as warm developer-machine observations.
- nanokern `e0c18cbb599acdcc1cf84804e60601b3cdd41c2b`, isolated release build. The clean and loop runs use guest Python dispatch and nanofs. Shared runs use the coordinator, direct guest reads and an NFSv3 Mac mount with `actimeo=0`. The notification helper runs directly as a static ARM64 Linux binary.
- Apple CLI and server 1.8.0, 2 GiB per container. Docker on Colima 0.10.3 uses an existing two-vCPU, 2 GiB VM. A Docker CPU quota does not pin a core. The daemon refused all four-CPU requests. Those records are kept as unavailable, excluded from timing, and skipped on replay. nanokern memory was not capped to match.
- Guest mount checks found Linux 6.12.28 with an ext4 root on Apple and Linux 6.8.0-64-generic with an OverlayFS root on Colima. Both exposed the Mac directory through VirtioFS. Two Colima containers share a kernel. The two Apple workers and the two nanokern workers each have separate kernels.
- Same Linux Node 24.7.0 binary, Git 2.47.3 and Debian root from the local nano-agent image. Native Node 24.7.0 and Apple Git 2.54.0. All targets used pnpm 10.15.1, TypeScript 5.9.2 and a frozen lockfile. Prebuilding images, populating the store and first-time runtime downloads are excluded.
- The two Linux container runtimes imported the same Docker image. Its root tree also populated nanofs. Docker source image ID `5b1c7604e531c0cd06887da32f9edeb7d1f14080f59c309908994d85b8378788`. Imported Docker image ID `513563c3c63bbef31477da6ac81e06bd2de96596965f748b52c43fd8d51cbc4b`. Linux Node SHA-256 `33d32423bea5f37fec0b851778c6099055bc36ca2d143984d67f98dafcb8a873`.
