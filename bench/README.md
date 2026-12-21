# Benchmarks

Reproducible benchmarks for `nanokern`, `nanolin`, `nanofs`, and `nanogate`.

Start with the [Apple Silicon results](mac/RESULTS.md) for native macOS, Apple Container, nanokern and Docker on Colima. The [replay instructions](mac/README.md) cover the measured workloads. The [benchmark plan](PLAN.md) also describes follow-up experiments.

## Filesystem microbenchmark (`bench/fs/run`)

Measures 128 `mkdir`, 10k × 4 KiB `create + write + close`, 10k `stat`, 10k `open + 4K read + close`, 10k `link`, 10k `rename`, 20k `unlink`, 100 MiB sequential write, and 100 MiB sequential read on a single CPU:

```sh
./bench/fs/run          # nanokern + nanofs (1 vCPU)
./bench/fs/run --docker # also run the exact same static binary in Docker (--cpus=1)
```

## Sleep & timer latency (`bench/syscalls/sleepbench.c`)

Measures short virtual-timer sleep latencies (inspired by Go's runtime spinning).

## Scheduler experiments

The [experiment log](../docs/scheduler-experiments.md) compares run queues, lock waits, thread fairness, idle wakeups and memory use. It includes rejected designs and the workloads that exposed their costs.

The [workload comparison](../docs/scheduler-workloads.md) compares the per-CPU scheduler with `d63a8e6` on the same Mac. The [paired measurements](mac/results/scheduler.csv) cover TypeScript jobs, rendering, storage, networking and synchronization. The [follow-up](mac/results/scheduler-capacity.csv) includes the idle-CPU reply rule used by the default kernel.

[Sharing CPUs across microVMs](../docs/elastic-scheduling.md#when-sharing-helps) covers the optional host coordinator, the per-vCPU scheduler and shorter turns for long service calls. The [paired results](mac/results/scheduler-sharing.csv) include completion times, periodic deadlines and pauses between short requests.

## `pnpm install` (`tests/gateway install DIRECTORY`)

Runs `pnpm install --frozen-lockfile --ignore-scripts` inside `nanokern` with `nanofs` + `nanogate` + `borderguard` against a project directory containing `package.json` and `pnpm-lock.yaml`.
