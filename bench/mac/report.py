"""Produce compact medians and paired bootstrap intervals from the raw records."""

from pathlib import Path
from collections import defaultdict, Counter
from statistics import median
import json, math, random, os

import python_use

root = Path(os.environ.get("RESULT_DIR", Path(__file__).parent / "results"))


def records(filename):
    path = root / (filename + ".jsonl")
    if path.exists():
        for line in path.read_text().splitlines():
            yield json.loads(line)


def percentile(values, p):
    return sorted(values)[math.ceil(len(values) * p) - 1]


def stats(data, fields):
    for key, rows in sorted(data.items()):
        print(*key, len(rows), *(round(median(r[f] for r in rows), 2) for f in fields))


clean = defaultdict(list)
errors = Counter()
for src in ["clean", "native", "links"]:
    for r in records(src):
        if r["block"] < 0:
            continue
        key = (r.get("strategy", "auto"), r["target"], r["cpu"])
        if r.get("error"):
            errors[key] += 1
            continue
        row = r["rows"][0]
        assert row["answer"] == "8449" and row["node"] == "v24.7.0"
        clean[key].append({**r, **row})
print(
    "Clean (ms): strategy target CPU n clone install compile test inner wall incl.cleanup"
)
stats(clean, ["prepare", "install", "compile", "test", "ms", "wall", "total"])
print("Unavailable or failed", errors)
rng = random.Random(182)
for cpu in [1, 4]:
    a = {r["block"]: r["wall"] for r in clean["auto", "container", cpu]}
    ratios = [
        1 - r["wall"] / a[r["block"]]
        for r in clean["auto", "nano", cpu]
        if r["block"] in a
    ]
    if ratios:
        boots = [median(rng.choices(ratios, k=len(ratios))) for _ in range(10000)]
        print(
            "Paired wall reduction vs Apple %",
            cpu,
            *(
                round(100 * v, 1)
                for v in [
                    median(ratios),
                    percentile(boots, 0.025),
                    percentile(boots, 0.975),
                ]
            ),
        )

loops = defaultdict(list)
for r in records("loops"):
    if r.get("error"):
        print("failed loop", r["target"], r["kind"], r["block"])
        continue
    for row in r["rows"][2:]:
        assert row["answer"] == ("8128" if row["i"] % 2 else "8449")
        loops[r["kind"], r["target"], r["cpu"]].append(row)
print("Developer loop (ms): storage target CPU n status grep compile test total")
stats(loops, ["status", "search", "compile", "test", "ms"])

saves = defaultdict(list)
for r in records("saves"):
    k = (r["peer"], r["target"], r["style"], r["method"])
    if r["error"]:
        print("failed save", k, len(r["samples"]), r["writer"], r["reader"])
    saves[k].extend(r["samples"])
print("Save (us): writer reader style method n save.p50 roundtrip.p50 p95 p99")
for k, rows in sorted(saves.items()):
    if not rows:
        continue
    t = [v[2] for v in rows]
    print(
        *k,
        len(t),
        median(v[1] for v in rows),
        median(t),
        percentile(t, 0.95),
        percentile(t, 0.99),
    )

loads = defaultdict(list)
for trial in records("load"):
    if trial["block"] < 0:
        continue
    key = trial["target"], trial["workers"]
    if "error" in trial:
        print("failed load", key, trial["block"], trial["error"])
        continue
    rows = {r["test"]: r for r in trial["rows"]}
    assert rows["cpu"]["sum"] == 194567086931085
    loads[key].append(rows)

if loads:
    print("CPU ms | TCP MiB/s and ping p50/p95/p99 us | buffered write*/warm read MiB/s and mixed small-file p50/p95/p99 us")
for key, trials in sorted(loads.items()):
    def rates(name, size):
        return round(median(size * 1000 / t[name]["ms"] for t in trials), 1)

    def latency(name):
        return [round(median(t[name][p] for t in trials), 2) for p in ("p50_us", "p95_us", "p99_us")]

    disk = []
    if key[1] == 1:
        disk = [rates("write", 512), rates("read", 512), *latency("small")]
    print(*key, len(trials), round(median(t["cpu"]["ms"] for t in trials), 1),
          rates("stream", 256), *latency("ping"), *disk)

split = defaultdict(list)
for trial in records("split"):
    if trial["block"] < 0:
        continue
    if "error" in trial:
        print("failed split", trial["target"], trial["block"], trial["error"])
        continue
    for row in trial["rows"]:
        split[trial["target"], row["test"]].append(row)
if split:
    print("Small files, n, phase ms, per-file p50/p95/p99/max us, slowest 1% ms")
for (target, phase), rows in sorted(split.items()):
    label = phase + ("*" if target == "nano" and phase == "small_write" else "")
    print(target, label, len(rows), *(round(median(r[k] for r in rows), 2)
                                     for k in ("ms", "p50_us", "p95_us", "p99_us", "max_us", "slowest_pct_ms")))
if split or loads:
    print("* Buffered writes. No runtime was asked to sync. Private NanoFS skips host flush barriers even on guest fsync.")

http = [r for r in records("http") if r["block"] >= 0]
if http:
    print("HTTP guest to local stand-in, n, MiB/s, mean us per request (median run)",
          len(http), round(median(256*r["hz"]/r["bulk"] for r in http), 1),
          round(median(1000*r["chatty"]/r["hz"] for r in http), 1))

memories = defaultdict(list)
for source in ["clean", "native", "loops", "large", "load", "split"]:
    for r in records(source):
        if r["block"] >= 0 and "error" not in r and "memory" in r:
            kind = source if source in ("load", "split", "large") else r["kind"]
            memories[kind, r["target"], r.get("cpu", r.get("workers"))].append(r["memory"])
if memories:
    print("Peak memory (MB, see memory.py): workload target CPU n footprint [lowest-highest] | macOS file cache | Docker: container, VM before")
for key, rows in sorted(memories.items()):
    def middle(field):
        values = [r[field] for r in rows if field in r]
        return round(median(values)) if values else "-"

    print(*key, len(rows), middle("footprint"), [round(f(r["footprint"] for r in rows)) for f in (min, max)],
          "|", middle("file_cache"), "|", middle("container_peak"), middle("vm_before"))

print("Python in nanokern's runs (median run): workload target CPU n")
touched = defaultdict(list)
for source in sorted(p.stem for p in root.glob("*.jsonl")):
    for r in records(source):
        if r.get("target") in ("nano", "before") and r["block"] >= 0 and "error" not in r:
            touched[source, r["target"], r.get("cpu", r.get("workers", "-"))].append(r.get("python"))
for key, uses in sorted(touched.items(), key=str):
    known = sorted((u for u in uses if u), key=lambda u: u["ms"])
    print(*key, len(uses), python_use.line(known[len(known) // 2] if known else None))

large = defaultdict(list)
for trial in records("large"):
    if trial["block"] < 0:
        continue
    if "error" in trial:
        print("failed large trial", trial["target"], trial["block"], trial["error"])
        continue
    row, = trial["rows"]
    assert row["answer"] == "8449"
    large[trial["target"]].append(row)
if large:
    print("Large workspace, n, install ms, inside job ms, request through verified result ms")
for target, rows in sorted(large.items()):
    print(target, len(rows), *(round(median(r[k] for r in rows)) for k in ("install", "ms", "wall")))

resets = defaultdict(list)
for trial in records("checkpoint"):
    if trial["block"] >= 0:
        resets[trial["method"]].append(trial)
for method, rows in resets.items():
    print(method, len(rows), {key: round(median(r[key] for r in rows), 2)
                              for key in ("clone", "checkpoint", "mutate", "reset", "rerun") if key in rows[0]})

for trial in records("split-optimized"):
    if trial["block"] >= 0 and "error" in trial:
        print("failed optimized split", trial["target"], trial["block"], trial["error"])
for phase in ("small_write", "small_read"):
    rows = [r for trial in records("split-optimized") if trial["target"] == "nano" and trial["block"] >= 0
            for r in trial.get("rows", []) if r["test"] == phase]
    if rows:
        print("optimized", phase + ("*" if phase == "small_write" else ""), len(rows),
              "p50 us", round(median(r["p50_us"] for r in rows), 2),
              "phase ms", round(median(r["ms"] for r in rows), 2))

fixed = defaultdict(list)
for trial in records("saves-fixed"):
    if trial["error"]:
        print("failed replacement check", trial["peer"], trial["style"], trial["error"])
    elif trial["method"] == "event":
        fixed[trial["peer"], trial["style"]].extend(t for _, _, t in trial["samples"])
for key, samples in sorted(fixed.items()):
    print("fixed", *key, len(samples), "roundtrip us median", median(samples), "max", max(samples))

overwrites = defaultdict(list)
for trial in records("overwrite"):
    if trial["block"] >= 0:
        overwrites[trial["method"]].append(trial)
if overwrites:
    print("Overwrite ms*, n, sparse first/repeat, dense first/repeat")
for method, trials in sorted(overwrites.items()):
    print(method, len(trials), *(round(median(t[stage][key] for t in trials), 3)
                                for key in ("sparse_ms", "dense_ms")
                                for stage in ("first", "repeat")))
