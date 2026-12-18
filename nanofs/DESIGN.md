# NanoFS: Designing a MicroVM Filesystem

Why a filesystem built specifically for microVMs looks different from a general-purpose OS filesystem (ext4, APFS, XFS), what we measured on Apple Silicon, and how `NANOFS01` is laid out.

## What sets microVM filesystems apart

### 1. One host file, not a host directory mount
A host directory mount seems attractive because it avoids an image format and reuses the host's cache. On macOS, it hits a wall: APFS serializes hardlinks (`linkat`) and invokes FSEvents, Spotlight, and EndpointSecurity on every file creation, rename, and close.

On a 47,000-file `pnpm install` (822 packages, 962 MiB), a direct synchronous MMIO host-directory mount in the Swift runner (no Python, no socketpair, 1 VM exit per syscall) spent **52.5 s** in `vfs`:
- `linkat` (44.6k): **607 µs** mean (**27.0 s** total)
- `renameat` (39.5k): **214 µs** mean (**8.4 s** total)
- `openat` (41.0k): **152 µs** mean (**6.2 s** total)
- `close` (40.3k): **28 µs** mean (**1.1 s** total)

Putting the guest filesystem inside **one sparse host file** hides all 47,000 files, hardlinks, and renames from APFS. macOS only sees one file (`cp -c` clones it in ~1 ms), while the guest filesystem owns metadata at native memory speed.

### 2. Zero guest cache — delegate caching to the host
A microVM should not carry tens of megabytes of guest RAM for a filesystem cache or a database heap (DiskFS needed a 64 MiB SQLite heap + 4 MiB DMA window to stop thrashing on a 15 MB DB).

Instead, the runner `mmap(..., MAP_SHARED)`s the single sparse NanoFS image and maps it directly into `files.nano`'s address space with `hv_vm_map` (32 MiB L2 block descriptors at `0x4_0000_0000`–`0x7_FFFF_FFFF`, costing one 16 KiB page table in EL1):
- **macOS's unified buffer cache *is* the page cache.** Pages are committed lazily on touch and reclaimed automatically by macOS under memory pressure.
- **Zero VM exits** for reads, `stat`, path walks, and `readdir` (and for writes too in single-VM exclusive mode).
- **Zero SQLite or virtio-blk** in the hot path.

### 3. Task-scoped durability (commit-or-abandon)
General-purpose OS filesystems assume a long-lived machine that must recover cleanly from power loss at any millisecond. That forces mid-run write barriers (`F_FULLFSYNC`), journaling/WAL double-writes, and periodic checkpoints.

MicroVMs frequently run a **single, short-lived task** (an agent session, a package install, a build, a test run) against a cheap `cp -c` clone of a base image:
- **Intra-VM consistency is free:** every process in the VM already talks to the single `files.nano` process, so all processes see 100% consistent reads immediately without flushing to SSD.
- **Crash recovery is all-or-nothing:** nobody wants a half-finished `node_modules` recovered after a crashed VM — you discard the clone and retry.
- **Commit at the boundary:** during the task, writes dirty `MAP_SHARED` pages in host RAM with zero `F_FULLFSYNC` barriers. On clean VM exit, flip the double-buffered superblock (and optionally `msync`/`fsync`); on crash or abort, abandon the clone.

### 4. Two-phase lifecycle: work-fast, optimize offline
General-purpose filesystems must keep on-disk structures tidy *during* live operation (reclaiming tombstones, coalescing free extents, balancing B-trees, avoiding fragmentation) because there is no "offline" window.

A microVM filesystem can explicitly split its life into **two phases**:
1. **Work-fast phase (live VM):** optimize purely for low latency and simple writes — bump-allocate pages and inodes, leave deleted directory entries as tombstones, skip extent coalescing and compaction, and finish with a single fast superblock commit at exit.
2. **Offline optimization phase (between workloads, on the host):** once the VM exits and before the image is reused, archived, or forked into new VMs, an offline pass can:
   - compact directory pages (dropping tombstones, packing hot entries sequentially),
   - defragment and coalesce file data pages into contiguous runs,
   - deduplicate identical blocks across images or within a volume,
   - shrink/punch holes (`F_PUNCHHOLE`) in the sparse file,
   - re-pack read-mostly base images (`agent.nfs`, `cad.nfs`) for minimal page-fault footprint.

Because the live path never has to pay for online compaction or complex extent allocators, it stays tiny, predictable, and fast.

### 5. Coherent multi-VM collaboration on the same layout
The same `mmap`-backed layout extends cleanly to multiple VMs sharing one workspace (e.g. parallel agents or build workers on the same repo, including transparent `.git/index.lock` safety):
- **Wait-free RCU reads:** map the image **read-only** into each untrusted VM; readers publish an active epoch in a shared cacheline and walk immutable CoW pages directly in RAM with zero locks and zero host round trips.
- **Per-inode decoupling:** a flat `InodeSlot` table gives each file its own atomic `root_page` and `generation`, so unrelated files never contend on a global root.
- **Host-coordinated writes (for untrusted VMs):** each VM stages new pages in a small per-VM RW arena and submits compact commit descriptors; a host coordinator validates and applies them atomically, linearizing `O_CREAT|O_EXCL` (`.git/index.lock`) and `rename`.
- **Cross-VM `inotify`:** a shared RO event ring plus a per-VM watch Bloom filter wakes only VMs watching a modified directory.
- **Optional macOS host access:** a local NFSv3/v4 or FSKit frontend on the same coordinator lets macOS tools participate in the same linearized namespace.

---

## `NANOFS01` v1 layout

Current v1 implements **exclusive single-VM mode** (mapped RW into `files.nano`) using a layout designed for the extensions above:

- **Block size:** `4096` bytes (stored in `Superblock.page_size`; easy to change to 16 KiB later, and 4 KiB cuts space amplification 4× on workloads full of tiny files while aligning 4-per-16 KiB Apple Silicon host page).
- **Pages 0–1 (double-buffered superblock):** `magic = "NANOFS01"`, `page_size`, `generation` (higher wins), `total_pages`, `inode_cap`, `inode_offset`, `data_offset`, `next_ino`, `next_page`, `free_head`, `free_count`, `root_ino`, `epoch`.
- **Inode table (`inode_offset`, 128-byte `InodeSlot`s):** `ino`, `mode`, `nlink`, `uid`, `gid`, `size`, `atime_ns`, `mtime_ns`, `ctime_ns`, `root_page`, `tree_depth`, `flags`, `blocks`, `generation`, and `inline[40]` for symlinks and tiny files `<= 40` bytes.
- **4 KiB page pool (`data_offset..end`):**
  - **File data:** `<= 40 B` inline; `41 B–4 KiB` direct single page (`tree_depth = 0`, zero internal nodes); `4 KiB–2 MiB` 1-level radix node (`[u64; 512]`); `2 MiB–1 GiB` 2-level radix tree.
  - **Directories:** linked 4 KiB `DirPage`s with 4-byte FNV hash pre-check (`tree_depth = 0`), auto-promoting to a 512-bucket hash table (`tree_depth = 1`) once a directory exceeds 2 pages (~160 entries).
  - **Freelist:** linked stack of 4 KiB pages (`next`, `count`, `[u64; 510]`).

---

## Measured baseline (`pnpm install --frozen-lockfile`, 47k files / 962 MiB)

| Backend | Non-network local time | `vfs` serving | `exit.device` | `linkat` mean |
| --- | ---: | ---: | ---: | ---: |
| Docker (`--cpus=1`, ext4/overlay2) | ~15.1–16.2 s | ~2.0–2.5 s *(est.)* | — | — |
| `--host-dir` (synchronous macOS APFS) | 71.6 s | 52.51 s | 304,762 | 607 µs |
| DiskFS (baseline before session) | 38.69 s | 19.97 s | 595,229 | 59 µs |
| DiskFS (4 MiB DMA + atomic SQL, `8c85b76`) | 28.95 s | 10.44 s | 121,820 | 46 µs |
| DiskFS (commit-on-exit experiment) | 27.37 s | 8.75 s | 47,753 | 28 µs |
| **NanoFS v1 (`NANOFS01`, 4 KiB `mmap`)** | **23.84 s** | **5.76 s** | **0** | **15 µs** |
