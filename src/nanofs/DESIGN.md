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
  - **Directories:** linked 4 KiB `DirPage`s with 4-byte FNV hash pre-check (`tree_depth = 0`), auto-promoting to a 512-bucket hash table (`tree_depth = 1`) once a directory exceeds `limits::nanofs::DIR_PROMOTE_PAGES` (1 page, ~80 entries).
  - **Alignment:** the packer, `nanofs-tool apply` and `nanofs-tool compact` put every whole 16 KiB of a file at a 16 KiB boundary of the image, so that a VM can map it into programs in place (see below). Pages skipped on the way take small files and metadata.
  - **Freelist:** linked stack of 4 KiB pages (`next`, `count`, `[u64; 510]`).

## Programs run from the image

In a private image (not `--nanofs-shared`), a program's file mappings are the image's own pages, read-only, with no copy in guest memory. SPEC.md has the mechanism and how a mapped file can still change safely. Measured on an agent image (Debian, Node, Claude CLI), against copying:

| | Copied | Mapped |
| --- | --- | --- |
| `claude --version`, peak VM memory | 129 MB | 25 MB |
| `claude --version`, whole run | 62 ms | 33 ms |
| `node -e 1`, peak VM memory | 77 MB | 28 MB |
| Each of 12 idle Node VMs, whole Mac, one clone per VM | 149 MB | 75 MB |
| The same on one image with `:overlay` | — | 27–29 MB |

macOS shares cached pages between users of one file but not between clones of it. So many VMs of one image cost least with `--nanofs IMAGE:/:overlay`, which keeps each VM's changes in its memory, bounded by the guest tmpfs pool. A task that writes a lot, or whose result matters, wants a clone.

Images packed before this layout still work, but most of their files are copied. `build/nanofs-tool compact IMAGE` rewrites a stopped image in place, without its checkpoints. `tests/nanofs-mapped` changes files in every way while programs map them.

## Reading ahead

macOS caches pages per file, so every new clone starts cold. It stops the program at each page of a mapped file that is not cached, for some 40 µs, even when the file is read in order. So the runner follows the guest: after every `PREFETCH_FAULTS` (500) page faults a thread looks which stretches of 256 KiB have at least two of their sixteen pages in the cache, and reads the rest of those. It never reads what lies apart from what the guest used. Looking costs more than reading, about 100 ms of a core for a 3 GiB image, so it rests twenty times as long after each look.

On the large pnpm install this saves 9% of the time for 80 MB more file cache, and 6% with eight VMs at once. FreeCAD gains nothing, and eight of them take 1 to 5% longer. An earlier version read the whole image, up to 1 GiB. It saved 12% on the install for 460 MB, and made the eight FreeCAD VMs 20% slower. The pages are clean file cache outside the VM's footprint. The thread pauses while macOS reports critical memory pressure, and `--nanofs-no-prefetch` turns it off. The sizes and what they cost are in `src/nanokern/limits.rs`, and `tests/nanofs-prefetch` checks what it reads.

---

## Measured results

### Full `pnpm install --frozen-lockfile` (47k files / 962 MiB, 1 CPU)

| Backend / stage | App + OS local CPU | OS / VFS CPU | `exit.device` | `linkat` mean |
| --- | ---: | ---: | ---: | ---: |
| Docker (`--cpus=1`, ext4/overlay2) | 16.11 s *(user 11.31 + sys 4.80)* | 4.80 s *(`sys`)* | — | — |
| `--host-dir` (synchronous macOS APFS) | 71.6 s | 52.51 s | 304,762 | 607 µs |
| DiskFS (baseline) | 38.69 s | 19.97 s | 595,229 | 59 µs |
| DiskFS (4 MiB DMA + atomic SQL, `8c85b76`) | 28.95 s | 10.44 s | 121,820 | 46 µs |
| NanoFS v1 initial (`45e8720`) | 23.84 s | 5.76 s | 0 | 15 µs |
| NanoFS + zero-copy + ASIDs + lazy FP (`638e15c`) | 15.12 s *(16.17 s incl. boot/`bash`)* | 3.10 s *(vfs 2.66 + sup 0.24 + gw 0.14)* | 0 | 5.4 µs |
| **+ `AT_HWCAP` (`linux/supervisor/load.rs`, 1 vCPU)** | **11.56 s** *(12.50 s w/ full TLS termination; `Done in 12.1s`)* | **2.99 s** *(vfs 2.60 + sup 0.26 + gw 0.14)* | **0** | **5.4 µs** |

### Pure filesystem microbenchmark (10k × 4 KiB files + 100 MiB seq I/O, 1 CPU)

| Operation | Docker (`--cpus=1`) | **nanokern + NanoFS** | Speedup |
| --- | ---: | ---: | ---: |
| `mkdir` (128 dirs) | 6.0 ms | **0.8 ms** | 7.5× |
| `create + 4K write + close` (10k) | 271.9 ms | **94.7 ms**\* | 2.9× |
| `rename` (10k) | 152.1 ms | **51.3 ms** | 3.0× |
| `seq write 100 MiB` | 51.7 ms | **25.8 ms**\* | 2.0× |
| `link` (10k) | 95.6 ms | **50.2 ms** | 1.9× |
| `unlink` (20k) | 130.6 ms | **94.7 ms** | 1.4× |
| `seq read 100 MiB` | 14.8 ms | **12.7 ms** | 1.2× |
| `stat` (10k) | **23.2 ms** | 35.1 ms | 0.66× |
| `open + 4K read + close` (10k) | **43.2 ms** | 76.6 ms | 0.56× |
| **TOTAL** | **790.3 ms** | **442.3 ms** | **1.79× faster** |

\* NanoFS write timings use disposable images without host flush barriers. The total includes these buffered writes. These timings do not measure durable commits.

## Experimental durable private images

Pass `--nanofs-durable --nanofs image.nfs:/:rw` with a private, single-link image you own on APFS. Use a trusted writable directory and give the runner exclusive use of the image and its pathname. Keep the image closed in other tools. Shared mounts, automatic checkpoints, read-only images and a simultaneous block device are unsupported.

The runner maps an unlinked working clone. The EL0 VFS updates its superblock and sends a synchronous request via the existing NanoFS device window for `fsync`, `fdatasync`, synchronous writes and clean guest exit. This commits the whole image. The runner synchronizes the mapping, clones the working file, waits for `F_FULLFSYNC`, atomically renames the clone over the public name, synchronizes the directory and requests another full barrier. Previously opened host descriptors continue to see their old generation. Changed blocks, APFS metadata and retained old generations consume space. The default mode keeps its existing in-place mapping and skips host barriers.

A failed explicit barrier returns EIO. A failure after rename leaves the visible generation uncertain. A failed clean-exit publication fails the runner. If killed mid-publication the runner can leave a sibling `.nanofs-*` staging file. Check ownership before removal. The [recovery test](../../tests/nanofs-durable) kills the runner after acknowledged writes, reopens the public image and checks its contents. This exercises process termination. Host power-loss behavior remains unverified.
