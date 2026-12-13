# DiskFS

Use `--disk volume.img:/data:rw` for a persistent volume. A missing image is
created on first writable mount. Copy the image after closing the VM. Preserve
holes when copying large images. The only persistent backing file is the image.
The Python service loads the SQLite VFS built by `./boot` using the platform
SDK. The host Python build must support SQLite loadable extensions.

## Format

`NANODSK1` begins with a 16 KiB superblock. The first eight bytes are the ASCII
magic, followed by three little-endian u64 byte lengths for the SQLite database,
WAL and rollback journal. Each successive 4 MiB group holds these ranges.

| Offset within group | Size | Contents |
|---|---:|---|
| 0 | 256 KiB | SQLite database |
| 256 KiB | 256 KiB | WAL |
| 512 KiB | 256 KiB | Rollback journal |
| 768 KiB | 3,328 KiB | 208 file data pages |

Each stream continues in the next group. Sparse holes allow independent growth
without reserving physical space. A freed run of data pages must split at a
group boundary so hole punching never crosses SQLite storage. The host holds
a file lock throughout each mount. SQLite uses an in-memory WAL index.
After an interrupted writer, reopen the image read-write for recovery before
using a read-only mount.

## Filling an image from the host

```sh
./diskfs/pack root.img --size 256M build/linux-hello:/usr/bin/hello some/dir:/usr/lib/thing
```

Each `SOURCE:TARGET` copies a host file, symlink or directory tree to an
absolute guest path, keeping permission bits and creating missing parent
directories. The image is created if missing, and `--size` grows its
capacity. Close every other user of the image first. A guest root filled
this way can hold the programs `--no-linux-service` runs by guest path.

## Converting an old volume

Stop users of the old volume and close it cleanly with the previous runner
so that SQLite checkpoints the WAL. After running `./boot`, use

```sh
./diskfs/convert path/to/old-directory path/to/new.img
```

The converter opens the old metadata and data read-only, copies live extents,
checks the resulting SQLite database and refuses to overwrite an existing
destination. It rejects nonempty legacy journals. Keep the original directory
until you have verified the new image.

## Linux mounts served by EL0

Build the runner and optional worker with `./boot` and `./diskfs/build`.
Attach an existing, formatted image with spare capacity. For example, to
run a local Linux ELF named `build/linux-hello` with a writable volume:

```sh
build/nano --disk-el0 volume.img:/data:rw build/kernel.bin build/linux-hello
```

The default is writable. Use `:ro` for a clean read-only image. Provision
the fixed capacity offline as described below. The private driver uses the
single device slot and host message port, so choose one EL0 volume and
leave `NANO_MESSAGE_FD` unset. Other Linux mounts can coexist.

Linux can launch an ELF from the mount, enumerate directories, create and
remove files and directories, link, rename, truncate, change attributes,
map files and sync. A driver handle names an open regular file with a
position shared across dup and fork. Positional reads and writes leave that
position alone. Unlink and replacement preserve open handles. The worker
collects orphaned inodes at last close and during writable recovery.

The Python VFS still handles path traversal, Linux descriptor tables and
mapped pages. It serializes requests per volume. A request carries six
little-endian signed 64-bit words (operation, inode or handle, three
arguments and a timestamp in ns). A reply carries a result or negative
errno. Names, metadata and data use a separate 128 KiB transfer window.
Operations larger than one window use multiple requests. Changes join a
running transaction that commits after 5 s, after 4,096 operations, or on
a sync request, whose first argument says how much it covers: 0 commits
and checkpoints the WAL, 1 commits, and 2 makes one inode's data durable
(fdatasync). A commit flushes data before it commits metadata, and pages
freed in the running transaction are not reused until it commits. Python
sends 0 for fsync and when PID 1 ends. The guest VFS uses the same worker
code with the policy described in the Guest VFS section of SPEC.md. The worker
supports 1,024 simultaneous regular file descriptions, including mapping
pins. Special nodes, Unix socket paths, fallocate and hole punching remain
unsupported. Capacity exhaustion can surface as an I/O error.

`./tests/disk-worker` exercises both the native driver and the Linux mount.
It boots the same Linux DiskFS test from the volume twice, writable then
read-only, and checks the resulting image with SQLite.

## The guest VFS

Without `--disk-el0`, every Linux app runs with `files.nano` (`linux.rs`) as
its VFS. `--guest-disk image:path[:ro|rw]` and `--guest-tmpfs path` mount
volumes it serves without Python. Runtime tmpfs mounts (`tmpfs.rs`) use
separate roots and quotas in the same page pool. The mount table stacks
directories in `overlay.rs` for both startup flags and Linux overlay mounts.
Views can supply lower directories to other views. The layer operations use the VFS backend
interface, including `hostfs.rs` and `linux/service/fs/backend.py` for host
directories. The VFS owns Linux descriptor numbers, path
resolution, working and root directories, the mount table and namespaces,
locks and inotify; Python backs host mounts and /proc. See the Guest VFS
section of SPEC.md for the grant layout and the forwarding protocol.
`./tests/disk-worker` runs `tests/guest-io.c` against it: guest I/O, mixed
descriptors, paths, mappings, exec, locks, poll, host symlinks into guest
mounts, binds, private namespaces, chroot, pivot_root and inotify. The
runtime and overlay tests check the Python trace for unexpected file
requests. They exercise both directions of copy-up across filesystems.

## Native EL0 worker

Run `./boot` followed by `./tests/disk-worker` on Apple silicon. The optional
build downloads SQLite 3.50.4 from sqlite.org and checks its SHA-256 digest.
The native worker uses a 4 MiB heap for SQLite and a 128 KiB stack. Normal
Linux `--disk` mounts continue to use Python.

Pass `--virtio-blk disk=volume.img:rw` before the kernel image and include
`disk=build/disk-el0/disk.nano` in the catalog alongside a native client.
The device defaults to read-only. Its capacity is fixed at attach time.
For growth, extend the offline image sparsely to a larger sector-aligned size
before attaching. Never shrink an existing image to provision capacity.
The worker opens an existing formatted image. Writable mode replays the WAL
and checkpoints on sync or clean unmount. Read-only mode requires a clean image.

The single-client probe sends one native message at a time. The first byte
is the operation and the next eight bytes are the little-endian inode number.
A reply starts with a status byte (zero for success).

| Operation | Remaining payload | Result |
|---|---|---|
| 1 lookup | Name in the parent directory | Signed 64-bit inode, −1 absent, −2 error |
| 2 read | u64 byte offset | Up to 255 bytes |
| 3 write | u64 byte offset, i64 timestamp in ns, 1–231 bytes | Status |
| 4 sync | None | Status |

An empty message closes the worker. The client supplies timestamps. The worker
updates size, timestamps and extent allocation in a transaction and commits
each probe write durably. It zeroes new and recycled pages and flushes data
before committing metadata. In-place
overwrites have no data journal. The native probe uses a smaller protocol
than the Linux mount.

The worker uses [virtio-blk](../SPEC.md#block-device) for storage. The host
handles block ranges without decoding SQLite or DiskFS. The small native
client messages are independent of the 128 KiB device transfers. The test
checks read-only denial, writes across a page boundary, sparse growth, a VM
exit with uncheckpointed writes, WAL recovery in a second worker and a Python
integrity check. It also times 1,000 warm reads and writes per size at the
block driver, with flush outside the timed loop. These timings exclude Linux
syscalls, SQLite transactions and client messaging.
