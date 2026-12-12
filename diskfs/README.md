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

## Read-only EL0 worker

Run `./boot` followed by `./tests/disk-worker` on Apple silicon. The optional
build downloads SQLite 3.50.4 from sqlite.org and checks its SHA-256 digest.
The ordinary boot path has no SQLite build dependency.

The test creates and closes a volume using the existing Python DiskFS. It
launches a native client and a separate native EL0 worker. The worker runs
SQLite with a 4 MiB private heap and a 128 KiB stack. Its VFS opens one
immutable database. Only use an offline, fully checkpointed volume. No WAL
recovery, writes, live mounts or Linux descriptor integration are implemented.

The client sends one request at a time. Lookup takes a directory inode and
one byte-string name, returning an inode or a negative result. Read takes
a regular-file inode and byte offset, returning up to 255 bytes. The worker
uses prepared statements for directory entries, sizes and extents. Absent
extents read as zero. No path or Linux permission policy lives in the worker.

The test host answers storage calls over the existing host datagram channel.
Requests contain an image offset (u64) and length (u16), little endian.
A reply carries up to 256 bytes. This deliberately simple test
transport assumes one outstanding request and a reliable host. A 4 KiB
SQLite page takes 16 messages. Measure a bulk transport before deciding
where DiskFS should run long term.

The benchmark times 1,000 warm component lookups and 1,000 five-byte reads
with the guest virtual counter. These include client/worker messaging.
They omit Linux syscall dispatch, full path resolution and descriptor lookup.
