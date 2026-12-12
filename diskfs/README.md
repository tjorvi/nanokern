# Read-only DiskFS worker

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
Requests contain a file index (u8, metadata 0 or data 1), offset (u64) and
length (u16), little endian. A zero length asks for the u64 file size.
Otherwise a reply carries up to 256 bytes. This deliberately simple test
transport assumes one outstanding request and a reliable host. A 4 KiB
SQLite page takes 16 messages. Measure a bulk transport before deciding
where DiskFS should run long term.

The benchmark times 1,000 warm component lookups and 1,000 five-byte reads
with the guest virtual counter. These include client/worker messaging.
They omit Linux syscall dispatch, full path resolution and descriptor lookup.
