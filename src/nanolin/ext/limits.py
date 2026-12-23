"""Sizes that were chosen rather than given, for the Python service.

limits.rs at the root has those of the guest's Rust code. The first group
here is the same limits again, for tables both sides read; tests/test_limits.py
checks that they agree.
"""
# Shared with limits.rs.
DESCRIPTORS = 1024  # Per process.
PROCESSES = 1024
MOUNTS = 3840
MOUNT_NAMESPACES = 256
EXEC_RECORD_BYTES = 4096

# With the host service only. Nothing is set aside in advance, so a higher
# limit costs what a program then uses, in the service's own memory on the
# Mac, and none of these slow down calls that stay below them.
WORKERS = 512  # Threads serving calls; each blocked call holds one. Further calls wait their turn.
INSTALL_ERROR_BYTES = 4096  # One bounded read per failed CLI download. Ignore excess diagnostic data.
TRANSFER_BYTES = 1 << 20  # The most one read or write moves. More memory per call, fewer calls.
MAPPED_FILE_BYTES = 256 << 20  # File bytes one private mmap copies, at the time of the call.
PROGRAM_BYTES = 256 << 20  # A program's or interpreter's file, read whole at exec.
ARGUMENT_BYTES = 64 * 1024  # Arguments, environment and their pointers, copied at exec.
TMPFS_BYTES = 256 << 20  # A tmpfs mount without a size option.
CACHED_INODES = 4096  # Per DiskFS volume. Past this, cold ones go until half are left.
INOTIFY_EVENTS = 16384  # Queued per instance, then IN_Q_OVERFLOW, as on Linux.
QUEUED_SIGNALS = 1024  # Real-time signals waiting per process.
NETFILTER_TABLE_BYTES = 64 << 20  # One iptables-legacy replacement.
NETFILTER_STEPS = 100000  # Rules looked at for one connect or send, which bounds its time.

# With the guest dispatcher only.
NETWORK_HOPS = 64  # Namespaces a connection's first packet may go through when rules are asked about it; then -EHOSTUNREACH. As HOPS in limits.rs.
NETLINK_ANSWER_BYTES = 4096  # One datagram of answers, as on Linux: programs read at least that much. Longer ones are cut between messages.
