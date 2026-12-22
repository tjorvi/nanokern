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

# Host nanoagent Python service. Allocated on demand, never in a guest.
AGENT_SESSIONS = 32  # One MCP task and mailbox per agent. Constant-time lookup, refuse excess spawns.
AGENT_MESSAGE_BYTES = 64 * 1024  # Linear JSON scan per payload. Reject larger tasks, catalogs, calls and replies.
AGENT_BACKLOG = 8  # Per direction per session, up to 512 KiB serialized plus Python overhead. Reject excess sends, backpressure events.
AGENT_WAIT_SECONDS = 20  # One timer per waiting parent. Return idle on expiry.
AGENT_REPLY_SECONDS = 300  # Hold a future and arguments per call until timeout, then return an MCP error.
AGENT_FRAME_BYTES = 256 * 1024  # Same as limits.rs agent::FRAME_BYTES. Linear JSON decode per socket, close on overflow.
AGENT_IO_SECONDS = 330  # One timer per bridge request. Close stalled connections after the reply deadline.
AGENT_VM_SECONDS = 3600  # Per VM, one timer. Kill the process group and release the overlay on expiry.
AGENT_START_SECONDS = 30  # One timer until guest handshake, then tear down an unresponsive launch.
AGENT_REFRESH_SECONDS = 86400  # Stat the Codex grant at launch. Older files need a host refresh before startup.
