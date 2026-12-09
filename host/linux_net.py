"""Sockets, backed by host sockets. So far only connected AF_UNIX pairs
from socketpair, which event loops use to wake themselves and to talk to
child processes. Host ends are nonblocking, as pipes are, so a wait can be
interrupted (see linux_files.Calls.transfer)."""
import os
import select
import socket
import stat
import struct

import linux_files
from linux_files import EBADF, EFAULT, EINVAL, O_CLOEXEC, O_NONBLOCK, O_RDWR, Description, described

ENOTSOCK, ENOPROTOOPT, EPROTONOSUPPORT, ESOCKTNOSUPPORT, EAFNOSUPPORT = 88, 92, 93, 94, 97
AF_UNIX = 1
SOCK_TYPES = {1: socket.SOCK_STREAM, 2: socket.SOCK_DGRAM, 5: socket.SOCK_SEQPACKET}
SOCK_NONBLOCK, SOCK_CLOEXEC = O_NONBLOCK, O_CLOEXEC
# Linux MSG_ flags this layer handles. MSG_PEEK and MSG_OOB match macOS.
MSG_OOB, MSG_PEEK, MSG_TRUNC, MSG_DONTWAIT, MSG_WAITALL, MSG_NOSIGNAL = 1, 2, 0x20, 0x40, 0x100, 0x4000
SENDS = MSG_DONTWAIT | MSG_NOSIGNAL
RECEIVES = MSG_PEEK | MSG_DONTWAIT | MSG_TRUNC | MSG_WAITALL
SOL_SOCKET = 1
SO_TYPE, SO_ERROR, SO_SNDBUF, SO_RCVBUF, SO_PROTOCOL, SO_DOMAIN = 3, 4, 7, 8, 38, 39
HOST_OPTIONS = {SO_TYPE: socket.SO_TYPE, SO_ERROR: socket.SO_ERROR,
                SO_SNDBUF: socket.SO_SNDBUF, SO_RCVBUF: socket.SO_RCVBUF}


def socketpair(calls, domain, kind, protocol, address):
    if domain != AF_UNIX:
        return -EAFNOSUPPORT
    if kind & ~0xF & ~(SOCK_NONBLOCK | SOCK_CLOEXEC):
        return -EINVAL
    host_kind = SOCK_TYPES.get(kind & 0xF)
    if host_kind is None:
        return -ESOCKTNOSUPPORT
    if protocol:
        return -EPROTONOSUPPORT
    try:
        ends = socket.socketpair(socket.AF_UNIX, host_kind)
    except OSError as error:
        return -linux_files.linux_errno(error)
    status, cloexec = kind & SOCK_NONBLOCK, bool(kind & SOCK_CLOEXEC)
    fds = []
    for end in ends:
        end.setblocking(False)
        description = Description(end.detach(), O_RDWR | status, None, False)
        fd = calls.files.install(description, cloexec)
        if fd < 0:
            for installed in fds:
                calls.files.close(installed)
            return fd
        fds.append(fd)
    if not linux_files.memory.write(calls.root, address, struct.pack("<ii", *fds)):
        for fd in fds:
            calls.files.close(fd)
        return -EFAULT
    return 0


def checked(description):
    if description is None:
        return -EBADF
    try:
        if not stat.S_ISSOCK(os.fstat(description.host).st_mode):
            return -ENOTSOCK
    except OSError:
        return -EBADF
    return 0


def on_socket(host, action):
    """action(socket) on a host descriptor the caller still owns."""
    sock = socket.socket(fileno=host)
    try:
        return action(sock)
    finally:
        sock.detach()


def sendto(calls, fd, buffer, length, flags, address, address_length):
    """The address is ignored: every socket here is connected."""
    if flags & ~SENDS:
        return -EINVAL
    with described(calls.files, fd) as description:
        denied = checked(description) or calls.writable(description)
        if denied:
            return denied
        data = calls.gather([(buffer, length)])
        if isinstance(data, int) or not data:
            return data or 0
        return calls.transfer(description, select.POLLOUT,
                              lambda: on_socket(description.host, lambda s: s.send(data)),
                              flags & MSG_DONTWAIT)


def recvfrom(calls, fd, buffer, length, flags, address, address_length):
    if flags & ~RECEIVES:
        return -EINVAL
    with described(calls.files, fd) as description:
        denied = checked(description) or calls.readable(description)
        if denied:
            return denied
        length = min(length, linux_files.IO_LIMIT)
        if length and not linux_files.memory.writable(calls.root, [(buffer, length)], length):
            return -EFAULT
        host_flags = socket.MSG_PEEK if flags & MSG_PEEK else 0
        data = calls.transfer(description, select.POLLIN,
                              lambda: on_socket(description.host, lambda s: s.recv(length, host_flags)),
                              flags & MSG_DONTWAIT)
        if isinstance(data, int):
            return data
    if not linux_files.memory.write(calls.root, buffer, data):
        return -EFAULT
    if address and address_length:
        # The peer of a socketpair end is unnamed: just the family.
        if not linux_files.memory.write(calls.root, address, struct.pack("<H", AF_UNIX)) or \
                not linux_files.memory.write(calls.root, address_length, struct.pack("<I", 2)):
            return -EFAULT
    return len(data)


def shutdown(calls, fd, how):
    if how not in (socket.SHUT_RD, socket.SHUT_WR, socket.SHUT_RDWR):
        return -EINVAL
    with described(calls.files, fd) as description:
        denied = checked(description)
        if denied:
            return denied
        try:
            on_socket(description.host, lambda s: s.shutdown(how))
        except OSError as error:
            return -linux_files.linux_errno(error)
        description.notify()
        return 0


def name(calls, fd, address, length_address):
    """getsockname and getpeername: every socket here is unnamed."""
    with described(calls.files, fd) as description:
        denied = checked(description)
        if denied:
            return denied
    raw = linux_files.memory.read(calls.root, length_address, 4)
    if raw is None:
        return -EFAULT
    length = struct.unpack("<i", raw)[0]
    if length < 0:
        return -EINVAL
    family = struct.pack("<H", AF_UNIX)[:length]
    if not linux_files.memory.write(calls.root, address, family) or \
            not linux_files.memory.write(calls.root, length_address, struct.pack("<I", 2)):
        return -EFAULT
    return 0


def setsockopt(calls, fd, level, option, address, length):
    with described(calls.files, fd) as description:
        denied = checked(description)
        if denied:
            return denied
        if level != SOL_SOCKET or option not in (SO_SNDBUF, SO_RCVBUF):
            return -ENOPROTOOPT
        if length < 4:
            return -EINVAL
        raw = linux_files.memory.read(calls.root, address, 4)
        if raw is None:
            return -EFAULT
        try:
            on_socket(description.host, lambda s: s.setsockopt(
                socket.SOL_SOCKET, HOST_OPTIONS[option], max(struct.unpack("<i", raw)[0], 1024)))
        except OSError as error:
            return -linux_files.linux_errno(error)
        return 0


def getsockopt(calls, fd, level, option, address, length_address):
    with described(calls.files, fd) as description:
        denied = checked(description)
        if denied:
            return denied
        if level != SOL_SOCKET or option not in (*HOST_OPTIONS, SO_DOMAIN, SO_PROTOCOL):
            return -ENOPROTOOPT
        if option == SO_DOMAIN:
            value = AF_UNIX
        elif option == SO_PROTOCOL:
            value = 0
        else:
            try:
                value = on_socket(description.host, lambda s: s.getsockopt(socket.SOL_SOCKET, HOST_OPTIONS[option]))
            except OSError as error:
                return -linux_files.linux_errno(error)
            if option == SO_ERROR:
                value = linux_files.linux_errno(OSError(value, "")) if value else 0
    raw = linux_files.memory.read(calls.root, length_address, 4)
    if raw is None:
        return -EFAULT
    length = struct.unpack("<i", raw)[0]
    if length < 0:
        return -EINVAL
    if not linux_files.memory.write(calls.root, address, struct.pack("<i", value)[:length]) or \
            not linux_files.memory.write(calls.root, length_address, struct.pack("<I", min(length, 4))):
        return -EFAULT
    return 0


# Syscall number -> (function, argument count).
SYSCALLS = {199: (socketpair, 4), 204: (name, 3), 205: (name, 3), 206: (sendto, 6), 207: (recvfrom, 6),
            208: (setsockopt, 5), 209: (getsockopt, 5), 210: (shutdown, 2)}
NAMES = {199: "socketpair", 204: "getsockname", 205: "getpeername", 206: "sendto", 207: "recvfrom",
         208: "setsockopt", 209: "getsockopt", 210: "shutdown"}


def handle(call, files):
    function, count = SYSCALLS[call.number]
    return function(linux_files.Calls(call, files), *call.args[:count])
