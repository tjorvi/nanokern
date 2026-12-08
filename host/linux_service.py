"""Linux/arm64 syscall service. fd 0 is a full-duplex socket to Nano."""
import concurrent.futures
import errno
import os
import socket
import struct
import threading

HEADER = struct.Struct("<I9Q")
REPLY = struct.Struct("<Qq")
NAMES = {64: "write", 93: "exit", 94: "exit_group", 172: "getpid"}


def dispatch(pid, number, args, payload):
    if number == 64:
        fd = args[0]
        if fd not in (1, 2):
            return -9
        if payload is None:
            return -14
        try:
            return os.write(fd, payload)
        except OSError as exc:
            return {errno.EINTR: -4, errno.EAGAIN: -11, errno.EPIPE: -32}.get(exc.errno, -5)
    if number in (93, 94):
        return 0
    if number == 172:
        return pid
    return -38


def serve(channel):
    replies = threading.Lock()

    def handle(request, pid, number, args, payload):
        try:
            result = dispatch(pid, number, args, payload)
            name = NAMES.get(number, "unknown")
            values = ",".join(map(str, args))
            os.write(2, f"linux pid={pid} req={request} {name}[{number}]({values}) -> {result}\n".encode())
            with replies:
                channel.sendall(REPLY.pack(request, result))
        except Exception:
            os._exit(1)  # Disconnect the runner instead of stranding a pending call.

    with channel.makefile("rb") as stream, concurrent.futures.ThreadPoolExecutor() as pool:
        while header := stream.read(HEADER.size):
            length, request, pid, number, *args = HEADER.unpack(header)
            payload = None
            if length != 0xFFFFFFFF:
                if length > 4024:
                    raise ValueError("oversize syscall payload")
                payload = stream.read(length)
                if len(payload) != length:
                    raise EOFError("truncated syscall payload")
            pool.submit(handle, request, pid, number, args, payload)
        os._exit(0)  # The VM has gone away, including any blocked callers.


if __name__ == "__main__":
    serve(socket.socket(fileno=0))
