"""Guest integration checks for two independently managed inherited stacks."""
import ctypes
import errno
import os
import select
import socket
import struct
import subprocess
import sys

PYTHON = "/usr/bin/python3"
HERE = ("192.0.2.1", 8030)
ABSTRACT = "\0same-name"
CLIENT, ACCEPTED = 88, 89


def ip(*args):
    subprocess.run(["/bin/busybox", "ip", *args], check=True)


def namespace(side, fd):
    channel = socket.socket(fileno=int(fd))
    ip("link", "add", side, "type", "dummy")
    ip("addr", "add", HERE[0] + "/24", "dev", side)
    ip("link", "set", side, "up")
    netlink = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW)
    netlink.bind((12345, 0))
    local = socket.socket(socket.AF_UNIX)
    local.bind(ABSTRACT)
    server = socket.create_server(HERE)
    socket.send_fds(channel, [b"!"], [netlink.fileno()])
    assert channel.recv(1) == b"+"
    assert {name for _, name in socket.if_nameindex()} == {"lo", side}
    with socket.create_connection(HERE) as client, server.accept()[0] as peer:
        client.sendall(side.encode())
        assert peer.recv(16) == side.encode()
    # Passing a manager's group number is insufficient. The caller must
    # have a bound child of its own and be the actual stack launcher.
    libc = ctypes.CDLL(None, use_errno=True)
    assert libc.syscall(25, os.getpid(), 0x4e505243, 28, 0, 0, 0) == -1
    assert ctypes.get_errno() == errno.EPERM
    channel.sendall(b".")


def siblings():
    children = []
    for side in ("red", "blue"):
        parent, child = socket.socketpair()
        pid = os.fork()
        if not pid:
            child.set_inheritable(True)
            os.execv("/bin/withnetwork", ["withnetwork", "/bin/withnetns", PYTHON, __file__,
                                         "namespace", side, str(child.fileno())])
        child.close()
        children.append((pid, parent))
    for _, channel in children:
        data, fds, flags, _ = socket.recv_fds(channel, 1, 1)
        assert data == b"!" and not fds and flags & socket.MSG_CTRUNC
    # Both trees have a live socket, neither has granted the parent networking.
    try:
        socket.socket()
    except OSError as error:
        assert error.errno == errno.EAFNOSUPPORT
    else:
        raise AssertionError("network escaped the launcher's subtree")
    with socket.socket(socket.AF_UNIX) as local:
        local.bind(ABSTRACT)
    for _, channel in children:
        channel.sendall(b"+")
    for pid, channel in children:
        assert channel.recv(1) == b"."
        assert os.waitpid(pid, 0) == (pid, 0)
    print("managed sibling isolation passed")


def inherited():
    """A fork inherits the stack, never the installer's right to manage it."""
    with socket.create_server(("127.0.0.1", 0)) as server:
        failed = subprocess.run(["/bin/withnetns", PYTHON, "-c", "pass"],
                                capture_output=True, text=True)
        assert failed.returncode and "withnetns needs the stack" in failed.stderr, failed
        subprocess.run([PYTHON, "/linux/service/guest.py", PYTHON, __file__, "consumer",
                        str(server.getsockname()[1])], check=True)
        with server.accept()[0] as peer:
            assert peer.recv(1) == b"+"
    print("inherited networking without control passed")


def consumer(port):
    # Ordinary dispatchers still work here. Their proc view must not expose
    # everything listening on the launcher's stack.
    with open("/proc/net/tcp") as table:
        assert len(table.readlines()) == 1
    with socket.create_connection(("127.0.0.1", int(port))) as client:
        client.sendall(b"+")


def manager():
    """Install a policy observer using the same hooks as withnetns."""
    sys.path.insert(0, "/linux/service")
    import guest
    from net import guest_nat, guest_netlink

    attach, decide = guest_netlink.attach, guest_nat.decide
    questions = []
    read, write = os.pipe()
    os.set_inheritable(write, True)

    def observe(syscall, pid, required):
        attach(syscall, pid, required)
        # Ask about every flow, including loopback, with no translation.
        assert syscall(25, pid, 0x4e505243, 28, 1, 0, 0) == 0

    def policy(group, key):
        if len(questions) >= 2:
            if len(questions) == 2:
                # Let SO_SNDTIMEO elapse, then wait for the app to reuse
                # the same descriptor number before returning a late answer.
                assert select.select([read], [], [], 3)[0]
                assert os.read(read, 1) == b"!"
            questions.append(key)
            return decide(group, key)
        pending = guest_nat.provenance(group, key=key)
        live = guest_nat.provenance(group, fd=CLIENT)
        if not questions:
            assert pending == live
            assert not live.connection
            assert live.caller[1:] == live.creator
            assert live.caller[0].group != live.creator[0].group
            assert live.caller[0].generation > live.creator[0].generation > 0
            assert live.caller[0].inode and live.creator[0].inode
        else:
            assert live.connection == questions[0].caller
            assert live.creator == live.caller == questions[0].creator
            accepted = guest_nat.provenance(group, fd=ACCEPTED)
            assert accepted.creator == accepted.connection == live.creator
        questions.append(pending)
        decide(group, key)

    guest_netlink.attach, guest_nat.decide = observe, policy
    assert guest.run([PYTHON, __file__, "creator", str(write)], require_network=True) == 0
    assert len(questions) == 4, questions
    print("network process and exec provenance passed")


def creator(write):
    server = socket.create_server(("127.0.0.1", 0))
    with socket.socket() as client:
        os.dup2(client.fileno(), CLIENT)
    pid = os.fork()
    if not pid:
        os.execv(PYTHON, [PYTHON, __file__, "connector", str(server.getsockname()[1])])
    assert os.waitpid(pid, 0) == (pid, 0)
    with server.accept()[0] as peer:
        os.dup2(peer.fileno(), ACCEPTED)
        assert peer.recv(1) == b"!"
    # A second question lets policy inspect the TCP description after
    # the connector has exited, and compare it to the accepting image.
    with socket.socket(type=socket.SOCK_DGRAM) as udp:
        udp.sendto(b"?", server.getsockname())
    with socket.socket(type=socket.SOCK_DGRAM) as receiver:
        receiver.bind(("127.0.0.1", 0))
        with socket.socket(type=socket.SOCK_DGRAM) as old:
            fd = old.fileno()
            old.setsockopt(socket.SOL_SOCKET, socket.SO_SNDTIMEO, struct.pack("ll", 0, 20000))
            try:
                old.sendto(b"old", receiver.getsockname())
            except BlockingIOError as error:
                assert error.errno == errno.EAGAIN
            else:
                raise AssertionError("policy ignored SO_SNDTIMEO")
        with socket.socket(type=socket.SOCK_DGRAM) as new:
            assert new.fileno() == fd
            os.write(int(write), b"!")
            new.sendto(b"new", receiver.getsockname())
            assert receiver.recv(8) == b"new"


def connector(port):
    with socket.socket(fileno=CLIENT) as client:
        client.connect(("127.0.0.1", int(port)))
        client.sendall(b"!")


if __name__ == "__main__":
    modes = {"siblings": siblings, "namespace": namespace, "creator": creator,
             "manager": manager, "connector": connector, "inherited": inherited, "consumer": consumer}
    modes[sys.argv[1]](*sys.argv[2:])
