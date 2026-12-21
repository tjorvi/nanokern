"""Run a group of nano guests under one optional CPU budget."""
import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import time

# Match limits::native. The runner restores full width if updates stop.
CAPACITY_SAMPLE_MS = 25
CAPACITY_SAMPLES = 2
INTERVAL = CAPACITY_SAMPLE_MS / 1000
BUILD = Path(os.environ.get("BUILD_DIR", Path(__file__).resolve().parents[1] / "build"))


class Guest:
    def __init__(self, args, **options):
        self.tag = 0
        self.ceiling = 0
        self.control, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        with child, ExitStack() as cleanup:
            cleanup.callback(self.control.close)
            fd = child.fileno()
            self.process = subprocess.Popen(
                [BUILD / "nano", *args], pass_fds=(fd,),
                env=dict(os.environ, NANO_CAPACITY_FD=str(fd)), **options,
            )
            cleanup.pop_all()

    def request(self, width=0, timeout=INTERVAL):
        """Return (current limit, owner mask, queued count). Zero queries demand."""
        if not 0 <= width <= 255:
            raise ValueError("CPU limit must fit in the request's low byte")
        self.tag = self.tag % 0xffffff + 1
        command = self.tag << 8 | width
        deadline = time.monotonic() + timeout
        self.control.settimeout(timeout)
        self.control.send(struct.pack("<I", command))
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("capacity reply")
            self.control.settimeout(left)
            reply, owners, queued = struct.unpack("<IHH", self.control.recv(8))
            if reply >> 8 != self.tag:
                continue  # A late acknowledgement for an older request.
            if width and reply != command:
                raise ValueError(f"runner rejected CPU limit {width}")
            return reply & 255, owners, queued

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.control.close()
        if self.process.poll() is None:
            self.process.kill()
        self.process.wait()


def allocate(budget, ceilings, demand):
    """Divide slots equally, redistributing the share a quiet VM cannot use."""
    if budget < len(ceilings):
        raise ValueError("the budget must allow at least one CPU per VM")
    need = [min(n, cap) for n, cap in zip(demand, ceilings, strict=True)]
    if sum(need) <= budget:
        return ceilings
    shares = [0] * len(need)
    while budget:
        for i, count in enumerate(need):
            if shares[i] < count:
                shares[i] += 1
                budget -= 1
                if not budget:
                    break
    # Sleeping guests need no slots. Let them wake at full width.
    return [width if n else cap for n, width, cap in zip(need, shares, ceilings)]


class Coordinator:
    def __init__(self, budget, verbose=False):
        self.budget = budget
        self.verbose = verbose
        self.pending = None
        self.matches = 0

    def step(self, guests):
        # A guest may finish between poll and send, or miss a packet.
        # Try again from observed state rather than assuming a change stuck.
        samples = []
        try:
            for guest in guests:
                width, owners, queued = guest.request()
                if not width:
                    self.matches = 0  # The kernel has yet to start.
                    return
                if not guest.ceiling:
                    guest.ceiling = width
                samples.append((width, owners.bit_count() + queued))
        except OSError:
            self.matches = 0
            return
        targets = allocate(self.budget, [g.ceiling for g in guests], [s[1] for s in samples])
        wanted = list(zip(guests, targets))
        self.matches = self.matches + 1 if self.pending == wanted else 1
        self.pending = wanted
        if self.matches < CAPACITY_SAMPLES:
            return
        for (guest, target), (current, _) in zip(wanted, samples):
            if current != target:
                try:
                    guest.request(target)
                except OSError:
                    continue
                if self.verbose:
                    print(f"nano {guest.process.pid}  active limit {current} -> {target}",
                          file=sys.stderr, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__,
        usage="%(prog)s [--verbose] BUDGET NANO_ARGS... ::: NANO_ARGS...",
        prog="tools/share-cpus")
    parser.add_argument("--verbose", action="store_true", help="print acknowledged changes to stderr")
    parser.add_argument("budget", type=int, help="CPU slots to share, at least one per VM")
    parser.add_argument("args", nargs=argparse.REMAINDER, help="runner arguments separated by :::")
    options = parser.parse_args()
    commands = [[]]
    for arg in options.args:
        if arg == ":::":
            commands.append([])
        else:
            commands[-1].append(arg)
    if not all(commands):
        parser.error("expected runner arguments for each VM")
    if options.budget < len(commands):
        parser.error("the budget must allow at least one CPU per VM")
    coordinator = Coordinator(options.budget, options.verbose)
    with ExitStack() as stack:
        guests = [stack.enter_context(Guest(args)) for args in commands]
        while live := [g for g in guests if g.process.poll() is None]:
            start = time.monotonic()
            coordinator.step(live)
            time.sleep(max(0, start + INTERVAL - time.monotonic()))
        for guest in guests:
            status = guest.process.returncode
            if status:
                return status if status > 0 else 128 - status
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except OSError as error:
        sys.exit(f"share-cpus: {error}")
