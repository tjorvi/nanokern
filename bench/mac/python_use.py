"""How much of a nanokern run went through its Python Linux service. Every
benchmark records it with each result: a time that includes Python says less
about the kernel. Counting costs a run about nothing (see README.md)."""
import json
import os
import runpy
import tempfile
from contextlib import contextmanager
from pathlib import Path

nanostat = runpy.run_path(str(Path(__file__).resolve().parents[2] / "src/nanostat/nanostat"))
line = nanostat["python_line"]


@contextmanager
def count(env=None):
    """Gives the environment to run nano with, and a function for afterwards."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "metrics"

        def result():
            # None if the run left no snapshot or its runner does not count.
            if not path.exists() or not (rows := path.read_text().splitlines()):
                return None
            return nanostat["python_use"](json.loads(rows[-1]))

        yield {**(os.environ if env is None else env), "NANO_METRICS": str(path)}, result
