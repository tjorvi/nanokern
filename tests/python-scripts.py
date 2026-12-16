# Programs that are scripts, which name their interpreter in a first line.
import ctypes
import errno
import os
import subprocess
import sys

PYTHON = os.path.realpath(sys.executable)
libc = ctypes.CDLL(None, use_errno=True)


def script(name, text, mode=0o755):
    path = f"/tmp/{name}"
    with open(path, "wb") as stream:
        stream.write(text.encode())
    os.chmod(path, mode)
    return path


def output(*args, **more):
    return subprocess.run(args, stdout=subprocess.PIPE, check=True, **more).stdout.decode()


def fails(code, path):
    try:
        subprocess.run([path])
    except OSError as error:
        assert error.errno == code, error
    else:
        raise AssertionError(f"{path} ran")


SHOW = "import sys, os\nprint(sys.orig_argv[1:], open('/proc/self/comm').read().strip())\n"
show = script("show", f"#!{PYTHON}\n{SHOW}")
assert output(show, "a", "b c") == f"['{show}', 'a', 'b c'] show\n", output(show, "a", "b c")
# What follows the interpreter is one argument, however many words.
option = script("option", f"#! \t{PYTHON}   -W ignore::UserWarning \n{SHOW}")
assert output(option, "x") == f"['-W ignore::UserWarning', '{option}', 'x'] option\n", output(option, "x")
# A script may run another, up to a point.
nested = script("nested", f"#!{show} -E\nnothing here\n")
assert output(nested, "x") == f"['{show}', '-E', '{nested}', 'x'] nested\n", output(nested, "x")
for depth in range(6):
    nested = script(f"deep{depth}", f"#!{nested}\n")
fails(errno.ELOOP, nested)
assert output("show", "r", executable="./show", cwd="/tmp") == "['./show', 'r'] show\n"
assert output(script("exe", f"#!{PYTHON}\nimport os\nprint(os.readlink('/proc/self/exe'))\n")) == PYTHON + "\n"
# From a descriptor, its name stands for the path.
fd = os.open(show, os.O_RDONLY)
os.set_inheritable(fd, True)
reader, writer = os.pipe()
pid = os.fork()
if pid == 0:
    os.dup2(writer, 1)
    argv = (ctypes.c_char_p * 3)(b"show", b"arg", None)
    env = (ctypes.c_char_p * 1)(None)
    libc.syscall(281, fd, b"", argv, env, 0x1000)
    os._exit(ctypes.get_errno())
os.close(writer)
assert os.waitpid(pid, 0) == (pid, 0)
told = os.read(reader, 200).decode()
assert told.startswith(f"['/dev/fd/{fd}', 'arg']"), told

fails(errno.ENOENT, script("missing", "#!/no/such/program\n"))
fails(errno.EACCES, script("plain", f"#!{PYTHON}\n", 0o644))
fails(errno.EACCES, script("badly", f"#!{script('not', 'x', 0o644)}\n"))
fails(errno.EACCES, script("folder", "#!/tmp\n"))
fails(errno.ENOEXEC, script("empty", "#!   \n"))
fails(errno.ENOEXEC, script("text", "hello there, this is no program\n"))
print("script checks passed")
