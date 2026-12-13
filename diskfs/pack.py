"""Copy host files and directories into a DiskFS image, creating it if needed.

Each SOURCE:TARGET copies a host file, symlink or directory tree to an
absolute guest path, keeping permission bits and creating missing parent
directories. --size grows the image's capacity to at least that many bytes.
"""
import argparse
import os
from pathlib import Path
import stat
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "linux" / "service"))
from fs.diskfs import DiskFS  # noqa: E402

O_WRONLY, O_CREAT, O_TRUNC = 0o1, 0o100, 0o1000
EEXIST = 17


def size(text):
    scale = {"K": 1 << 10, "M": 1 << 20, "G": 1 << 30}.get(text[-1:].upper(), 1)
    return int(text[:-1] if scale > 1 else text) * scale


def check(result, what):
    if isinstance(result, int) and result < 0:
        raise OSError(-result, os.strerror(-result), what)
    return result


def directories(fs, parts):
    for i in range(1, len(parts) + 1):
        result = fs.mkdir(parts[:i], 0o755)
        if result != -EEXIST:
            check(result, "/" + "/".join(parts[:i]))


def copy(fs, source, parts):
    name = "/" + "/".join(parts)
    info = os.lstat(source)
    if stat.S_ISLNK(info.st_mode):
        check(fs.symlink(os.readlink(source), parts), name)
    elif stat.S_ISDIR(info.st_mode):
        directories(fs, parts)
        for child in sorted(os.listdir(source)):
            copy(fs, os.path.join(source, child), parts + [child])
    elif stat.S_ISREG(info.st_mode):
        handle, _ = check(fs.open(parts, O_WRONLY | O_CREAT | O_TRUNC, info.st_mode & 0o7777, False), name)
        try:
            data = Path(source).read_bytes()
            if check(handle.write(data, 0), name) != len(data):
                raise OSError(f"short write to {name}")
            check(fs.chmod(parts, info.st_mode & 0o7777), name)
        finally:
            handle.close()
    else:
        raise ValueError(f"{source}: only files, directories and symlinks are copied")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("image", type=Path)
    parser.add_argument("--size", type=size, help="minimum capacity, such as 256M")
    parser.add_argument("copies", nargs="*", metavar="SOURCE:TARGET")
    args = parser.parse_args()
    fs = DiskFS(args.image)
    try:
        for spec in args.copies:
            source, _, target = spec.rpartition(":")
            if not source or not target.startswith("/"):
                parser.error(f"expected SOURCE:/absolute/target, not {spec}")
            parts = [p for p in target.split("/") if p]
            directories(fs, parts[:-1])
            copy(fs, source, parts)
        fs.sync()
    finally:
        fs.close()
    if args.size and args.image.stat().st_size < args.size:
        os.truncate(args.image, args.size)


if __name__ == "__main__":
    main()
