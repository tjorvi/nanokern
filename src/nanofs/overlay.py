"""Translate a stopped directory overlay to the OCI layer used by all exporters."""
import os
import stat
import tarfile


def directory_layer(source, output, workdir=None):
    # Runtime overlays keep whiteouts in work/work/<upper directory inode>.
    # Other overlays keep them alongside the changed files.
    upper = source
    if workdir is None and all(os.path.lexists(source / p) for p in ("upper", "work")):
        upper, workdir = source / "upper", source / "work"
    markers = None
    if workdir is not None:
        if any(p.is_symlink() or not p.is_dir() for p in (upper, workdir)):
            raise ValueError("expected real upper and work directories")
        if workdir.resolve().is_relative_to(upper.resolve()) or upper.resolve().is_relative_to(workdir.resolve()):
            raise ValueError("upper and workdir must be separate")
        markers = workdir / "work"
        if markers.is_symlink() or (not markers.is_dir() and any(workdir.iterdir())):
            raise ValueError("invalid VM overlay workdir")
        if upper.stat().st_dev != workdir.stat().st_dev:
            raise ValueError("expected the original workdir on the upper filesystem")

    def whiteout(entry, target):
        if not stat.S_ISREG(entry.lstat().st_mode) or target in ("", ".", ".."):
            raise ValueError(f"invalid whiteout: {entry}")
        return ".wh." + target

    def visit(directory):
        relative = directory.relative_to(upper)
        files = []
        deleted = set()
        if markers is not None:
            bucket = markers / f"{directory.stat().st_ino:016x}"
            if os.path.lexists(bucket):
                if bucket.is_symlink() or not bucket.is_dir():
                    raise ValueError(f"invalid marker directory: {bucket}")
                for entry in bucket.iterdir():
                    deleted.add(whiteout(entry, entry.name))
        for entry in sorted(directory.iterdir()):
            name = entry.name
            if markers is None and name.startswith((".wh.", ".ovlwh.")):
                target = name.split(".", 2)[2]
                if target == ".opq":
                    target = ".wh..opq"
                deleted.add(whiteout(entry, target))
            elif name.startswith(".wh."):
                raise ValueError(f"reserved OCI whiteout name: {entry}")
            else:
                files.append(entry)

        # A streaming consumer must see deletions before replacements.
        for name in sorted(deleted):
            archive.addfile(tarfile.TarInfo((relative / name).as_posix()))
        for entry in files:
            archive.add(entry, arcname=(relative / entry.name).as_posix(), recursive=False)
            if stat.S_ISDIR(entry.lstat().st_mode):
                visit(entry)

    with tarfile.open(output, "w") as archive:
        visit(upper)
