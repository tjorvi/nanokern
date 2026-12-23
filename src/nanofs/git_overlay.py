"""Apply one stopped overlay to a Git commit without a checkout."""
import os
from pathlib import PurePosixPath
import subprocess
import tarfile


def layer_path(name):
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts or any(p.lower() == ".git" for p in path.parts):
        raise ValueError(f"unsafe layer path: {name!r}")
    return path


def commit_overlay(base, layer, branch, message):
    repo, sep, revision = base.rpartition(":")
    if not sep or not repo or not revision:
        raise ValueError("expected REPO:REV")
    # Keep the user's index, worktree, attributes and clean filters out of the
    # transformation. Only the final create-only ref update publishes a tree.
    env = {k: v for k, v in os.environ.items() if k not in (
        "GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY", "GIT_PREFIX")}
    env["GIT_INDEX_FILE"] = str(layer.parent / "index")
    env["GIT_NO_REPLACE_OBJECTS"] = "1"

    def git(*args, data=b""):
        return subprocess.run(["git", "-C", repo, "-c", "core.ignoreCase=false", *args],
                              env=env, input=data, stdout=subprocess.PIPE, check=True).stdout

    ref = "refs/heads/" + branch
    git("check-ref-format", ref)
    parent = git("rev-parse", "--verify", "--end-of-options", revision + "^{commit}").strip()
    base_files = {}
    for record in git("ls-tree", "-rz", "--full-tree", parent).split(b"\0"):
        if record:
            info, name = record.split(b"\t", 1)
            base_files[PurePosixPath(os.fsdecode(name))] = info

    removed = set()
    directories = set()
    changes = {}
    links = {}
    with tarfile.open(layer, "r:") as archive:
        for member in archive:
            path = layer_path(member.name)
            directories.update(path.parents)
            if path.name.startswith(".wh."):
                if path.name == ".wh..wh..opq":
                    removed.add(path.parent)
                else:
                    target = path.name.removeprefix(".wh.")
                    if target in ("", ".", ".."):
                        raise ValueError(f"invalid whiteout: {path}")
                    removed.add(path.parent / target)
                continue
            if member.isdir():
                directories.add(path)
                continue
            if not path.parts or path in changes or path in links:
                raise ValueError(f"invalid or duplicate layer entry: {path}")
            if member.islnk():
                links[path] = layer_path(member.linkname)
                continue
            if member.issym():
                mode, contents = b"120000", os.fsencode(member.linkname)
            elif member.isfile():
                mode = b"100755" if member.mode & 0o111 else b"100644"
                with archive.extractfile(member) as stream:
                    contents = stream.read()
            else:
                raise ValueError(f"unsupported layer entry: {path}")
            oid = git("hash-object", "-w", "--stdin", data=contents).strip()
            changes[path] = mode + b" blob " + oid

    # Whiteouts only hide lower entries, even if they follow a replacement
    # in the tar. A file replacing a directory also hides its descendants.
    replaced = changes.keys() | links.keys()
    if replaced & directories:
        raise ValueError("layer uses a file as a directory")
    hidden = removed | replaced
    result = {path: info for path, info in base_files.items()
              if path not in directories and path not in hidden and hidden.isdisjoint(path.parents)}
    result.update(changes)
    for path, target in links.items():
        if target not in result or not result[target].startswith(b"100"):
            raise ValueError(f"invalid hard link: {path} -> {target}")
        result[path] = result[target]

    records = b"".join(info + b"\t" + os.fsencode(path) + b"\0" for path, info in result.items())
    git("update-index", "-z", "--index-info", data=records)
    tree = git("write-tree").strip()
    commit = git("commit-tree", tree, "-p", parent, "-m", message).strip()
    git("update-ref", "--no-deref", ref, commit, "")
    return commit.decode("ascii")
