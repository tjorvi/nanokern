#!/usr/bin/env python3
"""Unit tests for linux_image (OCI & Docker layouts) and linux_fs (composable mounts & overlays)."""
import gzip
import hashlib
import io
import json
import os
import stat
import sys
import tarfile
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "host"))

import linux_fs
import linux_image

try:
    from compression import zstd as _zstd
except ImportError:
    _zstd = None


def make_tar_bytes(entries, compress=None):
    """Creates a tar archive in memory from (name, kind, payload, mode) tuples."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name, kind, payload, mode in entries:
            info = tarfile.TarInfo(name=name)
            info.mode = mode
            if kind == "dir":
                info.type = tarfile.DIRTYPE
                tar.addfile(info)
            elif kind == "file":
                info.type = tarfile.REGTYPE
                info.size = len(payload)
                tar.addfile(info, io.BytesIO(payload))
            elif kind == "sym":
                info.type = tarfile.SYMTYPE
                info.linkname = payload
                tar.addfile(info)
            elif kind == "lnk":
                info.type = tarfile.LNKTYPE
                info.linkname = payload
                tar.addfile(info)
    raw = buf.getvalue()
    if compress == "gzip":
        return gzip.compress(raw)
    if compress == "zstd":
        assert _zstd is not None
        return _zstd.compress(raw)
    return raw


def write_oci_layout(root, layer_blobs):
    os.makedirs(os.path.join(root, "blobs", "sha256"), exist_ok=True)
    with open(os.path.join(root, "oci-layout"), "w") as f:
        json.dump({"imageLayoutVersion": "1.0.0"}, f)

    def put_blob(data):
        digest = hashlib.sha256(data).hexdigest()
        with open(os.path.join(root, "blobs", "sha256", digest), "wb") as f:
            f.write(data)
        return f"sha256:{digest}", len(data)

    layers = []
    for blob in layer_blobs:
        d, sz = put_blob(blob)
        layers.append({"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": d, "size": sz})
    manifest = {"schemaVersion": 2, "layers": layers}
    md, msz = put_blob(json.dumps(manifest).encode())
    index = {
        "schemaVersion": 2,
        "manifests": [{
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": md,
            "size": msz,
            "platform": {"os": "linux", "architecture": "arm64"},
        }],
    }
    with open(os.path.join(root, "index.json"), "w") as f:
        json.dump(index, f)


def write_docker_layout(root, layer_blobs):
    os.makedirs(root, exist_ok=True)
    names = []
    for i, blob in enumerate(layer_blobs):
        rel = f"layer{i}/layer.tar"
        os.makedirs(os.path.join(root, f"layer{i}"), exist_ok=True)
        with open(os.path.join(root, rel), "wb") as f:
            f.write(blob)
        names.append(rel)
    with open(os.path.join(root, "manifest.json"), "w") as f:
        json.dump([{"Config": "cfg.json", "Layers": names}], f)


def read_all(table, parts):
    res = table.open(parts, linux_fs.O_RDONLY, 0, False)
    assert not isinstance(res, int), f"open failed: {res}"
    handle, is_dir = res
    assert not is_dir
    if isinstance(handle, int):
        try:
            chunks = []
            while chunk := os.read(handle, 4096):
                chunks.append(chunk)
            return b"".join(chunks)
        finally:
            os.close(handle)
    return handle.read(1 << 20)


def write_all(table, parts, data, flags=linux_fs.O_WRONLY | linux_fs.O_CREAT | linux_fs.O_TRUNC):
    res = table.open(parts, flags, 0o644, False)
    if isinstance(res, int):
        return res
    fd, is_dir = res
    assert not is_dir and isinstance(fd, int)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    return 0


def test_oci_layers_and_overlay():
    layer0 = make_tar_bytes([
        ("etc", "dir", b"", 0o755),
        ("etc/keep.txt", "file", b"lower-keep\n", 0o644),
        ("etc/gone.txt", "file", b"will-delete\n", 0o644),
        ("etc/hard.txt", "lnk", "etc/keep.txt", 0o644),
        ("etc/link.txt", "sym", "keep.txt", 0o777),
        ("var", "dir", b"", 0o755),
        ("var/old.txt", "file", b"old-var\n", 0o644),
        ("bin", "dir", b"", 0o755),
        ("bin/prog", "file", b"#!/bin/sh\necho hi\n", 0o755),
    ], compress="gzip")
    layer1 = make_tar_bytes([
        ("etc/.wh.gone.txt", "file", b"", 0o600),
        ("var/.wh..wh..opq", "file", b"", 0o600),
        ("var/new.txt", "file", b"new-var\n", 0o644),
    ], compress="zstd" if _zstd else None)

    with tempfile.TemporaryDirectory() as tmp:
        oci_dir = os.path.join(tmp, "oci")
        ovl_dir = os.path.join(tmp, "ovl")
        write_oci_layout(oci_dir, [layer0, layer1])

        # Pure read-only image mount (no overlay)
        ro_table = linux_fs.MountTable()
        ro_table.mount("/", linux_fs.ImageFS(oci_dir))
        try:
            assert ro_table.lstat(["etc", "gone.txt"]) is None
            assert ro_table.lstat(["var", "old.txt"]) is None
            assert read_all(ro_table, ["var", "new.txt"]) == b"new-var\n"
            assert write_all(ro_table, ["etc", "x"], b"nope") == -linux_fs.EROFS
            assert ro_table.mkdir(["newdir"], 0o755) == -linux_fs.EROFS
            assert ro_table.unlink(["var", "new.txt"], False) == -linux_fs.EROFS
        finally:
            ro_table.close()

        # Image + writable overlay
        table = linux_fs.MountTable()
        table.mount("/", linux_fs.ImageFS(oci_dir))
        table.overlay("/", ovl_dir, read_only=False)
        try:
            assert table.lstat(["etc", "gone.txt"]) is None
            assert table.lstat(["var", "old.txt"]) is None
            assert read_all(table, ["var", "new.txt"]) == b"new-var\n"
            assert table.readlink(["etc", "link.txt"]) == "keep.txt"

            # Hardlink shares same inode
            st_keep = table.lstat(["etc", "keep.txt"])
            st_hard = table.lstat(["etc", "hard.txt"])
            assert st_keep.st_ino == st_hard.st_ino
            assert st_keep.st_nlink == 2

            # Executable check
            assert table.read_program(["bin", "prog"], 1024) == b"#!/bin/sh\necho hi\n"
            assert table.read_program(["etc", "keep.txt"], 1024) == -linux_fs.EACCES

            # Copy-up on append
            assert write_all(table, ["etc", "keep.txt"], b"upper-append\n",
                             linux_fs.O_WRONLY | linux_fs.O_APPEND) == 0
            assert read_all(table, ["etc", "keep.txt"]) == b"lower-keep\nupper-append\n"

            # Delete image file -> whiteout created & hidden in listing
            assert table.unlink(["var", "new.txt"], False) == 0
            assert table.lstat(["var", "new.txt"]) is None
            assert os.path.exists(os.path.join(ovl_dir, "var", ".wh.new.txt"))
            names = [n for _, _, n in table.listing(["var"])]
            assert b"new.txt" not in names
            assert not any(n.startswith(b".wh.") for n in names)

            # Remove image dir and recreate -> opaque dir hides lower entries
            assert table.unlink(["var"], True) == 0
            assert table.lstat(["var"]) is None
            assert table.mkdir(["var"], 0o755) == 0
            assert table.lstat(["var", "new.txt"]) is None
            assert os.path.exists(os.path.join(ovl_dir, "var", ".wh..wh..opq"))

            # Rename image directory
            assert table.rename(["bin"], ["bin2"]) == 0
            assert table.lstat(["bin"]) is None
            assert read_all(table, ["bin2", "prog"]) == b"#!/bin/sh\necho hi\n"
        finally:
            table.close()


def test_stacked_overlays_submounts_and_image_overlay():
    base_layer = make_tar_bytes([
        ("etc", "dir", b"", 0o755),
        ("etc/a.txt", "file", b"base-a\n", 0o644),
        ("etc/b.txt", "file", b"base-b\n", 0o644),
        ("var", "dir", b"", 0o755),
        ("var/state.txt", "file", b"v0\n", 0o644),
    ])
    ext_layer = make_tar_bytes([
        ("usr", "dir", b"", 0o755),
        ("usr/tool.txt", "file", b"from-ext-image\n", 0o644),
        ("etc", "dir", b"", 0o755),
        ("etc/b.txt", "file", b"ext-b\n", 0o644),
    ])

    with tempfile.TemporaryDirectory() as tmp:
        base_img = os.path.join(tmp, "base-oci")
        ext_img = os.path.join(tmp, "ext-oci")
        ovl_root_1 = os.path.join(tmp, "ovl-root-1")
        ovl_root_2 = os.path.join(tmp, "ovl-root-2")
        ovl_var_1 = os.path.join(tmp, "ovl-var-1")
        ovl_var_2 = os.path.join(tmp, "ovl-var-2")
        host_work = os.path.join(tmp, "host-work")
        os.makedirs(host_work)
        with open(os.path.join(host_work, "code.txt"), "wb") as f:
            f.write(b"host-code\n")

        write_oci_layout(base_img, [base_layer])
        write_oci_layout(ext_img, [ext_layer])

        # Run 1: base image + ext image overlay + root overlay + /var overlay + ro host mount at /work
        t1 = linux_fs.MountTable()
        t1.mount("/", linux_fs.ImageFS(base_img))
        t1.overlay_image("/", ext_img)
        t1.overlay("/", ovl_root_1, read_only=False)
        t1.overlay("/var", ovl_var_1, read_only=False)
        t1.mount("/work", linux_fs.HostFS(host_work, read_only=True))
        try:
            # ext image layered over base image without replacing base files
            assert read_all(t1, ["etc", "a.txt"]) == b"base-a\n"
            assert read_all(t1, ["etc", "b.txt"]) == b"ext-b\n"
            assert read_all(t1, ["usr", "tool.txt"]) == b"from-ext-image\n"

            # Mutate root overlay and /var overlay
            assert write_all(t1, ["etc", "a.txt"], b"run1-a\n") == 0
            assert t1.unlink(["etc", "b.txt"], False) == 0
            assert write_all(t1, ["var", "state.txt"], b"v1\n") == 0
            assert os.path.isfile(os.path.join(ovl_var_1, "state.txt"))

            # /work is synthetic mountpoint in / listing, readable, and read-only
            root_names = [n for _, _, n in t1.listing([])]
            assert b"work" in root_names
            assert read_all(t1, ["work", "code.txt"]) == b"host-code\n"
            assert write_all(t1, ["work", "new.txt"], b"nope") == -linux_fs.EROFS

            # Cross-mount rename returns EXDEV
            assert t1.rename(["etc", "a.txt"], ["var", "a.txt"]) == -linux_fs.EXDEV
        finally:
            t1.close()

        # Run 2: freeze ovl-root-1 and ovl-var-1 as ro, stack ovl-root-2 and ovl-var-2 on top
        t2 = linux_fs.MountTable()
        t2.mount("/", linux_fs.ImageFS(base_img))
        t2.overlay_image("/", ext_img)
        t2.overlay("/", ovl_root_1, read_only=True)
        t2.overlay("/", ovl_root_2, read_only=False)
        t2.overlay("/var", ovl_var_1, read_only=True)
        t2.overlay("/var", ovl_var_2, read_only=False)
        try:
            # Sees frozen run 1 state (including whiteout of etc/b.txt)
            assert read_all(t2, ["etc", "a.txt"]) == b"run1-a\n"
            assert t2.lstat(["etc", "b.txt"]) is None
            assert read_all(t2, ["var", "state.txt"]) == b"v1\n"

            # Writing in run 2 modifies ovl-*-2 and leaves frozen ovl-*-1 untouched
            assert write_all(t2, ["var", "state.txt"], b"v2\n") == 0
            assert write_all(t2, ["etc", "a.txt"], b"run2-a\n") == 0
            assert read_all(t2, ["var", "state.txt"]) == b"v2\n"
            assert read_all(t2, ["etc", "a.txt"]) == b"run2-a\n"
            with open(os.path.join(ovl_var_1, "state.txt"), "rb") as f:
                assert f.read() == b"v1\n"
            with open(os.path.join(ovl_root_1, "etc", "a.txt"), "rb") as f:
                assert f.read() == b"run1-a\n"
        finally:
            t2.close()

        # Read-only overlay without writable layer above rejects writes
        t3 = linux_fs.MountTable()
        t3.mount("/", linux_fs.ImageFS(base_img))
        t3.overlay("/", ovl_root_1, read_only=True)
        try:
            assert read_all(t3, ["etc", "a.txt"]) == b"run1-a\n"
            assert write_all(t3, ["etc", "a.txt"], b"fail") == -linux_fs.EROFS
        finally:
            t3.close()


def test_classic_docker_layout_and_tar():
    layer = make_tar_bytes([
        ("hello.txt", "file", b"from-docker\n", 0o644),
    ])
    with tempfile.TemporaryDirectory() as tmp:
        dkr_dir = os.path.join(tmp, "docker-dir")
        write_docker_layout(dkr_dir, [layer])
        img = linux_image.Image(dkr_dir)
        try:
            node = img.lookup(["hello.txt"])
            assert node is not None
            assert img.read(node, 0, 100) == b"from-docker\n"
        finally:
            img.close()

        dkr_tar = os.path.join(tmp, "docker.tar")
        with tarfile.open(dkr_tar, "w") as tar:
            tar.add(dkr_dir, arcname=".")
        img2 = linux_image.Image(dkr_tar)
        try:
            node = img2.lookup(["hello.txt"])
            assert node is not None
            assert img2.read(node, 0, 100) == b"from-docker\n"
        finally:
            img2.close()


def test_tmpfs():
    import linux_tmpfs

    table = linux_fs.MountTable()
    table.apply_spec({"op": "tmpfs", "source": "size=64K", "target": "/tmp", "ro": False})
    try:
        # Basic create, write, read, lseek, sparse holes
        h, is_dir = table.open(["tmp", "a.txt"], linux_fs.O_RDWR | linux_fs.O_CREAT | linux_fs.O_TRUNC, 0o644, False)
        assert not is_dir and isinstance(h, linux_tmpfs.TmpFile)
        assert h.write(b"hello") == 5
        assert h.lseek(0, 0) == 0
        assert h.read(10) == b"hello"
        # Sparse write at offset 20000 (page 1; page 0 already allocated)
        assert h.write(b"world", offset=20000) == 5
        assert h.stat().st_size == 20005
        assert h.read(5, offset=20000) == b"world"
        assert h.read(10, offset=100) == bytes(10)

        # Hardlink & unlink while open (open-unlinked file keeps working)
        assert table.link(["tmp", "a.txt"], ["tmp", "a-link.txt"]) == 0
        assert table.lstat(["tmp", "a.txt"]).st_nlink == 2
        assert table.unlink(["tmp", "a.txt"], False) == 0
        assert table.lstat(["tmp", "a.txt"]) is None
        assert table.lstat(["tmp", "a-link.txt"]).st_nlink == 1
        assert table.unlink(["tmp", "a-link.txt"], False) == 0
        assert h.stat().st_nlink == 0
        assert h.read(5, offset=0) == b"hello"
        assert h.chmod(0o755) == 0
        assert (h.stat().st_mode & 0o777) == 0o755
        assert h.chown(1000, 1001) == 0
        assert (h.stat().guest_uid, h.stat().guest_gid) == (1000, 1001)
        h.close()  # Frees its 2 pages back to the 4-page (64 KiB) budget

        # statfs reports TMPFS_MAGIC and full 4 pages free again
        vfs = table.statfs(["tmp"])
        assert vfs.f_type == linux_tmpfs.TMPFS_MAGIC
        assert vfs.f_frsize == linux_tmpfs.PAGE
        assert vfs.f_blocks == 4 and vfs.f_bfree == 4

        # Size cap enforcement (-ENOSPC) and page reclamation on truncate
        h2, _ = table.open(["tmp", "big"], linux_fs.O_RDWR | linux_fs.O_CREAT, 0o600, False)
        assert h2.write(b"x" * (4 * linux_tmpfs.PAGE)) == 4 * linux_tmpfs.PAGE
        assert table.statfs(["tmp"]).f_bfree == 0
        assert h2.write(b"y") == -linux_tmpfs.ENOSPC
        assert h2.truncate(linux_tmpfs.PAGE) == 0
        assert table.statfs(["tmp"]).f_bfree == 3
        h2.close()

        # Case-sensitive filenames, directories, symlinks, rename
        assert table.mkdir(["tmp", "Dir"], 0o755) == 0
        assert table.mkdir(["tmp", "dir"], 0o755) == 0
        assert table.symlink("../target", ["tmp", "Dir", "link"]) == 0
        assert table.readlink(["tmp", "Dir", "link"]) == "../target"
        assert table.rename(["tmp", "Dir", "link"], ["tmp", "dir", "moved"]) == 0
        assert table.readlink(["tmp", "dir", "moved"]) == "../target"
        assert table.unlink(["tmp", "dir"], True) == -linux_fs.ENOTEMPTY
        assert table.unlink(["tmp", "dir", "moved"], False) == 0
        assert table.unlink(["tmp", "dir"], True) == 0

        # Read-only tmpfs rejects writes
        table.apply_spec({"op": "tmpfs", "source": "size=32K", "target": "/ro", "ro": True})
        assert table.open(["ro", "x"], linux_fs.O_WRONLY | linux_fs.O_CREAT, 0o644, False) == -linux_fs.EROFS
        assert table.mkdir(["ro", "sub"], 0o755) == -linux_fs.EROFS
    finally:
        table.close()


if __name__ == "__main__":
    test_oci_layers_and_overlay()
    test_stacked_overlays_submounts_and_image_overlay()
    test_classic_docker_layout_and_tar()
    test_tmpfs()
    print("overlay unit tests passed")
