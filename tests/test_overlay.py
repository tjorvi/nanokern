#!/usr/bin/env python3
"""Unit tests for linux_image (OCI & Docker layouts) and linux_overlay."""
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

import linux_image
import linux_overlay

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
        ovl = linux_overlay.Overlay(oci_dir, ovl_dir)
        try:
            # Layer whiteout & opaque dir from OCI image
            assert ovl.lookup(["etc", "gone.txt"]) is None
            assert ovl.lookup(["var", "old.txt"]) is None
            assert ovl.lookup(["var", "new.txt"])[0] == "image"
            assert ovl.readlink(["etc", "link.txt"]) == "keep.txt"

            # Hardlink shares same ImageNode & inode
            keep_node = ovl.lookup(["etc", "keep.txt"])[1]
            hard_node = ovl.lookup(["etc", "hard.txt"])[1]
            assert keep_node is hard_node
            assert keep_node.nlink == 2
            assert ovl.image.read(keep_node, 0, 100) == b"lower-keep\n"

            # Executable check
            assert ovl.read_program(["bin", "prog"], 1024) == b"#!/bin/sh\necho hi\n"
            assert ovl.read_program(["etc", "keep.txt"], 1024) == -linux_overlay.EACCES

            # Copy-up on write
            upath = ovl.copy_up(["etc", "keep.txt"], for_write=True)
            assert os.path.isfile(upath)
            with open(upath, "ab") as f:
                f.write(b"upper-append\n")
            assert ovl.lookup(["etc", "keep.txt"])[0] == "upper"

            # Delete image file -> whiteout created & hidden in listing
            assert ovl.unlink(["var", "new.txt"], False) == 0
            assert ovl.lookup(["var", "new.txt"]) is None
            assert os.path.exists(os.path.join(ovl_dir, "var", ".wh.new.txt"))
            names = [n for _, _, n in ovl.listing(["var"])]
            assert b"new.txt" not in names
            assert not any(n.startswith(b".wh.") for n in names)

            # Remove image dir and recreate -> opaque dir hides lower entries
            assert ovl.unlink(["var"], True) == 0
            assert ovl.lookup(["var"]) is None
            assert ovl.mkdir(["var"], 0o755) == 0
            assert ovl.lookup(["var", "new.txt"]) is None
            assert os.path.exists(os.path.join(ovl_dir, "var", ".wh..wh..opq"))

            # Rename image directory
            assert ovl.rename(["bin"], ["bin2"]) == 0
            assert ovl.lookup(["bin"]) is None
            assert ovl.lookup(["bin2", "prog"])[0] == "upper"
        finally:
            ovl.close()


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

        # Pack the classic Docker layout into a single .tar archive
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


if __name__ == "__main__":
    test_oci_layers_and_overlay()
    test_classic_docker_layout_and_tar()
    print("overlay unit tests passed")
