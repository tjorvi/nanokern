"""Offline NanoFS tools. All outputs must be new paths."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile

import pack

ROOT = Path(__file__).resolve().parents[2]
OCI = "application/vnd.oci.image."


def make_layer(source, path, start, end):
    """Use an ordinary uncompressed tar as the interchange format."""
    if source.is_dir() or source.suffix == ".tar":
        if start or end is not None:
            raise ValueError("checkpoint selection requires NanoFS")
        if source.is_dir():
            with tarfile.open(path, "w") as archive:
                for child in sorted(source.iterdir()):
                    archive.add(child, arcname=child.name)
        else:
            with tarfile.open(source, "r:"):
                shutil.copyfile(source, path)
        return
    tool = ROOT / "build/nanofs-tool"
    coord = ROOT / "src/nanofs/coord"
    if not tool.exists() or tool.stat().st_mtime < (coord / "tool.rs").stat().st_mtime:
        subprocess.run([coord / "build"], check=True)
    until = [] if end is None else ["--to", str(end)]
    subprocess.run([tool, "layer", source.resolve(), str(start), *until, path], check=True)


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def write_oci(layer, dest, base):
    blobs = dest / "blobs/sha256"
    blobs.mkdir(parents=True)

    def store(path, media):
        key = digest(path)
        path.replace(blobs / key)
        return {"mediaType": OCI + media, "digest": "sha256:" + key,
                "size": (blobs / key).stat().st_size}

    def store_json(obj, media):
        tmp = dest / "metadata"
        tmp.write_text(json.dumps(obj, sort_keys=True))
        return store(tmp, media + ".v1+json")

    def read_base(desc):
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", desc["digest"]):
            raise ValueError("expected a SHA-256 OCI blob")
        key = desc["digest"].split(":")[1]
        path = base / "blobs/sha256" / key
        if path.stat().st_size != desc["size"] or digest(path) != key:
            raise ValueError(f"corrupt base blob {key}")
        return path

    if base:
        entries = json.loads((base / "index.json").read_bytes())["manifests"]
        if len(entries) != 1:
            raise ValueError("expected a single-image OCI layout")
        manifest = json.loads(read_base(entries[0]).read_bytes())
        config = json.loads(read_base(manifest["config"]).read_bytes())
        if len(config["rootfs"]["diff_ids"]) != len(manifest["layers"]):
            raise ValueError("base layer count does not match its config")
        for desc in manifest["layers"]:
            shutil.copy(read_base(desc), blobs)
    else:
        manifest = {"schemaVersion": 2, "mediaType": OCI + "manifest.v1+json", "layers": []}
        config = {"architecture": "arm64", "os": "linux", "config": {},
                  "rootfs": {"type": "layers", "diff_ids": []}}

    desc = store(layer, "layer.v1.tar")
    manifest["layers"].append(desc)
    config["rootfs"]["diff_ids"].append(desc["digest"])
    if "history" in config:
        config["history"].append({"created_by": "nanofs"})
    manifest["config"] = store_json(config, "config")
    entry = store_json(manifest, "manifest")
    entry["annotations"] = {"org.opencontainers.image.ref.name": "latest"}
    (dest / "index.json").write_text(json.dumps({"schemaVersion": 2, "manifests": [entry]}))
    (dest / "oci-layout").write_text(json.dumps({"imageLayoutVersion": "1.0.0"}))


def main():
    cli = argparse.ArgumentParser(prog="nanofs", description=__doc__)
    commands = cli.add_subparsers(required=True, dest="command")
    for name, help_text in [
        ("pack", "directory to sparse NanoFS"),
        ("extract", "NanoFS to directory"),
        ("oci", "NanoFS, directory or .tar to OCI layout"),
        ("overlay", "append NanoFS, directory or .tar to a single-image OCI layout"),
    ]:
        sub = commands.add_parser(name, help=help_text)
        if name == "overlay":
            sub.add_argument("base", type=Path)
        sub.add_argument("source", type=Path)
        sub.add_argument("output", type=Path)
        if name != "pack":
            sub.add_argument("--from", dest="start", type=int, default=0, metavar="ID",
                             help="only changes since this checkpoint, including whiteouts")
            sub.add_argument("--to", type=int, metavar="ID", help="end at a CoW checkpoint")
    args = cli.parse_args()
    src, out = args.source, args.output
    if os.path.lexists(out):
        cli.error("output already exists")
    if src.is_dir() and out.resolve().is_relative_to(src.resolve()):
        cli.error("output cannot be inside the source directory")
    if args.command == "overlay" and out.resolve().is_relative_to(args.base.resolve()):
        cli.error("output cannot be inside the base layout")
    if args.command == "extract" and not src.is_file():
        cli.error("expected an image file")
    try:
        with tempfile.TemporaryDirectory(dir=out.parent.resolve()) as tmp:
            dest = Path(tmp) / "result"
            if args.command == "pack":
                if not src.is_dir():
                    cli.error("expected a directory")
                img = pack.Image(dest, create_size=pack.DEFAULT_SIZE_GB << 30)
                try:
                    img.add_host_path(src.resolve(), "/")
                finally:
                    img.close()
            else:
                layer = Path(tmp) / "layer.tar"
                make_layer(src, layer, args.start, args.to)
                if args.command == "extract":
                    dest.mkdir()
                    subprocess.run(["tar", "--no-same-owner", "-xf", layer, "-C", dest], check=True)
                else:
                    write_oci(layer, dest, getattr(args, "base", None))
            dest.rename(out)
    except (OSError, ValueError, KeyError, TypeError, tarfile.TarError, subprocess.CalledProcessError) as e:
        cli.error(str(e))


if __name__ == "__main__":
    main()
