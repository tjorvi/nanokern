"""Run inside a disposable pull VM. Only /output persists."""
import base64
import hashlib
import os
from pathlib import Path
import shutil
import sys
import tarfile
import tempfile
import urllib.request


def install(package, version, integrity, files):
    name = package.split("/")[-1]
    url = f"https://registry.npmjs.org/{package}/-/{name}-{version}.tgz"
    print(f"Installing {package}@{version} in the guest", flush=True)
    with tempfile.TemporaryFile() as archive:
        with urllib.request.urlopen(url) as response:
            shutil.copyfileobj(response, archive)
        archive.seek(0)
        if hashlib.file_digest(archive, "sha512").digest() != base64.b64decode(integrity):
            raise ValueError(f"Integrity check failed for {package}")
        archive.seek(0)
        with tarfile.open(fileobj=archive, mode="r|gz") as tar:
            for member in tar:
                if member.name not in files:
                    continue
                target = Path(files.pop(member.name))
                if not member.isfile():
                    raise ValueError(member.name)
                with tar.extractfile(member) as source, target.open("xb") as out:
                    shutil.copyfileobj(source, out)
                target.chmod(0o755)
        if files:
            raise ValueError(f"Missing executables in {package}")


os.umask(0o022)
if sys.argv[1] == "claude":
    install("@anthropic-ai/claude-code-linux-arm64", "2.1.353",
            "iMeS4NTdjNypoqMUR+m/trI72QFVaFtNxKO6WsOHksDU3K+YLNBc759A3dxiz5qfIAxsplElfzlqMQc+GU7qnQ==",
            {"package/claude": "/output/claude"})
elif sys.argv[1] == "codex":
    install("@openai/codex", "0.153.4-linux-arm64",
            "QKdjYLYV4hXIuUQDP3P6F4NXuWFoKo9WUoV4nAREIx55kiUyi8UsYdsVobkeXir5n/maEQgYMCKLHVma4rNPiw==",
            {f"package/vendor/aarch64-unknown-linux-musl/bin/{name}": f"/output/{name}"
             for name in ("codex", "codex-code-mode-host")})
else:
    raise SystemExit("unknown profile")
