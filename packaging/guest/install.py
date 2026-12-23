"""Run inside a disposable pull VM. Only /output persists."""
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import shutil
import sys
import tarfile
import tempfile
import urllib.error
import urllib.request

from service.limits import INSTALL_ERROR_BYTES


def download(url, archive):
    # Only fixed failure codes cross the mount. Never echo an upstream body.
    try:
        with urllib.request.urlopen(url) as response:
            shutil.copyfileobj(response, archive)
            if response.length:
                return "interrupted"
    except urllib.error.HTTPError as error:
        with error:
            if error.code == 502:
                body = error.read(INSTALL_ERROR_BYTES)
                if body.startswith(b"nano gateway: "):
                    return "gateway"
                try:
                    detail = json.loads(body)
                except (ValueError, RecursionError):
                    detail = None
                if isinstance(detail, dict) and detail.get("reason_code") == "upstream_transport_failed":
                    return "transport"
            print(f"registry.npmjs.org returned HTTP {error.code}", file=sys.stderr)
            if error.code in (500, 502, 503, 504):
                return str(error.code)
            raise SystemExit(1)
    except (urllib.error.URLError, ConnectionError, TimeoutError, http.client.IncompleteRead):
        return "interrupted"


def install(package, version, integrity, files):
    name = package.split("/")[-1]
    url = f"https://registry.npmjs.org/{package}/-/{name}-{version}.tgz"
    print(f"Downloading {package}@{version} from registry.npmjs.org in the guest", flush=True)
    with tempfile.TemporaryFile() as archive:
        failure = download(url, archive)
        if failure:
            Path("/output/.retry-" + failure).touch()
            raise SystemExit(1)
        archive.seek(0)
        if hashlib.file_digest(archive, "sha512").digest() != base64.b64decode(integrity):
            raise ValueError(f"Integrity check failed for {package}")
        print(f"Installing verified {package}@{version} in the guest", flush=True)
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
