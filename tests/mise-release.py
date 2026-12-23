"""Exercise mise's GitHub backend before the actual release exists."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import tomllib

dist = Path("build/dist").resolve()
config = dist / "nanokern.mise.toml"
version = tomllib.loads(config.read_text())["tools"]["http:nanokern"]["version"]
archive = dist / f"nanokern-{version}-darwin-arm64.tar.gz"


class Release(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/" + archive.name:
            data = archive.read_bytes()
        elif self.path.startswith("/repos/tjorvi/nanokern/releases"):
            url = base + "/" + archive.name
            date = "2026-01-01T00:00:00Z"
            asset = dict(id=2, name=archive.name, size=archive.stat().st_size, state="uploaded",
                         url=url, browser_download_url=url, content_type="application/gzip",
                         created_at=date, updated_at=date, download_count=1)
            release = dict(id=1, tag_name="v" + version, name=version, url=base, html_url=base,
                           draft=False, prerelease=False, created_at=date, published_at=date,
                           body="", assets=[asset])
            data = json.dumps(release if "/tags/" in self.path else [release]).encode()
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def install(directory, backend):
    directory.mkdir()
    env = dict(MISE_TRUSTED_CONFIG_PATHS=str(directory), MISE_USE_VERSIONS_HOST="0",
               PATH=os.environ["PATH"], HOME=str(directory))
    for kind in ("DATA", "STATE", "CACHE", "CONFIG"):
        env[f"MISE_{kind}_DIR"] = str(directory / kind.lower())
    if backend == "http:nanokern":
        env["MISE_OFFLINE"] = "1"
        # Test the archive before upload even when packaging for a public URL.
        url = tomllib.loads(config.read_text())["tools"][backend]["url"]
        (directory / "mise.toml").write_text(config.read_text().replace(url, archive.as_uri()))
    else:
        (directory / "mise.toml").write_text(
            f'[tools."{backend}"]\nversion = "{version}"\napi_url = "{base}"\n')

    def run(*args):
        return subprocess.check_output(args, cwd=directory, env=env, text=True).strip()

    run("mise", "install")
    run("mise", "reshim")
    prefix = Path(run("mise", "where", backend))
    assert prefix.is_relative_to(directory / "data")
    shims = directory / "data/shims"
    for name in ("nanokern", "nanoagent", "nanostore"):
        assert Path(run("mise", "which", name)) == prefix / "bin" / name
        assert (shims / name).exists()
    assert not (shims / "nano-borderguard").exists()
    assert (prefix / "libexec/nano-borderguard").is_file()
    assert run(shims / "nanokern", "version") == "nanokern " + version
    subprocess.run([shims / "nanoagent", "mcp"], cwd=directory, env=env,
                   stdin=subprocess.DEVNULL, check=True)
    return prefix / "bin"


with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp).resolve()
    install(root / "local", "http:nanokern")
    with HTTPServer(("127.0.0.1", 0), Release) as server:
        base = f"http://127.0.0.1:{server.server_port}"
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            commands = install(root / "github", "github:tjorvi/nanokern")
        finally:
            server.shutdown()
    subprocess.run(["./tests/package", commands], check=True)
