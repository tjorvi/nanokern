"""Publish a tested Apple silicon release from main. Run via the Justfile."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tomllib

REPO = "tjorvi/nanokern"
TAP = "repos/tjorvi/homebrew-tap/contents/Formula/nanokern.rb"
DIST = Path("build/dist")
MANIFEST = Path("src/borderguard/provider/Cargo.toml")
LOCK = Path("src/borderguard/Cargo.lock")
README = Path("README.md")
SERVER = Path("src/nanoagent/main.go")
BRIDGE = Path("src/nanoagent/guest/bridge.py")


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def output(*args):
    return subprocess.check_output(args, text=True).strip()


def git(*args):
    return output("git", *args)


def gh(*args):
    return output("gh", *args)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def versions(old, new):
    """Match only our own package in Cargo.lock, even for common versions."""
    replacements = {
        MANIFEST: 'version = "{}"',
        LOCK: 'name = "nano-borderguard"\nversion = "{}"',
        SERVER: 'Name: "nanoagent", Version: "{}"',
        BRIDGE: '"name": "parent", "version": "{}"',
    }
    for path, template in replacements.items():
        text = path.read_text()
        require(text.count(template.format(old)) == 1, f"Unexpected version in {path}")
        yield path, text.replace(template.format(old), template.format(new))
    text, n = re.subn(r"(?<=[v@])" + re.escape(old) + r"(?![.\d])", new, README.read_text())
    require(n, "No release links found in README.md")
    yield README, text


def remote_refs(tag):
    refs = git("ls-remote", "origin", "refs/heads/main", "refs/tags/" + tag)
    return {name: sha for sha, name in map(str.split, refs.splitlines())}


def release(tag):
    result = gh("api", "--paginate", f"repos/{REPO}/releases", "--jq",
                f'.[] | select(.tag_name == "{tag}") | .id')
    if result:
        return json.loads(gh("api", f"repos/{REPO}/releases/{int(result)}"))
    return None


def tap():
    return json.loads(gh("api", TAP))


def check_destination():
    require(git("branch", "--show-current") == "main", "Run from main")
    require(git("remote", "get-url", "--push", "origin") in
            {f"{prefix}{REPO}{suffix}" for prefix in ("https://github.com/", "git@github.com:")
             for suffix in ("", ".git")}, "Unexpected push destination")


def preflight(tag):
    require(platform.system() == "Darwin" and platform.machine() == "arm64", "Apple silicon required")
    require(Path("build/agent.nfs").is_file(), "Prepare build/agent.nfs with just setup-agents")
    require(not git("status", "--porcelain", "--untracked-files=all", "--", ".", ":(exclude,glob)**/*.md")
            and not git("status", "--porcelain", "--", README), "Commit pending build inputs first")
    old = tomllib.loads(MANIFEST.read_text())["package"]["version"]
    require(tuple(map(int, tag[1:].split("."))) > tuple(map(int, old.split("."))), "Version must increase")
    refs = remote_refs(tag)
    require(refs.get("refs/heads/main") == git("rev-parse", "HEAD"), "Sync main with origin before publishing")
    require(not git("tag", "--list", tag) and f"refs/tags/{tag}" not in refs, "Tag already exists")
    require(not release(tag), "Release already exists")
    formula = tap()
    require(f'version "{old}"' in base64.b64decode(formula["content"]).decode(), "Unexpected tap version")
    updates = dict(versions(old, tag[1:]))
    print(f"Ready to release v{old} -> {tag} from {refs['refs/heads/main']}", flush=True)
    return updates, formula["sha"]


def prepare(tag, notes, folder):
    require(not folder.exists(), f"{folder} already exists. Check for a partial release")
    title, _, body = notes.read_text().strip().partition("\n")
    require(title.strip() and body.strip(), "Use a title on line one followed by release notes")
    updates, tap_sha = preflight(tag)
    before = {path: path.read_text() for path in updates}
    head = git("rev-parse", "HEAD")
    url = f"https://github.com/{REPO}/releases/download/{tag}"
    archive = f"nanokern-{tag[1:]}-darwin-arm64.tar.gz"
    try:
        for path, text in updates.items():
            path.write_text(text)
        subprocess.run(["mise", "exec", "--", "just", "test-package"], check=True,
                       env=dict(os.environ, NANOKERN_RELEASE_URL=url))
        sha = digest(DIST / archive)
        require((DIST / "SHA256SUMS").read_text().strip() == f"{sha}  {archive}", "Checksum mismatch")
        formula = DIST / "Formula/nanokern.rb"
        require(f'url "{url}/{archive}"' in formula.read_text() and f'sha256 "{sha}"' in formula.read_text(),
                "Formula does not match the tested archive")
        require(head == git("rev-parse", "HEAD") and all(p.read_text() == text for p, text in updates.items()),
                "Release inputs changed during build")
        git("diff", "--check", "--", *updates)
        git("commit", "--only", "-m", f"Release {tag} — {title}", "--", *updates)
    finally:
        if git("rev-parse", "HEAD") == head:
            for path, text in before.items():
                if path.read_text() == updates[path]:
                    path.write_text(text)
    folder.mkdir(parents=True)
    assets = {}
    for source in (DIST / archive, DIST / "SHA256SUMS", formula):
        shutil.copyfile(source, folder / source.name)
        assets[source.name] = digest(source)
    state = dict(commit=git("rev-parse", "HEAD"), title=f"{tag} — {title}", body=body.strip(),
                 tap_sha=tap_sha, files=assets)
    (folder / "release.json").write_text(json.dumps(state, indent=2))


def publish(tag, folder):
    state = json.loads((folder / "release.json").read_text())
    commit = state["commit"]
    require(set(state["files"]) == {f"nanokern-{tag[1:]}-darwin-arm64.tar.gz", "SHA256SUMS", "nanokern.rb"},
            "Unexpected release files")
    require(tomllib.loads(git("show", f"HEAD:{MANIFEST}"))["package"]["version"] == tag[1:],
            "Release version mismatch")
    require(git("rev-parse", "HEAD") == commit and git("branch", "--show-current") == "main",
            "Resume from the original release commit on main")
    for name, sha in state["files"].items():
        require(digest(folder / name) == sha, f"Saved {name} changed")
    refs = remote_refs(tag)
    tag_ref = "refs/tags/" + tag
    if tag_ref not in refs:
        require(refs["refs/heads/main"] == git("rev-parse", "HEAD^"), "Remote main changed")
        if not git("tag", "--list", tag):
            git("tag", tag, commit)
        require(git("rev-parse", tag_ref) == commit, "Local tag mismatch")
        git("push", "--atomic", "origin", f"{commit}:refs/heads/main", tag_ref)
        refs = remote_refs(tag)
    require(refs.get(tag_ref) == commit and refs.get("refs/heads/main") == commit, "Remote ref mismatch")

    current = release(tag)
    if not current:
        # The releases list can lag behind a successful draft creation.
        current = json.loads(gh("api", "--method", "POST", f"repos/{REPO}/releases",
                                "-f", f"tag_name={tag}", "-F", "draft=true",
                                "-f", "name=" + state["title"], "-f", "body=" + state["body"]))
    require(current["tag_name"] == tag and current["name"] == state["title"], "Unexpected release metadata")
    endpoint = f"repos/{REPO}/releases/{current['id']}"
    assets = {n: "sha256:" + sha for n, sha in state["files"].items() if n != "nanokern.rb"}
    existing = {a["name"]: a["digest"] for a in current["assets"]}
    require(existing.items() <= assets.items(), "Unexpected GitHub assets. Inspect before continuing")
    missing = [folder / n for n in assets if n not in existing]
    if missing:
        require(current["draft"], "Published assets are incomplete")
        for path in missing:
            gh("api", "--method", "POST", f"https://uploads.github.com/{endpoint}/assets?name={path.name}",
               "-H", "Content-Type: application/octet-stream", "--input", path)
        current = json.loads(gh("api", endpoint))
    require({a["name"]: a["digest"] for a in current["assets"]} == assets, "GitHub checksum mismatch")
    if current["draft"]:
        current = json.loads(gh("api", "--method", "PATCH", endpoint, "-F", "draft=false",
                                "-f", "make_latest=true"))
    require(current and not current["draft"] and not current["prerelease"], "Release is not public")
    print(current["html_url"], flush=True)

    formula = (folder / "nanokern.rb").read_bytes()
    remote = tap()
    if base64.b64decode(remote["content"]) != formula:
        require(remote["sha"] == state["tap_sha"], "Homebrew formula changed during release")
        print(gh("api", "--method", "PUT", TAP, "-f", f"message=Update nanokern to {tag[1:]}",
                 "-f", "sha=" + remote["sha"], "-f", "content=" + base64.b64encode(formula).decode(),
                 "--jq", ".commit.html_url"))
    require(base64.b64decode(tap()["content"]) == formula, "Published formula mismatch")
    print(f"Verified {tag} at {commit}, release assets and Homebrew formula")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check", "publish", "resume"))
    parser.add_argument("version")
    parser.add_argument("notes", type=Path, nargs="?")
    args = parser.parse_args()
    tag = "v" + args.version.removeprefix("v")
    require(re.fullmatch(r"v(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*)){2}", tag), "Expected vMAJOR.MINOR.PATCH")
    folder = DIST / tag
    check_destination()
    if args.action == "check":
        preflight(tag)
        return
    if args.action == "publish":
        require(args.notes, "Provide a release notes file")
        prepare(tag, args.notes, folder)
    try:
        publish(tag, folder)
    except (Exception, SystemExit):
        print(f"Check the failed step before running just publish-resume {tag}", file=sys.stderr)
        raise


if __name__ == "__main__":
    main()
