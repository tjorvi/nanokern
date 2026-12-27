#!/usr/bin/env python3
"""Static architectural verification for nanokern.

Enforces the architectural boundaries documented in ARCHITECTURE.md, SPEC.md,
and AGENTS.md:
  1. Strict hierarchical acyclicity (quotient-graph DAG check): collapsing
     any subtree of the directory hierarchy under src/ must never introduce a
     cycle (checked across Rust #[path], Cargo.toml path deps, and Python
     imports in src/nanolin/ext/).
  2. Component layering policy:
     - EL1 kernel core is Linux-free; ABI has zero dependencies.
     - nanofs is Linux-free.
     - nanogate is policy-agnostic (never depends on borderguard).
     - borderguard-engine is pure (no network/FS/process crates).
     - VFS links only smoltcp (no SQLite/C).
  3. Shared address constants match across kernel.ld, runner, and SPEC.md.
  4. Every `pub const` in src/nanokern/limits.rs is documented with a comment.
  5. Built kernel binary stays within the 512 KiB budget (when present).
  6. No stray personal host paths (/Users/...) in tracked source files.
"""
import ast
import re
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"

PATH_ATTR = re.compile(r'#\[path\s*=\s*"([^"]+)"\]')
CARGO_PATH = re.compile(r'path\s*=\s*"([^"]+)"')

errors = []


def check(cond, msg):
    if not cond:
        errors.append(msg)


def component_of(path: Path) -> str | None:
    try:
        rel = path.resolve().relative_to(SRC.resolve())
    except ValueError:
        return None
    parts = rel.parts
    if not parts:
        return None
    if parts[0] == "nanokern" and len(parts) > 1:
        if parts[1] == "abi":
            return "nanokern/abi"
        if parts[1] == "kernel":
            if len(parts) > 3 and parts[2] == "personality" and parts[3] == "linux.rs":
                return "nanokern/kernel/personality/linux"
            return "nanokern/kernel"
        if parts[1] == "guest":
            return "nanokern/guest"
        if parts[1] == "limits.rs":
            return "nanokern/limits"
    if parts[0] == "nanolin" and len(parts) > 1:
        return f"nanolin/{parts[1]}"
    return parts[0]


# Allowed cross-component edges (same-component edges are always allowed).
ALLOWED_EDGES = {
    "nanokern/abi": set(),
    "nanokern/limits": set(),
    "nanokern/guest": {"nanokern/abi", "nanokern/limits"},
    "nanokern/kernel": {"nanokern/abi", "nanokern/limits", "nanokern/guest", "nanokern/kernel/personality/linux"},
    "nanokern/kernel/personality/linux": {"nanokern/abi"},
    "nanofs": {"nanokern/limits"},
    "nanolin/core": {"nanokern/abi", "nanokern/limits", "nanokern/guest", "nanofs"},
    "nanolin/ext": set(),
    "nanogate": {"nanokern/limits"},
    "borderguard": {"nanogate"},
    "runner": set(),
    "nanostat": {"runner"},
}


def collect_python_edges() -> list[tuple[Path, Path]]:
    """Collect real module-to-module import edges inside src/nanolin/ext/."""
    ext = (SRC / "nanolin/ext").resolve()
    edges: list[tuple[Path, Path]] = []

    def resolve_mod(mod: str) -> Path | None:
        parts = mod.split(".")
        cand_py = ext.joinpath(*parts).with_suffix(".py")
        if cand_py.is_file():
            return cand_py
        cand_pkg = ext.joinpath(*parts, "__init__.py")
        if cand_pkg.is_file():
            return cand_pkg
        return None

    for py in ext.rglob("*.py"):
        if "__pycache__" in py.parts:
            continue
        tree = ast.parse(py.read_text(), filename=str(py))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    t = resolve_mod(alias.name)
                    if t and t != py:
                        edges.append((py.resolve(), t.resolve()))
            elif isinstance(node, ast.ImportFrom):
                if node.level > 0:
                    base = py.parent
                    for _ in range(node.level - 1):
                        base = base.parent
                    prefix = ".".join(base.relative_to(ext).parts)
                    mod = f"{prefix}.{node.module}" if prefix and node.module else (node.module or prefix)
                else:
                    mod = node.module or ""
                if mod:
                    t = resolve_mod(mod)
                    if t and t != py:
                        edges.append((py.resolve(), t.resolve()))
                    for alias in node.names:
                        sub = resolve_mod(f"{mod}.{alias.name}")
                        if sub and sub != py:
                            edges.append((py.resolve(), sub.resolve()))
    return edges


# Zero known cycles allowed anywhere under src/ at any level of directory collapse.
KNOWN_CYCLES: dict[tuple[str, frozenset[str]], str] = {}


def find_cycles_in_dir(parent_dir: Path, raw_edges: list[tuple[Path, Path]]) -> list[list[str]]:
    """Project edges onto immediate children of parent_dir and return all elementary cycles."""
    parent_res = parent_dir.resolve()
    adj: dict[str, set[str]] = {}
    for a, b in raw_edges:
        try:
            ra = a.relative_to(parent_res)
            rb = b.relative_to(parent_res)
        except ValueError:
            continue
        if not ra.parts or not rb.parts:
            continue
        ca, cb = ra.parts[0], rb.parts[0]
        if ca != cb:
            adj.setdefault(ca, set()).add(cb)

    # Tarjan's SCC: any SCC with size > 1 is a cycle among siblings of parent_dir.
    index = 0
    indices: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    stack: list[str] = []
    on_stack: set[str] = set()
    sccs: list[list[str]] = []

    def strongconnect(v: str):
        nonlocal index
        indices[v] = lowlink[v] = index
        index += 1
        stack.append(v)
        on_stack.add(v)
        for w in sorted(adj.get(v, ())):
            if w not in indices:
                strongconnect(w)
                lowlink[v] = min(lowlink[v], lowlink[w])
            elif w in on_stack:
                lowlink[v] = min(lowlink[v], indices[w])
        if lowlink[v] == indices[v]:
            comp = []
            while True:
                w = stack.pop()
                on_stack.remove(w)
                comp.append(w)
                if w == v:
                    break
            if len(comp) > 1:
                sccs.append(sorted(comp))

    for node in sorted(adj):
        if node not in indices:
            strongconnect(node)
    return sccs


def verify_dependencies():
    raw_edges: list[tuple[Path, Path]] = []

    # 1. Rust #[path = "..."] edges
    for rs in SRC.rglob("*.rs"):
        if "target" in rs.parts:
            continue
        src_comp = component_of(rs)
        if src_comp is None:
            continue
        text = rs.read_text()
        for m in PATH_ATTR.finditer(text):
            target = (rs.parent / m.group(1)).resolve()
            check(target.exists(), f"broken #[path] in {rs.relative_to(ROOT)}: {m.group(1)}")
            if target.exists():
                raw_edges.append((rs.resolve(), target))
            dst_comp = component_of(target)
            if dst_comp and dst_comp != src_comp:
                allowed = ALLOWED_EDGES.get(src_comp, set())
                # The gateway launches Linux programs with the public trust
                # bundle. Only its entry point imports the two guest adapters.
                trust_adapter = rs == SRC / "nanogate/gateway/main.rs" and target in {
                    SRC / "nanokern/guest/trust.rs", SRC / "nanolin/guest/trust.rs",
                }
                check(
                    dst_comp in allowed or trust_adapter,
                    f"forbidden dependency {src_comp} -> {dst_comp} via {rs.relative_to(ROOT)} (#[path = \"{m.group(1)}\"])",
                )
            if src_comp == "nanokern/kernel/personality/linux":
                check(
                    target.name == "routes.rs",
                    f"personality/linux.rs may only reference routes.rs, not {target.relative_to(ROOT)}",
                )

    # 2. Cargo.toml path dependencies
    for toml in SRC.rglob("Cargo.toml"):
        if "target" in toml.parts:
            continue
        src_comp = component_of(toml)
        if src_comp is None:
            continue
        text = toml.read_text()
        for m in CARGO_PATH.finditer(text):
            rel_target = m.group(1)
            if rel_target.endswith(".rs"):
                continue
            target = (toml.parent / rel_target).resolve()
            if target.exists():
                raw_edges.append((toml.resolve(), target))
            dst_comp = component_of(target)
            if dst_comp and dst_comp != src_comp:
                allowed = ALLOWED_EDGES.get(src_comp, set())
                check(
                    dst_comp in allowed,
                    f"forbidden Cargo dependency {src_comp} -> {dst_comp} in {toml.relative_to(ROOT)}",
                )

    # 3. Python import edges inside src/nanolin/ext/
    raw_edges.extend(collect_python_edges())

    # 4. Strict hierarchical quotient-graph DAG check at EVERY directory under src/
    all_dirs = [SRC] + sorted(
        d for d in SRC.rglob("*")
        if d.is_dir() and "target" not in d.parts and "__pycache__" not in d.parts
    )
    seen_known = set()
    for d in all_dirs:
        rel_d = "." if d == SRC else str(d.relative_to(SRC))
        for scc in find_cycles_in_dir(d, raw_edges):
            key = (rel_d, frozenset(scc))
            if key in KNOWN_CYCLES:
                seen_known.add(key)
            else:
                errors.append(
                    f"directory-collapse cycle under src/{rel_d}: {' <-> '.join(scc)}"
                )
    # Also ensure stale entries in KNOWN_CYCLES are removed once fixed!
    for key in KNOWN_CYCLES:
        if key not in seen_known:
            errors.append(f"stale KNOWN_CYCLES entry (fixed! remove it): {key[0]} {sorted(key[1])}")

    # 5. Pure-crate & minimal-dependency checks
    bg_engine_data = tomllib.loads((SRC / "borderguard/crates/borderguard-engine/Cargo.toml").read_text())
    bg_engine_deps = set(bg_engine_data.get("dependencies", {}).keys())
    for forbidden in ("ureq", "reqwest", "tokio", "hyper", "rusqlite", "libc"):
        check(
            forbidden not in bg_engine_deps,
            f"borderguard-engine must stay pure; found forbidden dep `{forbidden}`",
        )

    vfs_data = tomllib.loads((SRC / "nanolin/core/vfs/Cargo.toml").read_text())
    vfs_deps = sorted(vfs_data.get("dependencies", {}).keys())
    check(vfs_deps == ["smoltcp"], f"VFS should depend only on smoltcp, found: {vfs_deps}")
    vfs = SRC / "nanolin/core/vfs"
    for protocol in ("udp", "tcp"):
        transport = re.sub(r"//.*", "", (vfs / f"{protocol}.rs").read_text())
        check(not re.search(r"\b(Vfs|Request|Token|Call|Iovs|Provenance|ipc)\b", transport),
              f"{protocol} transport must accept ordinary buffers and endpoints, independent of Linux requests")
    check("smoltcp::socket" not in (vfs / "inet.rs").read_text(),
          "Keep smoltcp sockets and metadata inside the transport providers")

    # 6. nanogate must never mention borderguard in code
    for rs in (SRC / "nanogate").rglob("*.rs"):
        if "target" in rs.parts:
            continue
        check(
            "borderguard" not in rs.read_text().lower(),
            f"nanogate must stay policy-agnostic; found borderguard reference in {rs.relative_to(ROOT)}",
        )


def verify_addresses():
    kernel_ld = (SRC / "nanokern/kernel/kernel.ld").read_text()
    spec = (ROOT / "SPEC.md").read_text()
    profile_swift = (SRC / "runner/macos/Profile.swift").read_text()
    metrics_swift = (SRC / "runner/macos/Metrics.swift").read_text()
    host_mem_swift = (SRC / "runner/macos/HostMemory.swift").read_text()

    def hex_in(text, pattern, label):
        m = re.search(pattern, text)
        check(m is not None, f"missing address {label}")
        return int(m.group(1).replace("_", ""), 16) if m else None

    ld_profile = hex_in(kernel_ld, r"__profile\s*=\s*(0x[0-9a-fA-F_]+)", "kernel.ld __profile")
    ld_metrics = hex_in(kernel_ld, r"__metrics\s*=\s*(0x[0-9a-fA-F_]+)", "kernel.ld __metrics")
    sw_profile_off = hex_in(profile_swift, r"profileOffset\s*=\s*(0x[0-9a-fA-F_]+)", "Profile.swift profileOffset")
    sw_metrics_pa = hex_in(metrics_swift, r"metricsPhysical:\s*UInt64\s*=\s*(0x[0-9a-fA-F_]+)", "Metrics.swift metricsPhysical")
    sw_metrics_va = hex_in(metrics_swift, r"metricsVirtual:\s*UInt64\s*=\s*(0x[0-9a-fA-F_]+)", "Metrics.swift metricsVirtual")
    sw_host_base = hex_in(host_mem_swift, r"hostMemoryBase[^=]*=\s*(0x[0-9a-fA-F_]+)", "HostMemory.swift hostMemoryBase")
    sw_shared_base = hex_in(host_mem_swift, r"sharedMemoryBase[^=]*=\s*(0x[0-9a-fA-F_]+)", "HostMemory.swift sharedMemoryBase")

    if ld_profile and sw_profile_off:
        check(
            ld_profile == 0x4000_0000 + sw_profile_off,
            f"__profile mismatch: kernel.ld={hex(ld_profile)} vs runner={hex(0x4000_0000 + sw_profile_off)}",
        )
    if ld_profile:
        check(f"0x{ld_profile:08X}" in spec or f"0x{ld_profile:08x}" in spec, "SPEC.md missing __profile address")
    if ld_metrics:
        check(f"0x{ld_metrics:08X}" in spec or f"0x{ld_metrics:08x}" in spec, "SPEC.md missing __metrics address")
    if sw_metrics_pa:
        check(f"0x{sw_metrics_pa:08X}" in spec, "SPEC.md missing metricsPhysical address")
    if sw_metrics_va:
        check(f"0x{sw_metrics_va:08X}" in spec, "SPEC.md missing metricsVirtual address")
    if sw_host_base:
        check(f"0x{sw_host_base:X}" in spec, "SPEC.md missing hostMemoryBase address")
    if sw_shared_base:
        check(f"0x{sw_shared_base:X}" in spec, "SPEC.md missing sharedMemoryBase address")


def verify_limits_documented():
    lines = (SRC / "nanokern/limits.rs").read_text().splitlines()
    for i, line in enumerate(lines):
        stripped = line.strip()
        if not stripped.startswith("pub const "):
            continue
        has_inline = "//" in stripped
        prev = lines[i - 1].strip() if i > 0 else ""
        has_above = prev.startswith("//") or prev.startswith("pub const ")
        check(
            has_inline or has_above,
            f"undocumented limit at src/nanokern/limits.rs:{i + 1}: {stripped}",
        )


def verify_kernel_budget():
    kbin = ROOT / "build/kernel.bin"
    if kbin.exists():
        size = kbin.stat().st_size
        check(size <= 512 * 1024, f"build/kernel.bin exceeds 512 KiB budget: {size} bytes")


def verify_no_stray_host_paths():
    out = subprocess.check_output(["git", "ls-files"], cwd=ROOT, text=True)
    for rel in out.splitlines():
        if rel in ("tests/test_architecture.py",):
            continue
        p = ROOT / rel
        if not p.is_file():
            continue
        try:
            text = p.read_text()
        except UnicodeDecodeError:
            continue
        for bad in ("/Users/",):
            check(bad not in text, f"stray local path `{bad}` in tracked file {rel}")


if __name__ == "__main__":
    verify_dependencies()
    verify_addresses()
    verify_limits_documented()
    verify_kernel_budget()
    verify_no_stray_host_paths()
    if errors:
        for e in errors:
            print(f"FAIL: {e}", file=sys.stderr)
        sys.exit(1)
    print(f"ok architecture verified ({len(KNOWN_CYCLES)} tracked cycle debt entries)")
