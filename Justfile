# Existing scripts invoke python3 directly. Keep the SDK's Python out of those calls.
export PATH := justfile_directory() + "/build/host-python/bin:" + env("PATH")

# List commands. Use "mise install" on a fresh checkout.
default:
    @just --list

# Check the host and install Rust targets and a Python interpreter if missing.
setup:
    @test "$(uname -sm)" = "Darwin arm64" || { echo "Requires Apple silicon macOS and a native arm64 shell" >&2; exit 1; }
    xcrun --find clang
    xcrun --find swiftc
    mise exec -- rustup target add --toolchain 1.98.1 aarch64-unknown-none-softfloat aarch64-unknown-linux-musl
    mise exec -- uv venv --allow-existing --python '>=3.11' build/host-python

# Build and sign the runner, boot the guest and check the parent/child exchange.
boot:
    #!/bin/sh
    set -eu
    output=$(./boot)
    printf '%s\n' "$output"
    expected=$(printf 'hello from child\nchild exited with 42')
    test "$output" = "$expected"

# Build the VM, NanoFS tools, guest gateway and Borderguard.
build: boot
    ./src/nanofs/coord/build
    if [ -s "${BUILD_DIR:-build}/network.nano" ]; then ./src/nanogate/gateway/build --locked; fi
    ./src/borderguard/provider/build --locked

# Link guest images into a single signed runner at build/nanokern.
bundle: build
    ./tools/bundle

# Build the Apple silicon archive and checksummed Homebrew and mise configs.
package: bundle
    ./packaging/package

# Test the extracted commands through Homebrew-style symlinks.
test-package: package _image
    ./tests/package
    ./tests/mise-package

# Run the relocated bundle with only an external test application.
test-bundle: bundle
    ./tests/bundle

# Run the host-side Python checks without booting a VM.
check:
    #!/bin/sh
    set -eu
    python=$(mise exec -- uv --no-cache python find --offline '>=3.11')
    for test in tests/test_*.py; do
        echo "==> $test"
        "$python" "$test"
    done

# Build and run local checks and VM suites. No Docker or provider account required.
test: setup build check test-fs test-network test-nanostore
    ./tests/metrics

# Test inherited network managers with only the pinned Alpine fixtures.
test-netns: setup boot
    build/host-python/bin/python tests/run-k8s.py --netns

# Boot a disposable Kubernetes node with cached, pinned Linux ARM64 fixtures.
test-k8s: setup boot
    build/host-python/bin/python tests/run-k8s.py

# Exercise host mounts, persistence, checkpoints, mapping and sharing.
test-fs: build
    ./tests/host-mount
    ./tests/nanofs-images
    ./tests/nanofs
    ./tests/nanofs-ckpt
    ./tests/nanofs-mapped
    ./tests/nanofs-prefetch
    ./tests/nanofs-shared

# Exercise guest service hooks, isolated stacks, HTTP and Borderguard.
test-network: build
    ./tests/el0-network/run
    ./tests/http-service
    ./tests/borderguard

# Build the standalone OCI store CLI.
nanostore:
    cd src/nanostore && CGO_ENABLED=0 mise exec -- go build -trimpath -o ../../build/bin/nanostore ./cmd/nanostore

test-nanostore: nanostore
    cd src/nanostore && mise exec -- go test -race ./...

# Build the host MCP server with its guest adapter embedded.
nanoagent:
    test -x build/nanofs-tool || ./src/nanofs/coord/build
    ./packaging/runtime build/runtime
    cd src/nanoagent && mise exec -- go generate . && CGO_ENABLED=0 mise exec -- go build -trimpath -o ../../build/bin/nanoagent .

# Prepare the agent image and CLIs once. Docker is needed only for a missing image.
setup-agents: bundle nanoagent
    test -s build/agent.nfs || ./examples/build-agent
    if ! test -x build/nanoagent/codex || ! test -x build/nanoagent/codex-code-mode-host; then ./src/nanoagent/build-codex; fi

# Test both separately mounted Linux CLIs in a disposable Alpine image.
test-agents-alpine: bundle nanoagent
    test -x build/python-root/usr/bin/python3.12 || ./examples/build-python
    if ! test -x build/nanoagent/codex || ! test -x build/nanoagent/codex-code-mode-host; then ./src/nanoagent/build-codex; fi
    ./tests/agents-alpine

# Run the gateway and both agent CLIs against local stand-ins after setup-agents.
test-agents: bundle nanoagent _image
    cd src/nanoagent && NANOAGENT_INTEGRATION=1 mise exec -- go test -count=1 -race ./...
    ./tests/gateway
    mise exec -- uv run --locked --project src/nanoagent src/nanoagent/test_server.py
    mise exec -- uv run --locked --project src/nanoagent src/nanoagent/test_cli.py

# Serve nanoagent over stdio. Keep build and setup output off the protocol stream.
mcp: _image
    @exec build/bin/nanoagent mcp

# Run Linux argv in a read-only project with a private overlay and no external egress.
[positional-arguments]
workload directory +command: _image
    #!/bin/sh
    set -eu
    project=$(CDPATH= cd -- "$1" && pwd -P)
    case "$project" in *:*) echo "Mount paths cannot contain a colon" >&2; exit 1;; esac
    shift
    exec build/borderguard/release/nano-borderguard --capture off --sessions build/workload-sessions \
        gateway build/nano --nanofs build/agent.nfs:/:overlay --guest-tmpfs /tmp \
        --mount "$project:/workspace:ro" build/kernel.bin build/gateway -- HOME=/root IS_SANDBOX=1 \
        /usr/bin/python3 /linux/service/guest.py /bin/bash -c 'cd /workspace && exec "$@"' workload "$@"

# Fetch real npm dependencies from a project's lockfile inside a disposable VM.
[positional-arguments]
pnpm-install directory: _image
    @test -f "$1/package.json" && test -f "$1/pnpm-lock.yaml" || { echo "Expected package.json and pnpm-lock.yaml" >&2; exit 1; }
    ./tests/gateway install "$1"

# Run the NanoFS benchmark without Docker.
bench: build
    ./bench/fs/run

# Start the interactive Alpine guest, building its root with Docker if needed.
shell: boot
    test -x build/python-root/usr/bin/python3.12 || ./examples/build-python
    ./examples/guest-shell

_image:
    @test -s build/agent.nfs && test -x build/gateway && test -x build/nano && test -x build/borderguard/release/nano-borderguard || { echo "Run just setup-agents first" >&2; exit 1; }

# Check main, the version, local prerequisites, GitHub and the tap without publishing.
[positional-arguments]
release-check version:
    mise exec -- uv run --no-project --offline --python '>=3.11' python packaging/publish.py check "$1"

# Build and test a release, push main and tag, publish verified assets and update Homebrew.
[positional-arguments]
publish version notes:
    mise exec -- uv run --no-project --offline --python '>=3.11' python packaging/publish.py publish "$1" "$2"

# Continue a partially published release using the exact tested files in build/dist.
[positional-arguments]
publish-resume version:
    mise exec -- uv run --no-project --offline --python '>=3.11' python packaging/publish.py resume "$1"
