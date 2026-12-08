#!/bin/sh
set -eu
cd "$(dirname "$0")"
build=${BUILD_DIR:-build}
mkdir -p "$build"
for image in kernel app child; do
    linker=app.ld
    if [ "$image" = kernel ]; then linker=kernel.ld; fi
    mise exec rust@1.98.1 -- rustc --edition=2024 --target=aarch64-unknown-none-softfloat \
    -C opt-level=s -C panic=abort -C link-arg="-T$linker" -C link-arg=--oformat=binary \
    "$image.rs" -o "$build/$image.bin"
done
cp runner.swift "$build/main.swift"
xcrun swiftc -O -module-cache-path "$build/swift-modules" "$build/main.swift" LinuxELF.swift LinuxService.swift -o "$build/nano"
codesign --force --sign - --entitlements hypervisor.plist "$build/nano"
if [ "$#" -eq 0 ]; then set -- "parent=$build/app.bin" "child=$build/child.bin"; fi
exec "$build/nano" "$build/kernel.bin" "$@"
