#!/bin/sh
set -eu
cd "$(dirname "$0")"
build=${BUILD_DIR:-build}
mkdir -p "$build"
. ./tools/build-rust.sh
# NANO_LOCK_PHASES=1 times what the kernel lock's holder does (lock.in.*),
# at about 2% on the cheapest round trip.
build_image src/nanokern/kernel/kernel.ld src/nanokern/kernel/kernel.rs -C codegen-units=1 \
    ${NANO_LOCK_PHASES:+--cfg lock_phases} -o "$build/kernel.bin"
sysroot=$(mise exec rust@1.98.1 -- rustc --print sysroot)
xcrun clang --target=aarch64-linux-gnu -Os -ffreestanding -fPIC -fno-stack-protector -mgeneral-regs-only \
    -c src/nanolin/core/vdso/time.c -o "$build/vdso.o"
DYLD_LIBRARY_PATH="$sysroot/lib" "$sysroot/lib/rustlib/aarch64-apple-darwin/bin/rust-lld" -flavor gnu \
    -shared -soname linux-vdso.so.1 -s --no-undefined --hash-style=sysv -z max-page-size=16384 \
    -T src/nanolin/core/vdso/vdso.ld "$build/vdso.o" -o "$build/vdso.so"
# The Linux server is an ELF: its code grows past the first page. It holds
# the vDSO, for programs that run without the service.
VDSO="$(cd "$build" && pwd)/vdso.so" build_elf src/nanolin/core/supervisor/server.ld src/nanolin/core/supervisor/main.rs -o "$build/linux.bin"
for image in app child; do
    build_image src/nanokern/guest/app.ld "examples/$image.rs" -o "$build/$image.bin"
done
build_image src/nanokern/guest/app.ld examples/child.rs --cfg immediate -o "$build/immediate.bin"
./src/nanolin/core/vfs/build
xcrun swiftc -O -module-cache-path "$build/swift-modules" -import-objc-header src/runner/macos/Shim.h src/runner/macos/*.swift -o "$build/nano"
python=$(mise exec uv -- uv --no-cache python find --offline)
ln -sf "$python" "$build/nano-python"
# Python resolves the link, so the service imports its packages from src/nanolin/ext.
ln -sf "$PWD/src/nanolin/ext/main.py" "$build/linux_service.py"
rm -f "$build/linux_files.py" "$build/linux_exec.py"
codesign --force --sign - --entitlements src/runner/macos/hypervisor.plist "$build/nano"
if [ "$#" -eq 0 ]; then set -- "parent=$build/app.bin" "child=$build/child.bin"; fi
exec "$build/nano" "$build/kernel.bin" "$@"
