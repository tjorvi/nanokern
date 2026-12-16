#!/bin/sh
set -eu
cd "$(dirname "$0")"
build=${BUILD_DIR:-build}
mkdir -p "$build"
. ./build-rust.sh
build_image kernel/kernel.ld kernel/kernel.rs -C codegen-units=1 -o "$build/kernel.bin"
sysroot=$(mise exec rust@1.98.1 -- rustc --print sysroot)
xcrun clang --target=aarch64-linux-gnu -Os -ffreestanding -fPIC -fno-stack-protector -mgeneral-regs-only \
    -c linux/vdso/time.c -o "$build/vdso.o"
DYLD_LIBRARY_PATH="$sysroot/lib" "$sysroot/lib/rustlib/aarch64-apple-darwin/bin/rust-lld" -flavor gnu \
    -shared -soname linux-vdso.so.1 -s --no-undefined --hash-style=sysv -z max-page-size=16384 \
    -T linux/vdso/vdso.ld "$build/vdso.o" -o "$build/vdso.so"
# The Linux server is an ELF: its code grows past the first page. It holds
# the vDSO, for programs that run without the service.
VDSO="$(cd "$build" && pwd)/vdso.so" build_elf linux/supervisor/server.ld linux/supervisor/main.rs -o "$build/linux.bin"
for image in app child; do
    build_image guest/app.ld "examples/$image.rs" -o "$build/$image.bin"
done
xcrun clang -O2 -dynamiclib diskfs/host_vfs.c -o "$build/disk_vfs.dylib"
xcrun swiftc -O -module-cache-path "$build/swift-modules" -import-objc-header runner/Shim.h runner/*.swift -o "$build/nano"
python=$(mise exec uv -- uv --no-cache python find --offline)
ln -sf "$python" "$build/nano-python"
# Python resolves the link, so the service imports its packages from linux/service.
ln -sf "$PWD/linux/service/main.py" "$build/linux_service.py"
rm -f "$build/linux_files.py" "$build/linux_exec.py"
codesign --force --sign - --entitlements runner/hypervisor.plist "$build/nano"
if [ "$#" -eq 0 ]; then set -- "parent=$build/app.bin" "child=$build/child.bin"; fi
exec "$build/nano" "$build/kernel.bin" "$@"
