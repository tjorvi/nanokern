#!/bin/sh
set -eu
cd "$(dirname "$0")"
build=${BUILD_DIR:-build}
mkdir -p "$build"
. ./build-rust.sh
build_image supervisor/server.ld supervisor/linux.rs -o "$build/linux.bin"
build_image kernel/kernel.ld kernel/kernel.rs -C codegen-units=1 -o "$build/kernel.bin"
sysroot=$(mise exec rust@1.98.1 -- rustc --print sysroot)
xcrun clang --target=aarch64-linux-gnu -Os -ffreestanding -fPIC -fno-stack-protector -mgeneral-regs-only \
    -c vdso/time.c -o "$build/vdso.o"
DYLD_LIBRARY_PATH="$sysroot/lib" "$sysroot/lib/rustlib/aarch64-apple-darwin/bin/rust-lld" -flavor gnu \
    -shared -soname linux-vdso.so.1 -s --no-undefined --hash-style=sysv -z max-page-size=16384 \
    -T vdso/vdso.ld "$build/vdso.o" -o "$build/vdso.so"
for image in app child; do
    build_image guest/app.ld "examples/$image.rs" -o "$build/$image.bin"
done
xcrun clang -O2 -dynamiclib host/disk_vfs.c -o "$build/disk_vfs.dylib"
xcrun swiftc -O -module-cache-path "$build/swift-modules" -import-objc-header host/Shim.h host/*.swift -o "$build/nano"
python=$(mise exec uv -- uv --no-cache python find --offline)
ln -sf "$python" "$build/nano-python"
ln -sf "$PWD/host/linux_service.py" "$build/linux_service.py"
ln -sf "$PWD/host/linux_files.py" "$build/linux_files.py"
ln -sf "$PWD/host/linux_exec.py" "$build/linux_exec.py"
codesign --force --sign - --entitlements host/hypervisor.plist "$build/nano"
if [ "$#" -eq 0 ]; then set -- "parent=$build/app.bin" "child=$build/child.bin"; fi
exec "$build/nano" "$build/kernel.bin" "$@"
