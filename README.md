# nano

A freestanding Rust kernel and a Swift VM runner for Apple silicon. Run on macOS with Xcode command-line tools and mise.

```sh
mise install rust@1.98.1
mise exec rust@1.98.1 -- rustup target add --toolchain 1.98.1 aarch64-unknown-none-softfloat
./boot
```

The default parent calls `user::launch(b"child")`. The child prints a line and exits with 42. The parent checks that result, prints its own line, and exits with zero. Each launch gets fresh code, data, and stack pages at the same virtual addresses as the parent.

```text
hello from nano
hello from userspace
hello from child
parent resumed after child exited with 42
back in kernel
```

Supply your own flat binaries linked with `app.ld` as a list of `name=path` arguments. The first app runs at boot. Any app can launch a catalog entry by name, including itself. A bare path uses the filename without its extension as the name.

```sh
./boot parent=build/app.bin child=build/child.bin
build/nano build/kernel.bin init=my-init.bin worker=my-worker.bin helper=my-helper.bin
```

The boot script builds the example apps and kernel with mise, compiles the runner with Apple's Swift compiler, and signs it with the hypervisor entitlement. Set `BUILD_DIR` to choose a build directory. Run `./tests/processes` on Apple silicon to check nested launches, memory isolation, child fault handling, and parent resumption. [Machine layout and syscall ABI](SPEC.md)
