# nano

A freestanding Rust kernel and a Swift VM runner for Apple silicon. Run on macOS with Xcode command-line tools and mise.

```sh
mise install rust@1.98.1 uv zig@0.17.0
mise exec rust@1.98.1 -- rustup target add --toolchain 1.98.1 aarch64-unknown-none-softfloat
./boot
```

Kernel sources live in `kernel/`, the macOS VM runner in `host/`, and the native app syscall wrappers and linker script in `guest/`. The bootable sample programs live in `examples/`.

The default parent creates a pipe with `user::pipe()`, then calls `user::spawn_child_with_writer(b"child", writer)`. The child receives the write handle as the first argument to `user_main`, sleeps for 20 ms, writes a greeting, and exits with 42. The parent reads and prints the greeting, sees EOF, closes its end, and collects the child's status.

```text
hello from nano
hello from child
child exited with 42
back in kernel
```

Use `user::spawn(b"worker")` when the caller should continue immediately. A 10 ms virtual timer lets runnable processes take turns on the single vCPU, even inside a loop with no system calls. The initial process controls the VM lifetime.

To collect a result later, call `let id = user::spawn_child(b"worker");` and then `user::wait_child(id)`. The parent can do other work in between. The result is available once, even if the child finished before the wait. A process can also call `user::sleep_ms(50)` to block for at least 50 ms.

Apps can also exchange discrete messages. `user::send(pid, bytes)` returns immediately and reports `SendError::WouldBlock` for a full inbox. `user::receive(&mut buf)` waits for a message and returns its sender and bytes. Use a 256-byte buffer. `user::pid()` returns your own ID, and `user::HOST` addresses the host. The host can initiate conversations or reply to the sender PID. To connect a host program, pass the runner one end of a Unix datagram socket pair in `NANO_MESSAGE_FD`. The console stays on stdout. [Working host example](tests/host-messages.pl)

Supply your own flat binaries linked with `guest/app.ld` as a list of `name=path` arguments. The first app runs at boot. Any app can launch a catalog entry by name, including itself. A bare path uses the filename without its extension as the name.

```sh
./boot parent=build/app.bin child=build/child.bin
build/nano build/kernel.bin init=my-init.bin worker=my-worker.bin helper=my-helper.bin
```

The boot script builds the example apps and kernel with mise, compiles the runner with Apple's Swift compiler, and signs it with the hypervisor entitlement. Set `BUILD_DIR` to choose a build directory. Run `./tests/processes` on Apple silicon to check nested launches, memory isolation, child fault handling, progress alongside a worker that spins forever, idle wakeup, child completion waits, blocking pipe I/O, host messages, and Linux executables at their requested load addresses. [Machine layout and syscall ABI](SPEC.md)

## First Linux executable

```sh
./examples/build-linux-hello
./boot build/linux-hello
```

The same static AArch64 Linux ELF runs as a native guest instruction stream. It writes `hello` to stdout and exits with status 42. The runner traces Linux syscalls on stderr. The Swift ELF loader maps each static executable's load segments at the addresses it requests, in a private address space with its own page tables. Each Linux process has an empty initial argument and environment list, an `AT_PAGESZ` auxv entry, and a 128 KiB stack near the top of the 47-bit address space. Pages are 16 KiB, matching the host, so link Linux programs with `-z max-page-size=16384` or larger. Segments that share a 16 KiB page are merged and get both sets of permissions. The Python host service in `host/linux_service.py` implements `getpid`, `gettid`, `write` to stdout/stderr, `fcntl` on the standard descriptors, `exit`, `exit_group`, anonymous `mmap`, `munmap`, `mprotect`, and `madvise`, and the signal setup calls `rt_sigaction`, `rt_sigprocmask`, and `sigaltstack`. Signals are recorded but not yet delivered. Python reads and writes process memory directly: the runner shares guest RAM and the host memory window with it, and it walks the caller's page tables. Python decides each process's memory areas. The runner backs them with lazily committed host memory, and the kernel installs the page-table entries. Other calls return Linux `-ENOSYS`. See [the syscall and loader contract](SPEC.md#linux-executables).

To exercise a larger freestanding C guest, run `./examples/build-linux linux-checksum` and `./boot build/linux-checksum`. It checks its PID, an unsupported syscall, and an 8 KiB write loop. Edit the Python handlers and rerun the built runner directly with `build/nano build/kernel.bin build/linux-checksum`. Boot uses uv to locate Python and links the interpreter and service beside the runner.

To run a musl C program at its toolchain's default load address, run `mise install zig@0.17.0`, `./examples/build-linux linux-snprintf`, and `./boot build/linux-snprintf`. It formats with `snprintf` and writes the result.

To build the Go probe, run `mise install go@1.25.5` and `./examples/build-go-hello`. This produces a stripped, statically linked Linux/arm64 executable with the standard Go runtime. Its load segments start at 0x10000 and span about 1.25 MiB. `./boot build/go-hello` loads it and gets through the runtime's memory and signal setup. It then stops with `failed to create new OS thread` because `clone` returns `-ENOSYS`, so threads are next. `tests/linux-mmap.c` and `tests/linux-signals.c` exercise these calls directly.
