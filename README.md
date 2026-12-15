# nano

A freestanding Rust kernel and a Swift VM runner for Apple silicon. Run on macOS with Xcode command-line tools and mise.

```sh
mise install rust@1.98.1 uv zig@0.17.0
mise exec rust@1.98.1 -- rustup target add --toolchain 1.98.1 aarch64-unknown-none-softfloat
./boot
```

The EL1 kernel lives in `kernel/`, the macOS VM runner in `runner/`, and the native app syscall wrappers and linker script in `guest/`. Everything Linux lives in `linux/`: the EL0 supervisor and file server, the vDSO, and the Python host service. DiskFS storage lives in `diskfs/`, and the bootable sample programs in `examples/`. [ARCHITECTURE.md](ARCHITECTURE.md#layout) maps each subsystem.

The default parent creates a pipe with `user::pipe()`, then calls `user::spawn_child_with_writer(b"child", writer)`. The child receives the write handle as the first argument to `user_main`, sleeps for 20 ms, writes a greeting, and exits with 42. The parent reads and prints the greeting, sees EOF, closes its end, and collects the child's status.

```text
hello from child
child exited with 42
```

Use `user::spawn(b"worker")` when the caller should continue immediately. A 10 ms virtual timer lets runnable processes take turns on the single vCPU, even inside a loop with no system calls. The initial process controls the VM lifetime.

To collect a result later, call `let id = user::spawn_child(b"worker");` and then `user::wait_child(id)`. The parent can do other work in between. The result is available once, even if the child finished before the wait. A process can also call `user::sleep_ms(50)` to block for at least 50 ms.

Apps can also exchange discrete messages. `user::send(pid, bytes)` returns immediately and reports `SendError::WouldBlock` for a full inbox. `user::receive(&mut buf)` waits for a message and returns its sender and bytes. `user::receive_timeout(&mut buf, ms)` gives up with `None` after `ms` milliseconds. Use a 256-byte buffer. `user::pid()` returns your own ID, and `user::HOST` addresses the host. The host can initiate conversations or reply to the sender PID. To connect a host program, pass the runner one end of a Unix datagram socket pair in `NANO_MESSAGE_FD`. The console stays on stdout. [Working host example](tests/host-messages.pl)

Supply your own flat binaries linked with `guest/app.ld` as a list of `name=path` arguments. The first app runs at boot. Any app can launch a catalog entry by name, including itself. A bare path uses the filename without its extension as the name.

```sh
./boot parent=build/app.bin child=build/child.bin
build/nano build/kernel.bin init=my-init.bin worker=my-worker.bin helper=my-helper.bin
```

The boot script builds the example apps and kernel with mise, compiles the runner with Apple's Swift compiler, and signs it with the hypervisor entitlement. Set `BUILD_DIR` to choose a build directory. Run `./tests/processes` on Apple silicon to check nested launches, memory isolation, child fault handling, progress alongside a worker that spins forever, idle wakeup, child completion waits, blocking pipe I/O, host messages, Linux executables at their requested load addresses, Linux file syscalls inside a `NANO_ROOT` tree, Linux `fork`, `execve`, `wait4`, `/proc`, eventfd, epoll, and sockets. [Machine layout and syscall ABI](SPEC.md) · [Known gaps](TODO.md) · [Architecture and direction](ARCHITECTURE.md)

## Python without the host service

After `./boot` and `./diskfs/build`, collect Alpine's Python with a running Docker daemon and pack a fresh image. The first interpreter runs the Linux dispatcher for the second. The example prints `7` using the Python priority handlers. For the child and its descendants, calls left unhandled by the Rust servers go to the shared dispatcher in guest Python. It handles credentials, capabilities, limits, usage, UTS and IPC namespace isolation for single-threaded callers, System V message queues and semaphores, thread names, sleeps, timers, signal actions and masks, child waits, process groups, sessions, file metadata and selected descriptor calls. Rust bootstraps the interpreter, delivers signals and runs the VFS. The VFS reports blocked I/O completions and interruptions to Python. Host mounts and host networking are outside this path.

```sh
./examples/build-python
./diskfs/pack build/python-service-volume --size 256M build/python-root:/ \
    linux/service:/linux/service diskfs/image.py:/diskfs/image.py
build/nano --no-linux-service --guest-disk build/python-service-volume:/:ro \
    --guest-tmpfs /tmp build/kernel.bin python3=/usr/bin/python3.12 -- \
    /linux/service/guest.py /usr/bin/python3.12 -c \
    'import os; os.setpriority(0, 0, 7); print(os.getpriority(0, 0))'
```

To run Python directly under Rust, omit `/linux/service/guest.py /usr/bin/python3.12` and supply your own script or `-c` command. See [Linux without the host service](SPEC.md#linux-without-the-host-service) for the calls available in each mode.

### Interactive Bash without the host service

With the Python root above, run `./examples/guest-shell` in a terminal. It packs a temporary read-only guest disk with Bash, BusyBox commands and the Python dispatcher. The guest mounts a writable tmpfs at `/tmp`. A running Docker daemon is only needed to build the root. An older Python root can also use Bash from `./examples/build-interactive`.

Try `echo hello > /tmp/message` and `cat /tmp/message | tr a-z A-Z`, then run `sleep 60`. Press Ctrl-Z to stop it, run `bg` and `jobs`, then use `fg` and Ctrl-C. Resize the terminal to update the foreground job, or try `cat &` to see Bash stop a background reader. The guest dispatcher handles terminal input and foreground signals. Run `ps`, `free`, `cat /proc/self/status` or `ls -l /dev` to inspect the guest. Try `head -c 64 /dev/urandom | wc -c` and `echo discarded > /dev/null`. `cat /proc/self/maps` shows a process's memory, `echo box > /proc/sys/kernel/hostname` renames the guest, and `echo hi > /dev/kmsg; dmesg` writes to and reads its log. Programs can open terminals of their own, so `python3 -c 'import pty; pty.spawn("/bin/bash")'` runs a nested shell with job control. TCP and UDP work between guest programs on `127.0.0.1` and `::1`: run `python3 -m http.server -b 127.0.0.1 8000 &` in `/tmp`, then `wget -qO- http://localhost:8000/` and `netstat -tln`. Nothing reaches the host or the internet in this mode yet.

## Interactive Alpine shell

After `./boot`, start Docker on arm64 and run these commands from a terminal.

```sh
./examples/build-interactive
./examples/interactive
```

The first command builds a writable Alpine root in `build/interactive` once. The second starts Bash there. Files persist between runs. Try `vim hello.c`, `gcc hello.c -o hello`, and `./hello`. Use Ctrl-Z to stop a foreground command, `jobs` to inspect it, `fg` to resume it, and Ctrl-C to interrupt it. Try `seq 100 | less` and press `q` to quit. Type `exit` to leave the VM.

The launcher uses a private pseudo-terminal, forwards window changes and sets the guest's `TERM`. Inside the service, all terminals are self-contained Unix98 PTYs (`/dev/ptmx`, `/dev/pts/N`, and `/dev/tty`, with the interactive console attached to `/dev/pts/0`). It hides syscall traces unless you set `NANO_TRACE=1`. Set `NANO_ROOT` to use an existing Alpine tree or pass a different command, for example `./examples/interactive sh=build/interactive/bin/busybox -- -i`. The ordinary runner keeps its original redirected I/O. With the development root installed, `./tests/processes` also runs `tests/interactive.py` to edit, compile, stop and resume a program through Bash.

## Nix

After `./boot`, start Docker on arm64 and run:

```sh
./examples/build-nix
./examples/nix 'nix run nixpkgs#hello'
```

The first command saves the `nixos/nix` image and mounts a case-sensitive APFS volume at `build/images/nix-cs`, since store paths hold names that differ only in case. The store's changes go to an overlay there and persist between runs. Builds run in a tmpfs at `/nix/var/nix/builds` (`NIX_BUILD_SIZE`, default `1G`) that disappears on exit. `nix-build`, `nix build`, and `nix run` work as root with build users, fetch from cache.nixos.org, and build with the nixpkgs stdenv. The launcher turns off Nix's sandbox and syscall filter, which need namespaces and seccomp ([Known gaps](TODO.md#nix)). After a reboot, run `./examples/build-nix` again to remount the volume.

## First Linux executable

```sh
./examples/build-linux-hello
./boot build/linux-hello
```

The same static AArch64 Linux ELF runs as a native guest instruction stream. It writes `hello` to stdout and exits with status 42. The host service traces the calls it receives on stderr. The kernel profiler also counts calls answered in the guest. The runner hands each Linux app's path to the Python service, which checks the file at startup and, when the kernel launches the app, loads its segments at the addresses it requests, in a private address space with its own page tables. Position-independent executables load at 0x400000000, and dynamically linked ones get their `PT_INTERP` loader from `NANO_ROOT` at 0x800000000. The kernel and runner know nothing about ELF. Each Linux process gets its catalog name as `argv[0]`, any arguments given after `--` on the command line, a minimal environment with HOME and PATH, an auxiliary vector with the program headers, entry point, hardware capabilities, and `AT_RANDOM`, and a 128 KiB stack near the top of the 47-bit address space. Pages are 16 KiB, matching the host, so link Linux programs with `-z max-page-size=16384` or larger. Segments that share a 16 KiB page are merged and get both sets of permissions. The Rust EL0 supervisor in `linux/supervisor/` handles `getpid`. The Python host service in `linux/service/` handles filtered calls, `gettid`, files under the directory named by `NANO_ROOT` (in `linux/service/fs/files.py`), `exit`, `exit_group`, copy-on-write `fork` (through `clone`), `execve` of programs and `#!` scripts in that tree, `wait4` (with orphans adopted by PID 1), process groups, `prctl`, `brk`, anonymous and file-backed `mmap`, `munmap`, `mprotect`, `madvise`, and `msync`, with `MAP_SHARED` memory and System V segments shared between processes (in `linux/service/mm/shared.py`), `fcntl` record and OFD locks and `flock` (in `linux/service/fs/locks.py`), `eventfd2` and epoll (in `linux/service/ipc/events.py`), Unix, TCP, and UDP sockets over host ones, with descriptor passing (in `linux/service/net/sockets.py`), and signals: `rt_sigaction`, `rt_sigprocmask`, `sigaltstack`, `kill`, `tkill`, `tgkill`, `rt_sigsuspend`, `rt_sigpending`, and `rt_sigreturn`, with handlers on Linux signal frames, SIGCHLD, SIGPIPE, faults as SIGSEGV and friends, blocking calls that a signal interrupts with `EINTR` or restarts, and PID 1 shielded from default actions as Linux shields init. Python reads and writes process memory directly: the runner shares guest RAM and the host memory window with it, and it walks the caller's page tables. Python decides each process's memory areas. The runner backs them with lazily committed host memory, and the kernel installs the page-table entries. Other calls return Linux `-ENOSYS`. See [the syscall and loader contract](SPEC.md#linux-executables).

To exercise a larger freestanding C guest, run `./examples/build-linux linux-checksum` and `./boot build/linux-checksum`. It checks its PID, an unsupported syscall, and an 8 KiB write loop. Edit the Python handlers and rerun the built runner directly with `build/nano build/kernel.bin build/linux-checksum`. Boot uses uv to locate Python and links the interpreter and service beside the runner.

To run a musl C program at its toolchain's default load address, run `mise install zig@0.17.0`, `./examples/build-linux linux-snprintf`, and `./boot build/linux-snprintf`. It formats with `snprintf` and writes the result.

To build the Go probe, run `mise install go@1.25.5` and `./examples/build-go-hello`. This produces a stripped, statically linked Linux/arm64 executable with the standard Go runtime. Its load segments start at 0x10000 and span about 1.25 MiB. `./boot build/go-hello` runs it to completion: the runtime starts its threads with `clone`, parks them on futexes, and prints `hello from Go` to stderr. `tests/linux-mmap.c`, `tests/linux-signals.c`, `tests/linux-threads.c` (musl pthreads), `tests/linux-files.c`, `tests/linux-processes.c`, `tests/linux-delivery.c`, `tests/linux-events.c`, `tests/linux-net.c`, `tests/linux-shm.c`, and `tests/linux-locks.c` exercise these calls directly. With Docker, `./examples/build-alpine` collects Alpine's musl loader and dynamically linked BusyBox into `build/alpine` and builds `tests/linux-dynamic.c` against a shared library from `tests/libnano-dynamic.c`; run them with `NANO_ROOT=build/alpine build/nano build/kernel.bin build/alpine/bin/dynamic`. `tests/processes` runs them when `build/alpine` exists.

To give Linux programs a filesystem, point `NANO_ROOT` at a host directory. The guest sees it as `/` and cannot leave it through `..` or symlinks. Standard input, output, and error are the runner's, for example `NANO_ROOT=/tmp/nano-root build/nano build/kernel.bin app -- arg1 arg2 < input.txt`. `tests/processes` runs `tests/linux-files.c` this way, against a small tree with symlinks that try to escape.

To build BusyBox 1.37.0 as a static, fixed-address executable, start Docker on an arm64 host (for example with `colima start`) and run `./examples/build-busybox`. It downloads and checks the source inside an Alpine container and writes `build/busybox`. The catalog name picks the applet: `NANO_ROOT=/tmp/nano-root build/nano build/kernel.bin ls=build/busybox -- -la /`. File tools, `tar`, `gzip`, `find`, `sed`, `sort`, and checksums work. For a shell that runs external commands and pipelines, put BusyBox in the root with links for the applets, which the shell finds on its default `PATH`:

```sh
mkdir -p /tmp/nano-root/bin && cp build/busybox /tmp/nano-root/bin/
for applet in sh ls sort tr wc; do ln -sf busybox /tmp/nano-root/bin/$applet; done
NANO_ROOT=/tmp/nano-root build/nano build/kernel.bin sh=build/busybox -- -c 'ls /bin | sort -r | wc -l'
```

`busybox --install -s /bin`, run in the guest, makes every applet's link instead. Background jobs, `wait`, `trap`, and `kill` work. For terminal job control use the interactive launcher above. The service generates a read-only `/proc`, so `ps`, `top`, `free`, `uptime`, and `df` work. `tests/processes` runs BusyBox checks when `build/busybox` exists.
