import Darwin
import Dispatch

private var savedTermios = termios()
private var terminalRaw = false

func restoreTerminal() {
    guard terminalRaw else { return }
    terminalRaw = false
    var saved = savedTermios
    _ = tcsetattr(STDIN_FILENO, TCSADRAIN, &saved)
}

private func terminateAndRestore(_ sig: Int32) {
    restoreTerminal()
    _exit(128 + sig)
}

/// Switches stdin into raw mode for the guest PTY console and ensures the
/// original terminal attributes are restored on exit or termination signals.
func enableInteractiveTerminal() {
    guard isatty(STDIN_FILENO) != 0 else {
        fail("-it requires a terminal on stdin")
    }
    guard tcgetattr(STDIN_FILENO, &savedTermios) == 0 else {
        fail("tcgetattr failed")
    }
    var raw = savedTermios
    cfmakeraw(&raw)
    guard tcsetattr(STDIN_FILENO, TCSANOW, &raw) == 0 else {
        fail("tcsetattr failed")
    }
    terminalRaw = true
    atexit { restoreTerminal() }
    signal(SIGTERM, terminateAndRestore)
    signal(SIGHUP, terminateAndRestore)
}

/// Writes kernel log bytes to stdout, translating LF to CRLF while stdout is in raw mode.
func writeKernelLog(_ buffer: UnsafeRawPointer, count: Int) -> Bool {
    guard terminalRaw else {
        return fwrite(buffer, 1, count, stdout) == count && fflush(stdout) == 0
    }
    let bytes = buffer.assumingMemoryBound(to: UInt8.self)
    for i in 0..<count {
        let ch = bytes[i]
        if ch == 0x0a && putchar(0x0d) == EOF { return false }
        if putchar(Int32(ch)) == EOF { return false }
    }
    return fflush(stdout) == 0
}


// A single producer for the second EL0 window page. The guest publishes
// an empty slot only after copying the previous chunk out of the page.
func startConsole(_ page: UnsafeMutableRawPointer) {
    var size = winsize()
    _ = ioctl(STDIN_FILENO, TIOCGWINSZ, &size)
    let rows = size.ws_row == 0 ? 24 : Int(size.ws_row)
    let cols = size.ws_col == 0 ? 80 : Int(size.ws_col)
    page.storeBytes(of: rows | (cols << 16), as: Int.self)
    let address = UInt(bitPattern: page)
    DispatchQueue.global(qos: .userInitiated).async {
        nano_console_input(UnsafeMutableRawPointer(bitPattern: address))
    }
}
