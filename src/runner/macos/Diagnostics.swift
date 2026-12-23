import Darwin
import Foundation

private let HELLO_SAMPLE_SECONDS = 2 // limits::native::HELLO_SAMPLE_SECONDS
private let HELLO_TIMEOUT_SECONDS = 6 // limits::native::HELLO_TIMEOUT_SECONDS

// Bound only the fixed smoke test. An arbitrary guest might legitimately
// spend hours in hv_vcpu_run before its first exit.
final class HelloWatch: @unchecked Sendable {
    private let lock = NSLock()
    private var stage = "loading the embedded kernel"
    private var canSample = false
    private var sample: String?
    private var progress: String?

    func record(_ message: String) {
        lock.withLock { stage = message }
    }

    func ready() {
        lock.withLock { canSample = true }
    }

    // Keep the last sampled instruction identifiable without asking someone
    // to transcribe registers. Offsets are specific to the reported version.
    func sampled(pc: UInt64, kernelBase: UInt64, kernelBytes: Int) {
        let location: String
        if pc >= kernelBase && pc - kernelBase < UInt64(kernelBytes) {
            location = "guest kernel [K-\(String(pc - kernelBase, radix: 16))]"
        } else if pc >= nativeBase && pc - nativeBase < UInt64(nativeCapacity) {
            location = "guest program [P-\(String(pc - nativeBase, radix: 16))]"
        } else {
            location = "guest CPU [PC-\(String(pc, radix: 16))]"
        }
        lock.withLock { sample = location }
    }

    func observe(ram: UnsafeMutableRawPointer) {
        let entries = kernelMetricsRegion(ram: ram)?["entries"] as? [[String: Any]]
        let ranApp = entries?.contains {
            ($0["name"] as? String) == "lock.spin.app" && ($0["count"] as? UInt64 ?? 0) > 0
        } ?? false
        let evidence: String
        if ranApp {
            evidence = "The guest program made a system call."
        } else if CallProfile(ram) != nil {
            evidence = "The kernel initialized memory and interrupts."
        } else {
            evidence = "Kernel initialization could not be confirmed."
        }
        lock.withLock { progress = evidence }
    }

    private func finding() -> String {
        lock.withLock {
            let detail = progress.map { " " + $0 } ?? ""
            if let sample { return "Last sample in the \(sample)." + detail }
            if stage == "entering CPU 0" {
                return "The VM started but the CPU did not return a sample." + detail
            }
            return "Last stage: \(stage)." + detail
        }
    }

    func start() {
        let start = DispatchTime.now()
        for delay in stride(from: HELLO_SAMPLE_SECONDS, to: HELLO_TIMEOUT_SECONDS, by: HELLO_SAMPLE_SECONDS) {
            DispatchQueue.global().asyncAfter(deadline: start + .seconds(delay)) { [self] in
                let (step, ready) = lock.withLock { (stage, canSample) }
                fputs("nano: hello still running after \(delay)s, last stage: \(step)\n", stderr)
                if ready { kill(getpid(), SIGUSR1) }
            }
        }
        DispatchQueue.global().asyncAfter(deadline: start + .seconds(HELLO_TIMEOUT_SECONDS)) { [self] in
            let detail = finding()
            let hint = traceBundle ? "" : "\nRun nanokern doctor."
            fputs("nano: hello timed out after \(HELLO_TIMEOUT_SECONDS)s. \(detail)\(hint)\n", stderr)
            _exit(124)
        }
    }
}

#if BUNDLED
let helloWatch: HelloWatch? = CommandLine.arguments.dropFirst().first == "hello" ? HelloWatch() : nil

func agentHome() -> URL {
    if let path = ProcessInfo.processInfo.environment["NANOKERN_DATA_HOME"], !path.isEmpty {
        return URL(fileURLWithPath: path)
    }
    return FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".local/share/nanokern")
}

func readableImage(_ url: URL) -> Bool {
    guard let info = try? url.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey]),
          info.isRegularFile == true, let size = info.fileSize, size > 0 else { return false }
    return FileManager.default.isReadableFile(atPath: url.path)
}

let agentSetupHint = "Set NANOKERN_DATA_HOME to the directory containing agent.nfs, or run 'just setup-agents' then './packaging/install-agent-data' from the nanokern checkout."

private func hostValue(_ name: String) -> String {
    var size = 0
    guard sysctlbyname(name, nil, &size, nil, 0) == 0, size > 0 else { return "unknown" }
    var bytes = [CChar](repeating: 0, count: size)
    guard sysctlbyname(name, &bytes, &size, nil, 0) == 0 else { return "unknown" }
    return String(cString: bytes)
}

// Each test needs a fresh VM. Run the same signed executable, independent
// of PATH, and keep user configuration, credentials and mounts out of it.
func doctor(runner: URL, version: String, verbose: Bool) -> Never {
    func report(_ line: String) { FileHandle.standardOutput.write(Data((line + "\n").utf8)) }
    report("nanokern \(version) | \(hostValue("machdep.cpu.brand_string")) | macOS \(hostValue("kern.osproductversion")) (\(hostValue("kern.osversion")))")
    var hv: Int32 = 0
    var size = MemoryLayout.size(ofValue: hv)
    if sysctlbyname("kern.hv_support", &hv, &size, nil, 0) == 0 {
        report("Hypervisor support: \(hv == 1 ? "available" : "unavailable")")
    }
    let data = agentHome()
    let files = FileManager.default
    let prefix = runner.deletingLastPathComponent().deletingLastPathComponent()
    var installationOK = true
    if version != "development" {
        for path in ["bin/nanoagent", "libexec/nano-borderguard", "share/nanokern/borderguard/catalog/openai/codex.egress.bg", "share/nanokern/borderguard/catalog/anthropic/claude.egress.bg"] {
            let url = prefix.appendingPathComponent(path)
            if !readableImage(url) || (!path.hasPrefix("share/") && !files.isExecutableFile(atPath: url.path)) {
                report("FAIL missing or inaccessible \(path). Reinstall the complete release archive.")
                installationOK = false
            }
        }
        if installationOK { report("PASS installed agent, Borderguard and catalog") }
    }
    let image = readableImage(data.appendingPathComponent("agent.nfs"))
    let codex = ["codex", "codex-code-mode-host"].allSatisfy {
        let url = data.appendingPathComponent("nanoagent/" + $0)
        return readableImage(url) && files.isExecutableFile(atPath: url.path)
    }
    report("Optional prebuilt Linux data: agent.nfs \(image ? "present" : "missing or unreadable"), Codex binaries \(codex ? "present" : "missing or not executable")")
    if !image { report("Nanoagent can pull its own runtime on first use.") }
    if (!image || !codex) && verbose { report(agentSetupHint) }

    func probe(_ label: String, immediate: Bool = false, copy: Bool = false) -> Bool {
        if verbose { report("\nTesting \(label)") }
        let child = Process()
        child.executableURL = runner
        child.arguments = immediate ? ["hello", "--no-sleep"] : ["hello"]
        child.environment = ["NANO_BUNDLE_COPY": copy ? "1" : "0"]
        if verbose { child.environment?["NANO_BUNDLE_TRACE"] = "1" }
        child.standardInput = FileHandle.nullDevice
        let output = Pipe()
        let trace = Pipe()
        child.standardOutput = output
        child.standardError = trace
        do { try child.run() } catch {
            report("FAIL \(label): \(error.localizedDescription)")
            return false
        }
        // Drain the trace first. The fixed native test only prints two lines.
        let log = trace.fileHandleForReading.readDataToEndOfFile()
        let bytes = output.fileHandleForReading.readDataToEndOfFile()
        child.waitUntilExit()
        let expected = Data("hello from child\nchild exited with 42\n".utf8)
        if child.terminationReason == .exit && child.terminationStatus == 124 {
            if verbose { FileHandle.standardOutput.write(log) }
            let prefix = "nano: hello timed out "
            let line = String(decoding: log, as: UTF8.self).split(separator: "\n").last { $0.hasPrefix(prefix) }
            report("FAIL \(label): timed out " + (line.map { String($0.dropFirst(prefix.count)) } ?? "during boot."))
            return false
        }
        if !log.isEmpty {
            FileHandle.standardOutput.write(log)
        }
        guard child.terminationReason == .exit else {
            report("FAIL \(label): signal \(child.terminationStatus)")
            return false
        }
        guard child.terminationStatus == 0 else {
            report("FAIL \(label): exit \(child.terminationStatus)")
            return false
        }
        guard bytes == expected else {
            report("FAIL \(label): unexpected guest output, \(bytes.count) bytes")
            return false
        }
        report("PASS \(label)")
        return true
    }

    let control = probe("parent and child without sleep", immediate: true)
    let normal = probe("hello with mapped kernel")
    let copied = probe("hello with copied kernel", copy: true)
    if control && normal && copied {
        report("\nAll native boot checks passed.")
        exit(installationOK ? 0 : 1)
    }
    if control && !normal && !copied {
        report("\nOnly the tests with guest sleep failed. Check timer delivery and wakeup.")
    } else if !normal && copied {
        report("\nCopied kernel passed. Retry with NANO_BUNDLE_COPY=1 nanokern hello.")
    } else {
        report("\nNative boot failed. These checks use built-in programs and need no Linux image.")
    }
    exit(1)
}
#else
let helloWatch: HelloWatch? = nil
#endif
