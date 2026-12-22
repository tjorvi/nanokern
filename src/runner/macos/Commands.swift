#if BUNDLED
import Darwin
import Foundation

// Resolve Homebrew's bin symlink before looking for private, version-matched files.
func publicCommand(_ arguments: ArraySlice<String>) -> ArraySlice<String> {
    let help = """
    usage: nanokern version | hello [--no-sleep] | doctor [--verbose] | catalog
           nanokern workload DIRECTORY COMMAND [ARG ...]
           nanokern run [OPTIONS] APP [-- ARG ...]

    hello    Boot the embedded parent and child and verify their pipe exchange.
    doctor   Check VM startup, guest timers and optional agent files.
    """
    let files = FileManager.default
    guard let runner = Bundle.main.executableURL?.resolvingSymlinksInPath() else {
        fail("cannot locate nanokern")
    }
    let prefix = runner.deletingLastPathComponent().deletingLastPathComponent()
    let share = prefix.appendingPathComponent("share/nanokern")
    func version() -> String {
        let file = share.appendingPathComponent("VERSION")
        let text = try? String(contentsOf: file, encoding: .utf8)
        return text?.trimmingCharacters(in: .whitespacesAndNewlines) ?? "development"
    }
    switch arguments.first {
    case nil, "help", "--help", "-h":
        print(help)
        exit(0)
    case "version", "--version":
        print("nanokern " + version())
        exit(0)
    case "catalog":
        let catalog = share.appendingPathComponent("borderguard/catalog")
        guard files.fileExists(atPath: catalog.path) else { fail("missing installed Borderguard catalog") }
        print(catalog.path)
        exit(0)
    case "hello":
        let options = arguments.dropFirst()
        guard options.isEmpty || options.elementsEqual(["--no-sleep"]) else { fail(help) }
        helloWatch?.start()
        return ["--bundled", "parent=@parent", options.isEmpty ? "child=@child" : "child=@immediate"]
    case "doctor":
        let options = arguments.dropFirst()
        guard options.isEmpty || options.elementsEqual(["--verbose"]) else { fail(help) }
        doctor(runner: runner, version: version(), verbose: !options.isEmpty)
    case "run":
        return (["--bundled"] + arguments.dropFirst())[...]
    case "workload":
        var args = arguments.dropFirst()
        guard let directory = args.popFirst(), !args.isEmpty else { fail(help) }
        let project = URL(fileURLWithPath: directory).resolvingSymlinksInPath().path
        var isDirectory: ObjCBool = false
        guard !directory.isEmpty, files.fileExists(atPath: project, isDirectory: &isDirectory),
              isDirectory.boolValue else { fail("expected a project directory") }
        let data = agentHome()
        let image = data.appendingPathComponent("agent.nfs").path
        guard !project.contains(":"), !image.contains(":") else { fail("mount paths cannot contain colons") }
        guard readableImage(data.appendingPathComponent("agent.nfs")) else {
            fail("missing, empty or unreadable agent image at " + image + ". " + agentSetupHint)
        }
        let provider = prefix.appendingPathComponent("libexec/nano-borderguard").path
        let command = [provider, "--capture", "off", "--sessions", data.appendingPathComponent("workload-sessions").path,
                       "gateway", runner.path, "--bundled", "--workload-argv", "--nanofs", image + ":/:overlay",
                       "--guest-tmpfs", "/tmp", "--mount", project + ":/workspace:ro",
                       "@gateway", "--", "HOME=/root", "IS_SANDBOX=1",
                       "/usr/bin/python3", "/linux/service/guest.py", "/bin/bash", "-c",
                       "cd /workspace && exec \"$@\"", "workload"] + Array(args)
        var argv = command.map { strdup($0) } + [nil]
        execv(provider, &argv)
        fail("cannot execute " + provider + ": " + String(cString: strerror(errno)))
    default:
        // Preserve the low-level runner interface, including Borderguard's --http.
        return arguments
    }
}
#endif
