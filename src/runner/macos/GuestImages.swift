import Foundation

let traceBundle = getenv("NANO_BUNDLE_TRACE") != nil
private let copyBundle = ProcessInfo.processInfo.environment["NANO_BUNDLE_COPY"] == "1"

func traceBoot(_ message: @autoclosure () -> String) {
    guard traceBundle || helloWatch != nil else { return }
    let stage = message()
    helloWatch?.record(stage)
    if traceBundle { fputs("nano: " + stage + "\n", stderr) }
}

// dyld maps __GUEST directly from the signed executable. Mach-O section
// headers are the image directory. Loose development builds have none.
func guestImage(_ section: String) -> Data {
    var size: UInt = 0
    guard let address = nano_payload(section, &size), size > 0, size <= Int.max,
          Int(bitPattern: address) % pageSize == 0 else {
        fail("missing or unaligned bundled image \(section)")
    }
    return Data(bytesNoCopy: address, count: Int(size), deallocator: .none)
}

// The caller owns this range in a fresh reservation before stage-2 mapping.
// Only full pages from bundled images can replace the backing. Copy partial
// pages so no adjacent bytes of the executable enter the VM.
func installBytes(_ bytes: Data, at destination: UnsafeMutableRawPointer, payload: String? = nil) {
    if bytes.isEmpty { return }
    bytes.withUnsafeBytes { buffer in
        let source = buffer.baseAddress!
        var whole = 0
        if payload != nil && !copyBundle && Int(bitPattern: source) % pageSize == 0 && Int(bitPattern: destination) % pageSize == 0 {
            whole = bytes.count - bytes.count % pageSize
            if whole > 0 {
                let result = nano_private_pages(destination, source, whole)
                guard result == KERN_SUCCESS else { fail("mapping bundled pages failed (\(result))") }
            }
        }
        if whole < bytes.count {
            destination.advanced(by: whole).copyMemory(from: source.advanced(by: whole), byteCount: bytes.count - whole)
        }
        if let payload { traceBoot("\(payload) mapped \(whole) of \(bytes.count) guest bytes") }
    }
}

func hasServerImage(_ file: String, section: String) -> Bool {
    if bundled {
        var size: UInt = 0
        return nano_payload(section, &size) != nil && size > 0
    }
    let directory = URL(fileURLWithPath: CommandLine.arguments[0]).deletingLastPathComponent()
    return FileManager.default.fileExists(atPath: directory.appendingPathComponent(file).path)
}

func serverImage(_ file: String, section: String) -> Data {
    if bundled { return guestImage(section) }
    let directory = URL(fileURLWithPath: CommandLine.arguments[0]).deletingLastPathComponent()
    guard let image = try? Data(contentsOf: directory.appendingPathComponent(file)) else {
        fail("cannot read \(file) beside runner")
    }
    return image
}
