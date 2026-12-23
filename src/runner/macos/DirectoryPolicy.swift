import Darwin
import Foundation

enum Access: String, Decodable {
    case see, read, write, create, delete

    func implies(_ other: Access) -> Bool {
        switch other {
        case .see: return true
        case .read: return self != .see
        case .write: return self == .write || self == .create || self == .delete
        default: return self == other
        }
    }
}

struct DirectoryPolicy: Decodable {
    struct Rule: Decodable {
        let pattern: String
        let allow: [Access]?
        let deny: [Access]?

        // A ** component can consume zero or more names. Keep only the
        // reachable positions to avoid backtracking through repeated globs.
        func matches(_ path: [String]) -> Bool {
            var positions: Set<Int> = [0]
            for part in pattern.split(separator: "/", omittingEmptySubsequences: false) {
                guard let first = positions.min() else { return false }
                if part == "**" {
                    positions = Set(first...path.count)
                } else {
                    let glob = String(part).precomposedStringWithCanonicalMapping
                    positions = Set(positions.compactMap { i in
                        guard i < path.count, fnmatch(glob, path[i].precomposedStringWithCanonicalMapping, FNM_NOESCAPE) == 0 else { return nil }
                        return i + 1
                    })
                }
            }
            return positions.contains(path.count)
        }
    }

    let target: String
    let prefix: String
    let host: [Rule]
    let session: [Rule]

    private func permits(_ rules: [Rule], _ path: [String], _ access: Access) -> Bool {
        var granted = false
        for rule in rules where rule.matches(path) {
            if rule.deny?.contains(where: { access.implies($0) }) == true { return false }
            if rule.allow?.contains(where: { $0.implies(access) }) == true { granted = true }
        }
        return granted
    }

    // Selecting a deeper source must not skip a hidden ancestor.
    func rootDenials() -> [String] {
        var layers = denied(.see, [])
        let parts = prefix.split(separator: "/").map(String.init)
        for end in parts.indices.dropFirst() where !permits(host, Array(parts[..<end]), .see) {
            if !layers.contains("host") { layers.append("host") }
            break
        }
        return layers
    }

    func denied(_ access: Access, _ path: [String]) -> [String] {
        var result: [String] = []
        if !permits(host, prefix.split(separator: "/").map(String.init) + path, access) { result.append("host") }
        if !permits(session, path, access) { result.append("session") }
        return result
    }

    func report(_ access: Access, _ path: [String], _ layers: [String], to events: FileHandle?) {
        guard let events else { return }
        let event: [String: Any] = ["type": "access_denied", "operation": access.rawValue,
            "path": ([target] + path).joined(separator: "/"), "denied_by": layers]
        if var data = try? JSONSerialization.data(withJSONObject: event) {
            data.append(10)
            try? events.write(contentsOf: data)
        }
    }
}
