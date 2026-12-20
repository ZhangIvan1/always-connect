import Foundation

/// Background-service bridge. The caller passes the service's trusted support
/// directory and records only the actual peer of an established session.
enum LoginGatewayCache {
    static func lookup(in supportDir: URL, target: GatewayAddress) -> [String] {
        read(in: supportDir, target: target) ?? []
    }

    static func read(in supportDir: URL, target: GatewayAddress) -> [String]? {
        guard let raw = ac_login_cache_lookup(supportDir.path, target.host, target.port) else { return nil }
        defer { ac_login_cache_freeString(raw) }
        return String(cString: raw).split(separator: ",").map(String.init)
    }

    @discardableResult
    static func rememberConnected(in supportDir: URL, target: GatewayAddress, peer: String) -> Bool {
        ac_login_cache_remember(supportDir.path, target.host, target.port, peer)
    }

    /// Parses a prepared candidate (`<ip>` or `<ip>@<landing-host[:port]>`).
    /// Any redirected landing host must stay on `defaultTarget.port`.
    static func parsePreparedCandidate(_ candidate: String, defaultTarget: GatewayAddress,
                                       isValidPeer: (String) -> Bool) -> (peer: String, target: GatewayAddress)? {
        let parts = candidate.split(separator: "@", maxSplits: 2, omittingEmptySubsequences: false)
        guard let first = parts.first, parts.count <= 2 else { return nil }
        let peer = String(first)
        guard isValidPeer(peer) else { return nil }
        guard parts.count == 2 else { return (peer, defaultTarget) }
        guard let landing = GatewayAddress(String(parts[1])), landing.port == defaultTarget.port else { return nil }
        return (peer, landing)
    }
}

@_silgen_name("ac_login_cache_lookup")
private func ac_login_cache_lookup_c32(_ directory: UnsafePointer<CChar>, _ host: UnsafePointer<CChar>, _ port: UInt32) -> UnsafeMutablePointer<CChar>?
/// Bool and 8/16-bit values cross to Rust as 32-bit integers (DESIGN.md §79.5).
private func ac_login_cache_lookup(_ directory: UnsafePointer<CChar>, _ host: UnsafePointer<CChar>, _ port: UInt16) -> UnsafeMutablePointer<CChar>? { ac_login_cache_lookup_c32(directory, host, UInt32(port)) }
@_silgen_name("ac_login_cache_remember")
private func ac_login_cache_remember_c32(_ directory: UnsafePointer<CChar>, _ host: UnsafePointer<CChar>, _ port: UInt32, _ address: UnsafePointer<CChar>) -> Bool
/// Bool and 8/16-bit values cross to Rust as 32-bit integers (DESIGN.md §79.5).
private func ac_login_cache_remember(_ directory: UnsafePointer<CChar>, _ host: UnsafePointer<CChar>, _ port: UInt16, _ address: UnsafePointer<CChar>) -> Bool { ac_login_cache_remember_c32(directory, host, UInt32(port), address) }
@_silgen_name("ac_string_free")
private func ac_login_cache_freeString(_ text: UnsafeMutablePointer<CChar>)
