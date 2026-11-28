import Foundation
import FortiVPNShared

/// How long the helper lets openfortivpn wait for the SAML sign-in, from when it printed
/// the login URL.
struct LoginCheck: Sendable {
    let timeout: TimeInterval

    /// openfortivpn 1.24.2 gives up by itself after about 50 seconds, but a connection to its
    /// login listener that sends nothing holds it with no limit (the read has no timeout).
    /// Six minutes leaves room for a slow multi-factor sign-in under any later openfortivpn
    /// that waits longer.
    static let production = LoginCheck(timeout: 360)
}

/// What the helper saw of openfortivpn's wait for the SAML sign-in (`http_server.c`,
/// `wait_for_http_request`), so that a login that never arrived ends with a message that
/// says so. Only lines from the wait count: until openfortivpn leaves it, the gateway has
/// not been contacted, so every line is openfortivpn's own.
struct LoginWait: Equatable, Sendable {
    /// openfortivpn printed the login URL and listens for the sign-in.
    var started = false
    /// openfortivpn left the wait: it has the session id and contacts the gateway.
    var over = false
    /// Requests the listener refused, each of which used up one of its attempts.
    var refused = 0
    /// openfortivpn said it stopped waiting.
    var gaveUp = false

    /// Whether openfortivpn is still waiting for the sign-in.
    var waiting: Bool { started && !over }

    mutating func consume(_ line: String) {
        guard waiting else { return }
        if Self.matches(#"^DEBUG:\s+Resolving gateway host ip$"#, line) || Self.matches(#"^INFO:\s+Connected to gateway\.$"#, line) {
            over = true
        } else if Self.matches(#"^ERROR:\s+(Bad request(: .+)?|Bad request format|Bad request id|Invalid id format)$"#, line) {
            refused += 1
        } else if Self.matches(#"^ERROR:\s+Finally failed to retrieve SAML authentication token$"#, line) {
            gaveUp = true
        }
    }

    /// What to tell the user when openfortivpn ended this way, or nil for the plain exit.
    func endMessage(for exit: ChildExit) -> String? {
        if exit == .signal(SIGPIPE), waiting { return Self.cutOff }
        guard gaveUp else { return nil }
        guard refused > 0 else { return Self.tooSlow }
        return "openfortivpn stopped waiting for the sign-in. Its login listener also got \(refused) " +
            (refused == 1 ? "request that was not a sign-in" : "requests that were not a sign-in") +
            ", from a browser or another program on this Mac, and each used up one of its attempts. Connect again."
    }

    static let tooSlow = "openfortivpn stopped waiting for the sign-in before it was completed (openfortivpn 1.24.2 waits about 50 seconds). " +
        "Connect again and finish the sign-in within that time."
    /// openfortivpn 1.24.2 ignores SIGPIPE only once the sign-in is done, so a client that
    /// hangs up before reading the listener's reply ends it.
    static let cutOff = "openfortivpn ended while waiting for the sign-in: a connection to its login listener, from a browser or another " +
        "program on this Mac, closed before openfortivpn could answer. Connect again."
    static let stalled = "The sign-in did not reach openfortivpn in time, so the helper ended the session. If the login page stopped loading, " +
        "another connection to openfortivpn's login listener may have held it up. Connect again."

    private static func matches(_ pattern: String, _ line: String) -> Bool {
        line.range(of: pattern, options: .regularExpression) != nil
    }
}
