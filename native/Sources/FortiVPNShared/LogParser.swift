import Foundation

public enum LogEvent: Equatable, Sendable {
    case connected(String), saml(URL), certificate(String)
}

public struct LogParser {
    public private(set) var dnsServers: [String] = []
    public private(set) var dnsSuffixes: [String] = []
    public private(set) var localIP: String?
    public private(set) var lastError: String?
    /// Set by openfortivpn's failure line; only the line right after it may carry the digest.
    private var digestLineNext = false
    /// openfortivpn has decided to trust the gateway (or the parser can no longer tell):
    /// no digest is taken from here on.
    public private(set) var gatewayTrusted = false
    /// openfortivpn has read the gateway's configuration and started the tunnel: the
    /// resolvers and suffixes are complete. In tunnel mode the gateway can write whole
    /// lines of its own (a bad packet's raw dump), so nothing there changes them.
    private var tunnelStarted = false
    /// openfortivpn said the tunnel is up: the local address is final too.
    private var tunnelUp = false
    /// openfortivpn has the SAML session id and contacts the gateway (`main.c` runs the tunnel
    /// only after the login listener returned): the login page has done its job.
    public private(set) var signInReceived = false
    private var reportedCertificates: Set<String> = []
    /// Gateway-pushed suffixes kept at most (decision log, 3.1 fix).
    public static let maxDNSSuffixes = 16
    public init() {}

    /// Whether `line` is openfortivpn's log line once the tunnel is up (`tunnel.c`,
    /// `on_ppp_if_up`), whole: its ERROR lines repeat text from outside, so the words
    /// elsewhere mean nothing. The padding after the level is openfortivpn's to change.
    public static func isTunnelUpLine(_ line: String) -> Bool {
        line.range(of: #"^INFO:\s+Tunnel is up and running\.$"#, options: .regularExpression) != nil
    }

    /// openfortivpn's lines once the configuration is read (`tunnel.c`, `run_tunnel`, steps 4 and 5).
    static func isTunnelStartLine(_ line: String) -> Bool {
        line.range(of: #"^DEBUG:\s+(Establishing the tunnel|Switch to tunneling mode)$"#, options: .regularExpression) != nil
    }

    /// Reads one line. The only event it raises is `.certificate`: whether the session is
    /// connected comes from the helper's own check, and the login URL from the helper's
    /// request, never from a line the gateway may have written.
    public mutating func consume(_ line: String) -> [LogEvent] {
        var events: [LogEvent] = []
        if line.contains("ERROR:") { lastError = Self.redacted(line) }
        if !tunnelStarted, let ip = Self.capture(#"Found dns server ([0-9.]+)"#, line), Validation.ipv4(ip), !dnsServers.contains(ip) {
            dnsServers.append(ip)
        }
        // openfortivpn prints the gateway's whole `domain=` value (`http.c`), so a list of
        // suffixes arrives in one line, separated by ';' (and possibly spaces).
        if !tunnelStarted, let suffixes = Self.capture(#"Found dns suffix (.*?)(?: in xml config)?$"#, line) {
            for suffix in suffixes.split(whereSeparator: { $0 == ";" || $0 == "," || $0.isWhitespace }).map(String.init)
            where dnsSuffixes.count < Self.maxDNSSuffixes && Validation.hostname(suffix) && !dnsSuffixes.contains(suffix) {
                dnsSuffixes.append(suffix)
            }
        }
        // openfortivpn prints the address once, as the gateway assigns it (`io.c`); the first one stays.
        if localIP == nil, !tunnelUp {
            for pattern in [#"Got addresses: \[([0-9.]+)\]"#, #"local\s+IP address\s+([0-9.]+)"#, #"local IP is\s+([0-9.]+)"#] {
                if let ip = Self.capture(pattern, line), Validation.ipv4(ip) {
                    localIP = ip
                    break
                }
            }
        }
        if line.range(of: #"^(DEBUG:\s+Resolving gateway host ip|INFO:\s+Connected to gateway\.)$"#, options: .regularExpression) != nil {
            signInReceived = true
        }
        if Self.isTunnelStartLine(line) { tunnelStarted = true }
        if Self.isTunnelUpLine(line) {
            tunnelStarted = true
            tunnelUp = true
        }
        // openfortivpn (`tunnel.c`, `ssl_verify_cert`) prints the failure line, then at once
        // "    --trusted-cert <digest>". The certificate's subject and issuer follow, one
        // component per line and split at '/', so the gateway controls those lines: only
        // the exact line straight after the failure line, at its exact indent, is taken.
        // openfortivpn prints that pair only when it does not trust the certificate, and then
        // ends without "Connected to gateway." After that line the gateway can write whole
        // lines of its own (a bad packet's raw dump, the OTP prompt), so a pair there is forged.
        if digestLineNext {
            digestLineNext = false
            if !gatewayTrusted, let digest = Self.capture(#"^ERROR:      --trusted-cert ([0-9a-f]{64})$"#, line), Validation.digest(digest),
               reportedCertificates.insert(digest).inserted {
                events.append(.certificate(digest))
            }
        }
        if line.hasPrefix("ERROR:  Gateway certificate validation failed, and the certificate digest is not in the local whitelist.") {
            digestLineNext = true
        }
        if line.range(of: #"^INFO:\s+Connected to gateway\.$"#, options: .regularExpression) != nil { gatewayTrusted = true }
        return events
    }
    /// Lines of the session were lost before they reached the parser (the helper's log
    /// dropped them), so "Connected to gateway." may be among them: no digest is taken any more.
    public mutating func linesWereMissed() {
        gatewayTrusted = true
        digestLineNext = false
    }
    public func effectiveDNS(fallback: [String]) -> [String] {
        // Never mix public resolvers into a VPN-provided split-DNS configuration.
        dnsServers.isEmpty ? fallback : dnsServers
    }
    /// Secrets that run to the end of the line. openfortivpn `-v` prints
    /// `Cookie: SVPNCOOKIE=…` and `Using SAML authentication URL /remote/saml/auth_id?id=…`
    /// (spikes/openfortivpn-config/FINDINGS.md, section 3); a cookie can carry further
    /// `; name=value` parts, so everything after the prefix goes.
    private static let restOfLine: [(pattern: String, template: String)] = [
        (#"(?i)(cookie\s*:).*"#, "$1 [redacted]"),
        (#"(?i)(SVPNCOOKIE).*"#, "$1=[redacted]"),
        (#"(?i)(SAML authentication URL).*"#, "$1 [redacted]"),
        (#"(?i)(/remote/saml/auth_id).*"#, "$1 [redacted]"),
    ]

    public static func redacted(_ line: String) -> String {
        var text = line
        for rule in restOfLine {
            text = text.replacingOccurrences(of: rule.pattern, with: rule.template, options: .regularExpression)
        }
        for pattern in [#"(?i)(password|passwd|cookie|authorization|token|SAMLResponse)\s*[:=]\s*(?!\[redacted\])\S+"#, #"https?://[^\s]+"#] {
            text = text.replacingOccurrences(of: pattern, with: "[redacted]", options: .regularExpression)
        }
        return text
    }
    public static func capture(_ pattern: String, _ line: String) -> String? {
        guard let regex = try? NSRegularExpression(pattern: pattern), let match = regex.firstMatch(in: line, range: NSRange(line.startIndex..., in: line)), let range = Range(match.range(at: 1), in: line) else { return nil }
        return String(line[range])
    }
}
