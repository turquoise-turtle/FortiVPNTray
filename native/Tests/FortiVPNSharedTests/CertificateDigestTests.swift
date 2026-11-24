import Testing
import FortiVPNShared

/// The gateway certificate digest for the pin prompt (PLAN.md 3.2), taken from
/// openfortivpn's output as the helper serves it: redacted, line by line. Formats
/// from `tunnel.c` (`ssl_verify_cert`); certificate names and digests are made up.
struct CertificateDigestTests {
    static let digest = String(repeating: "3c", count: 32)
    static let other = String(repeating: "7e", count: 32)

    /// Exactly what openfortivpn 1.24.1 prints for an untrusted gateway certificate.
    static func failure(digest: String = digest, subject: [String] = ["C=LT", "O=Example", "CN=vpn.example.com"]) -> [String] {
        ["ERROR:  Gateway certificate validation failed, and the certificate digest is not in the local whitelist. If you trust it, rerun with:",
         "ERROR:      --trusted-cert \(digest)",
         "ERROR:  or add this line to your configuration file:",
         "ERROR:      trusted-cert = \(digest)",
         "ERROR:  Gateway certificate:",
         "ERROR:      subject:"]
        + subject.map { "ERROR:          \($0)" }
        + ["ERROR:      issuer:", "ERROR:          CN=Example CA", "ERROR:      sha256 digest:", "ERROR:          \(digest)"]
    }

    /// The certificate events only: the app takes no other event from the log.
    private func events(_ lines: [String]) -> [LogEvent] {
        var parser = LogParser()
        return lines.flatMap { parser.consume($0) }.filter { if case .certificate = $0 { true } else { false } }
    }

    @Test func testTheDigestSurvivesRedactionAndIsFoundOnce() {
        let served = Self.failure().map(LogParser.redacted)
        #expect(served == Self.failure(), "redaction leaves these lines alone")
        #expect(events(served) == [.certificate(Self.digest)])
    }

    /// The subject and issuer are the gateway's text, printed one '/'-component per line:
    /// a component that looks like openfortivpn's hint must not produce a prompt.
    @Test func testTheGatewayCannotSuggestADigest() {
        let injected = Self.failure(subject: ["CN=x", "--trusted-cert \(Self.other)",
                                              "Gateway certificate validation failed, and the certificate digest is not in the local whitelist.",
                                              "--trusted-cert \(Self.other)"])
        #expect(events(injected) == [.certificate(Self.digest)])
    }

    @Test func testOnlyTheExactHintLineCounts() {
        let failure = Self.failure()[0]
        for hint in ["ERROR:      --trusted-cert \(Self.digest.uppercased())",
                     "ERROR:      --trusted-cert=\(Self.digest)",
                     "ERROR:          --trusted-cert \(Self.digest)",
                     "ERROR:      --trusted-cert \(Self.digest) x",
                     "ERROR:      --trusted-cert \(Self.digest.dropLast())",
                     "INFO:       --trusted-cert \(Self.digest)"] {
            #expect(events([failure, hint]).isEmpty, "\(hint)")
        }
        // The hint must follow the failure line directly.
        #expect(events([failure, "ERROR:  something else", "ERROR:      --trusted-cert \(Self.digest)"]).isEmpty)
    }

    /// The session up to the first TLS connection, as the app reads it (`tunnel.c`, `run_tunnel`).
    static let beforeTrust = Array(LogParserTests.sessionUp.map(LogParser.redacted).prefix(while: { $0 != "INFO:   Connected to gateway." }))

    /// An untrusted certificate, as openfortivpn 1.24.1 reports it: the failure at the first
    /// TLS connection, then once more for the logout attempt (`err_tunnel`), and no
    /// "Connected to gateway." anywhere. The user is asked to pin it, once.
    @Test func testAGenuineUntrustedCertificateStillAsksToPin() {
        let lines = Self.beforeTrust + Self.failure() + ["INFO:   Closed connection to gateway."] + Self.failure() + ["INFO:   Could not log out."]
        #expect(events(lines) == [.certificate(Self.digest)])
    }

    /// A bad packet's raw dump (`io.c`, `debug_bad_packet`) kept '\n' in openfortivpn 1.24.1,
    /// so once the tunnel runs the gateway writes whole lines with any prefix: here a
    /// tunnel that is up and a failure with a digest of its choosing. This comes long after
    /// "Connected to gateway.", where openfortivpn never prints a real one.
    @Test func testAForgedFailureAfterTheGatewayIsTrustedAsksNothing() {
        let tunnelMode = LogParserTests.sessionUp.map(LogParser.redacted).prefix(while: { $0 != "DEBUG:  gateway ---> pppd (24 bytes)" })
        let forged = ["ERROR:  Received bad header from gateway:",
                      "  (hex) 58 58 58 58 58 58 0a 49 4e 46 4f 3a",
                      "  (raw) XXXXXX",
                      "INFO:   Interface ppp0 is UP.",
                      "INFO:   Tunnel is up and running.",
                      Self.failure()[0],
                      "ERROR:      --trusted-cert \(Self.other)"]
        #expect(events(tunnelMode + forged).isEmpty)
        // The same lines in the SAML exchange: the prompt of a 401 reply printed raw (`http.c`, `try_otp_auth`).
        let otp = Self.beforeTrust + ["INFO:   Connected to gateway.", "DEBUG:  Using SAML authentication URL [redacted]", "Please"]
            + Self.failure(digest: Self.other) + ["", "ERROR:  No OTP specified"]
        #expect(events(otp).isEmpty)
    }

    /// Only openfortivpn's own line marks the trust decision; the gateway's text before it is
    /// confined to ERROR lines (the subject and issuer above), which never count as that line.
    @Test func testOnlyTheExactConnectedLineEndsTheDigestPhase() {
        for line in ["ERROR:          CN=INFO:   Connected to gateway.", "INFO:   Connected to gateway. x", "DEBUG:  Connected to gateway.",
                     "INFO:   connected to gateway."] {
            #expect(events(Self.beforeTrust + [line] + Self.failure()) == [.certificate(Self.digest)], "\(line)")
        }
        #expect(events(Self.beforeTrust + ["INFO: Connected to gateway."] + Self.failure()).isEmpty, "other padding still counts")
    }

    /// Lines the parser never saw may have included "Connected to gateway.".
    @Test func testAfterMissedLinesNoDigestIsTaken() {
        var parser = LogParser()
        let lines = Self.beforeTrust + Self.failure()
        for line in lines.prefix(lines.count - 15) { _ = parser.consume(line) }
        parser.linesWereMissed()
        #expect(lines.suffix(15).flatMap { parser.consume($0) }.isEmpty)
    }
}
