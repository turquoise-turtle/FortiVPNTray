import Testing
import Foundation
import FortiVPNShared
@testable import FortiVPNHelper

/// openfortivpn 1.24.2 waits for the SAML sign-in with five 10-second attempts, and every
/// connection to its listener uses one up (`http_server.c`); a connection that sends nothing
/// holds it with no limit, and one that hangs up early ends it by SIGPIPE. The lines are
/// openfortivpn's own, as the audit rig captured them; fake processes only.
struct LoginWaitTests {
    private let request = try! ConnectRequest(host: "vpn.example.com", port: 443)

    private var waitStarts: [String] {
        ["INFO:   Listening for SAML login on port 8020", "INFO:   Authenticate at '\(SessionController.samlStartURL(for: request))'"]
    }

    private static let refused = ["DEBUG:  Incoming HTTP connection", "INFO:   Processing HTTP SAML request", "ERROR:  Bad request", "WARN:   Failed to process request"]
    private static let gaveUp = ["DEBUG:  Timeout listening for incoming HTTP connection reached",
                                 "ERROR:  Finally failed to retrieve SAML authentication token", "ERROR:  Failed to retrieve SAML cookie from HTTP"]
    private static let signedIn = ["DEBUG:  Incoming HTTP connection", "INFO:   Processing HTTP SAML request",
                                   "DEBUG:  Resolving gateway host ip", "DEBUG:  Establishing TLS connection"]

    private func run(_ lines: [String], exit: ChildExit) throws -> String? {
        let harness = try Harness()
        let id = try harness.sessions.connect(request)
        for line in lines { harness.launcher.send(.output(line), to: id) }
        harness.launcher.send(.exited(exit), to: id)
        return harness.sessions.status().lastError
    }

    @Test func testALoginThatNeverArrivedSaysSo() throws {
        #expect(try run(waitStarts + Self.gaveUp, exit: .status(1)) == LoginWait.tooSlow)
    }

    @Test func testRefusedRequestsAreCounted() throws {
        let one = try run(waitStarts + Self.refused + Self.gaveUp, exit: .status(1))
        #expect(one?.contains("got 1 request that was not a sign-in") == true, "\(one ?? "")")
        let three = try run(waitStarts + Self.refused + Self.refused + ["ERROR:  Bad request: Connection reset by peer"] + Self.gaveUp, exit: .status(1))
        #expect(three?.contains("got 3 requests that were not a sign-in") == true, "\(three ?? "")")
    }

    @Test func testAHangUpDuringTheWaitSaysSo() throws {
        #expect(try run(waitStarts + Self.refused, exit: .signal(SIGPIPE)) == LoginWait.cutOff)
    }

    /// After the sign-in openfortivpn ignores SIGPIPE, the gateway writes into the log, and
    /// these lines mean nothing about the login: the plain exit stays.
    @Test func testOutsideTheWaitTheExitIsPlain() throws {
        #expect(try run(waitStarts + Self.signedIn, exit: .signal(SIGPIPE)) == "openfortivpn was ended by signal 13.")
        #expect(try run(waitStarts + Self.signedIn + Self.refused + Self.gaveUp, exit: .status(1)) == "openfortivpn exited with status 1.")
        #expect(try run(Self.refused + Self.gaveUp, exit: .status(1)) == "openfortivpn exited with status 1.", "no login URL printed")
        #expect(try run(waitStarts + Self.refused, exit: .status(1)) == "openfortivpn exited with status 1.", "it never said it gave up")
    }

    /// A connection that sends nothing holds openfortivpn's read: the helper ends the session.
    @Test func testAWaitThatOutlastsTheCheckEndsTheSession() throws {
        let harness = try Harness(loginCheck: LoginCheck(timeout: 0.2))
        let id = try harness.sessions.connect(request)
        for line in waitStarts + ["DEBUG:  Incoming HTTP connection", "INFO:   Processing HTTP SAML request"] {
            harness.launcher.send(.output(line), to: id)
        }
        #expect(harness.sessions.status().state == .connecting)
        #expect(eventually { harness.sessions.status() == HelperStatus(lastError: LoginWait.stalled) })
        #expect(harness.launcher.stops == 1 && harness.launcher.running.isEmpty)
        #expect(try harness.saved() == nil)
    }

    @Test func testTheCheckLeavesASignedInSessionAlone() throws {
        let harness = try Harness(loginCheck: LoginCheck(timeout: 0.2))
        let id = try harness.sessions.connect(request)
        for line in waitStarts + Self.signedIn { harness.launcher.send(.output(line), to: id) }
        usleep(400_000)
        #expect(harness.sessions.status().state == .connecting)
        harness.launcher.comeUp(id)
        usleep(400_000)
        #expect(harness.sessions.status().state == .connected)
        #expect(harness.launcher.stops == 0)
    }

    /// The URL line again (or a later session's deadline) changes nothing; nor does a
    /// deadline once the user disconnected.
    @Test func testTheCheckRunsOncePerSessionAndNotAfterADisconnect() throws {
        let harness = try Harness(loginCheck: LoginCheck(timeout: 0.2))
        let first = try harness.sessions.connect(request)
        for line in waitStarts { harness.launcher.send(.output(line), to: first) }
        harness.sessions.disconnect()
        let second = try harness.sessions.connect(request)
        usleep(400_000)
        #expect(harness.sessions.status().sessionID == second && harness.sessions.status().state == .connecting)
        #expect(harness.launcher.stops == 1)
    }

    @Test func testTheWaitFollowsOnlyItsOwnLines() {
        var wait = LoginWait()
        wait.consume("ERROR:  Bad request")
        #expect(wait == LoginWait(), "not started")
        wait.started = true
        for line in ["ERROR:          Bad request", "ERROR:  Bad request x", "INFO:   Bad request", "ERROR:  Finally failed to retrieve SAML authentication token."] {
            wait.consume(line)
        }
        #expect(wait.refused == 1 && !wait.gaveUp, "the padding after the level is openfortivpn's to change; the message is exact")
        wait.consume("INFO:   Connected to gateway.")
        #expect(!wait.waiting)
        wait.consume("ERROR:  Finally failed to retrieve SAML authentication token")
        #expect(!wait.gaveUp)
    }
}
