import Testing
import Foundation
import FortiVPNShared
@testable import FortiVPNHelper

/// "Tunnel up" is openfortivpn's word, and after the TLS trust decision a gateway can write
/// whole lines into openfortivpn 1.24.1's output: a bad packet's raw dump (`io.c`,
/// `debug_bad_packet`) and a 401 reply's OTP prompt (`http.c`) keep '\n'. The helper reports
/// connected only once it sees the session's own pppd and a new ppp interface. Fake
/// processes and network only; addresses are examples.
struct TunnelConfirmationTests {
    private let request = try! ConnectRequest(host: "vpn.example.com", port: 443)

    /// What a gateway wrote through the raw dump in the audit's run, line for line, ending
    /// in the event the launcher reports for the forged tunnel-up line.
    private func sendForgedTunnelUp(_ harness: Harness, _ id: String, interface: String = "ppp0") {
        for line in ["ERROR:  Received bad header from gateway:", "  (hex) 58 58 58 58 58 58 0a 49 4e 46 4f 3a", "",
                     "  (raw) XXXXXX", "INFO:   Interface \(interface) is UP.", "INFO:   Tunnel is up and running."] {
            harness.launcher.send(.output(line), to: id)
        }
        harness.launcher.send(.tunnelUp, to: id)
    }

    private func setsDNS(_ network: FakeNetwork) -> Bool {
        network.calls.contains { if case .setDNS = $0 { return true } else { return false } }
    }

    @Test func testAForgedTunnelUpWithoutATunnelIsNeverConnected() throws {
        let harness = try Harness()
        let id = try harness.sessions.connect(request)
        harness.launcher.send(.output("DEBUG:  Found dns server 192.0.2.53 in xml config"), to: id)
        harness.launcher.send(.output("DEBUG:  Switch to tunneling mode"), to: id)
        sendForgedTunnelUp(harness, id)
        // The check ran out: the session is over, it never counted as connected.
        #expect(harness.sessions.status() == HelperStatus(lastError: SessionController.tunnelNotConfirmed))
        #expect(!setsDNS(harness.network))
        #expect(harness.launcher.stops == 1 && harness.launcher.running.isEmpty, "the child was stopped")
        #expect(try harness.saved() == nil)
    }

    /// The same lines from the OTP prompt, in the SAML exchange: no pppd exists yet.
    @Test func testAForgedTunnelUpDuringTheLoginIsNeverConnected() throws {
        let harness = try Harness()
        let id = try harness.sessions.connect(request)
        for line in ["INFO:   Connected to gateway.", "DEBUG:  Using SAML authentication URL /remote/saml/auth_id?id=x", "Please"] {
            harness.launcher.send(.output(line), to: id)
        }
        sendForgedTunnelUp(harness, id)
        #expect(harness.sessions.status().lastError == SessionController.tunnelNotConfirmed)
        #expect(!setsDNS(harness.network))
    }

    /// Another VPN's ppp0 was up before the session. A line naming it does not make it the
    /// session's: not for "connected", and not for cleanup, which would otherwise put the
    /// default route back while that VPN holds it.
    @Test func testAnInterfaceThatWasThereBeforeIsNotTheSessions() throws {
        let network = FakeNetwork(interfaces: [PPPInterface(name: "ppp0", isUp: true, ipv4: "203.0.113.9")])
        let harness = try Harness(network: network)
        let id = try harness.sessions.connect(request)
        harness.processes.spawn(TunnelCleanup.pppdPath, parent: try #require(harness.launcher.child(of: id)).pid)
        harness.network.currentDefaultRoute = DefaultRoute(gateway: nil, interface: "ppp0")
        harness.launcher.send(.output("INFO:   Interface ppp0 is UP."), to: id)
        #expect(try harness.saved()?.interface == nil)
        harness.launcher.send(.tunnelUp, to: id)
        #expect(harness.sessions.status().lastError == SessionController.tunnelNotConfirmed)
        #expect(!harness.network.calls.contains(.replaceDefaultRoute("192.0.2.1")))
        #expect(!setsDNS(harness.network))
    }

    /// Both halves are needed: the recorded pppd running, and a new interface that is up
    /// and has an address.
    @Test func testATunnelNeedsThePPPDAndAnInterfaceThatIsUp() throws {
        let noPPPD = try Harness()
        let first = try noPPPD.sessions.connect(request)
        noPPPD.network.bringUp("ppp0", address: "192.0.2.200")
        noPPPD.launcher.send(.output("INFO:   Interface ppp0 is UP."), to: first)
        noPPPD.launcher.send(.tunnelUp, to: first)
        #expect(noPPPD.sessions.status().lastError == SessionController.tunnelNotConfirmed)

        for interface in [PPPInterface(name: "ppp0", isUp: false, ipv4: "192.0.2.200"), PPPInterface(name: "ppp0", isUp: true, ipv4: nil)] {
            let harness = try Harness()
            let id = try harness.sessions.connect(request)
            harness.processes.spawn(TunnelCleanup.pppdPath, parent: try #require(harness.launcher.child(of: id)).pid)
            harness.network.interfaces = [interface]
            harness.launcher.send(.output("INFO:   Interface ppp0 is UP."), to: id)
            harness.launcher.send(.tunnelUp, to: id)
            #expect(harness.sessions.status().lastError == SessionController.tunnelNotConfirmed, "\(interface)")
        }

        // A pppd that is not openfortivpn's child does not count either.
        let stranger = try Harness()
        let id = try stranger.sessions.connect(request)
        stranger.processes.spawn(TunnelCleanup.pppdPath)
        stranger.network.bringUp("ppp0", address: "192.0.2.200")
        stranger.launcher.send(.tunnelUp, to: id)
        #expect(stranger.sessions.status().lastError == SessionController.tunnelNotConfirmed)
    }

    /// With ppp0 taken before the session, the session's tunnel is the new ppp1, whatever
    /// an earlier forged line named; the address shown is the interface's own, not one
    /// from a forged "Got addresses" line.
    @Test func testTheSessionsInterfaceIsTheNewOne() throws {
        let network = FakeNetwork(interfaces: [PPPInterface(name: "ppp0", isUp: true, ipv4: "203.0.113.9")])
        let harness = try Harness(network: network)
        let id = try harness.sessions.connect(request)
        harness.launcher.send(.output("INFO:   Got addresses: [203.0.113.77], ns [0.0.0.0, 0.0.0.0]"), to: id)
        harness.launcher.send(.output("INFO:   Interface ppp7 is UP."), to: id)
        harness.launcher.comeUp(id, interface: "ppp1", address: "192.0.2.200")
        let status = harness.sessions.status()
        #expect(status.state == .connected && status.interface == "ppp1" && status.vpnIP == "192.0.2.200")
        #expect(try harness.saved()?.interface == "ppp1")
    }

    /// The line can come before the system shows the tunnel; the helper waits for it, boundedly.
    @Test func testATunnelThatComesUpDuringTheWaitIsConnected() throws {
        let harness = try Harness(tunnelCheck: TunnelCheck(timeout: 10, interval: 0.01))
        let id = try harness.sessions.connect(request)
        let launcher = harness.launcher
        let waiting = onThread { launcher.send(.tunnelUp, to: id) }
        usleep(100_000)
        #expect(harness.sessions.status().state == .connecting)
        harness.processes.spawn(TunnelCleanup.pppdPath, parent: try #require(launcher.child(of: id)).pid)
        harness.network.bringUp("ppp0", address: "192.0.2.200")
        #expect(waiting() != nil)
        #expect(harness.sessions.status().state == .connected)
        #expect(harness.network.dns == (try DNSConfiguration(servers: ["192.0.2.53"], domains: [])), "the system fallback")
    }

    @Test func testADisconnectDuringTheWaitEndsItWithoutDNS() throws {
        let harness = try Harness(tunnelCheck: TunnelCheck(timeout: 10, interval: 0.01))
        let id = try harness.sessions.connect(request)
        let launcher = harness.launcher
        let waiting = onThread { launcher.send(.tunnelUp, to: id) }
        usleep(100_000)
        harness.sessions.disconnect()
        #expect(waiting() != nil)
        #expect(harness.sessions.status() == HelperStatus())
        #expect(!setsDNS(harness.network))
    }

    /// Once connected, more such lines change nothing: not the interface, the address or DNS.
    @Test func testForgedLinesAfterTheTunnelIsUpChangeNothing() throws {
        let harness = try Harness()
        let id = try harness.sessions.connect(request)
        harness.launcher.send(.output("DEBUG:  Found dns server 192.0.2.53 in xml config"), to: id)
        harness.launcher.send(.output("DEBUG:  Switch to tunneling mode"), to: id)
        harness.launcher.comeUp(id)
        let connected = harness.sessions.status()
        harness.network.bringUp("ppp5", address: "203.0.113.5")
        for line in ["INFO:   Got addresses: [203.0.113.77], ns [203.0.113.66, 0.0.0.0]", "DEBUG:  Found dns server 203.0.113.66 in xml config",
                     "INFO:   Interface ppp5 is UP.", "INFO:   Tunnel is up and running."] {
            harness.launcher.send(.output(line), to: id)
        }
        harness.launcher.send(.tunnelUp, to: id)
        #expect(harness.sessions.status() == connected)
        #expect(harness.network.calls.filter { if case .setDNS = $0 { return true } else { return false } }
            == [.setDNS(try DNSConfiguration(servers: ["192.0.2.53"], domains: []))])
    }

    @Test func testNoSessionStartsIfTheInterfacesCannotBeListed() throws {
        let harness = try Harness(network: FakeNetwork(interfaces: nil))
        #expect(throws: SessionController.Refusal.self) { try harness.sessions.connect(request) }
        #expect(harness.launcher.starts.isEmpty)
        #expect(try harness.saved() == nil)
    }

    @Test func testTheSessionsInterfaceAmongTheSystemsList() {
        let up = { (name: String) in PPPInterface(name: name, isUp: true, ipv4: "192.0.2.200") }
        #expect(SessionController.sessionInterface(among: [up("ppp1")], before: ["ppp0"], preferred: nil) == up("ppp1"))
        #expect(SessionController.sessionInterface(among: [up("ppp0")], before: ["ppp0"], preferred: "ppp0") == nil)
        #expect(SessionController.sessionInterface(among: [up("ppp1"), up("ppp2")], before: [], preferred: nil) == nil, "two new ones: which?")
        #expect(SessionController.sessionInterface(among: [up("ppp1"), up("ppp2")], before: [], preferred: "ppp2") == up("ppp2"))
        #expect(SessionController.sessionInterface(among: [up("ppp1")], before: [], preferred: "ppp7") == up("ppp1"))
        #expect(SessionController.sessionInterface(among: [PPPInterface(name: "ppp1", isUp: false, ipv4: "192.0.2.200")], before: [], preferred: nil) == nil)
        #expect(SessionController.sessionInterface(among: [PPPInterface(name: "ppp1", isUp: true, ipv4: nil)], before: [], preferred: nil) == nil)
        #expect(SessionController.sessionInterface(among: [], before: [], preferred: "ppp0") == nil)
    }

    /// The real list, read unprivileged: only ppp names, each once.
    @Test func testTheSystemsListHasOnlyPPPInterfaces() throws {
        let interfaces = try #require(SystemNetwork().pppInterfaces())
        #expect(interfaces.allSatisfy { TunnelState.isPPPInterface($0.name) && $0.ipv4.map(Validation.ipv4) != false })
        #expect(Set(interfaces.map(\.name)).count == interfaces.count)
    }
}
