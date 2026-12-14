import Foundation
import Synchronization
import Testing
@testable import DeviceTunnel

/// A link's reactions to what changes around it, mostly driven through a
/// scripted transport so every dial happens exactly when the test says.
@Suite(.timeLimit(.minutes(1)))
struct LinkTests {
    private let oldHost = makeRecord(endpointID: "host", canHost: true, directAddresses: ["10.0.0.2:4000"])
    private let newHost = makeRecord(endpointID: "host", canHost: true, directAddresses: ["10.0.0.3:4000"])

    private func startLink(
        _ transport: ScriptedTransport,
        recorder: StateRecorder = StateRecorder(),
        circle: CircleOfTrust = CircleOfTrust(store: InMemoryKeychainStore(), configuration: makeConfiguration())
    ) async throws -> RemoteHostLink {
        let link = RemoteHostLink(transport: transport, host: oldHost, circle: circle) { state in
            await recorder.record(state)
        }
        await link.start()
        return link
    }

    /// A link dials its host straight away, with nothing to decide on this
    /// device first: being in the circle is all it needs.
    @Test func linkDialsWithoutAskingThisDevice() async throws {
        let recorder = StateRecorder()
        let transport = ScriptedTransport { _ in ReplyingConnection(reply: .approved(token: "t", hostName: "Studio")) }
        let link = try await startLink(transport, recorder: recorder)

        _ = try await withTimeout(.seconds(3)) { await recorder.first { $0.connectedPort != nil } }
        #expect(await transport.dials.records.count == 1)
        await link.stop()
    }

    /// A host whose record has no gate key runs a build too old to reach,
    /// and the link says to update rather than that the host is offline.
    @Test func hostWithoutAGateKeyNeedsAnUpdate() async throws {
        let recorder = StateRecorder()
        let fixture = try await TunnelFixture.make()
        let outdated = makeRecord(endpointID: fixture.hostRecord.endpointID, gateKey: nil, canHost: true, directAddresses: fixture.hostRecord.directAddresses)
        let link = RemoteHostLink(node: fixture.clientNode, host: outdated, circle: fixture.clientCircle) { await recorder.record($0) }
        await link.start()

        _ = try await withTimeout(.seconds(3)) { await recorder.first { $0 == .unavailable(reason: RemoteHostLink.updateBothDevices) } }
        await link.stop()
        await fixture.clientNode.close()
        await fixture.hostNode.close()
    }

    /// A registry update with new addresses that lands while a dial to the
    /// old ones is still in flight redials right away with the new ones,
    /// instead of waiting out a dial that will never answer.
    @Test func newAddressesMidDialRedialRightAway() async throws {
        let transport = ScriptedTransport { _ in
            try await Task.sleep(for: .seconds(30))
            throw RemoteAccessError.timedOut
        }
        let link = try await startLink(transport)
        await transport.dials.waitForDials(1)

        link.update(host: newHost)

        try await withTimeout(.seconds(3)) { await transport.dials.waitForDials(2) }
        #expect(await transport.dials.records.last?.directAddresses == newHost.directAddresses)
        await link.stop()
    }

    /// Updates applied back to back leave the link dialing the newest
    /// record, however their delivery is scheduled.
    @Test func latestUpdateWins() async throws {
        let transport = ScriptedTransport { _ in throw RemoteAccessError.notRecognized }
        let link = try await startLink(transport)
        await transport.dials.waitForDials(1)

        link.update(host: makeRecord(endpointID: "host", canHost: true, directAddresses: ["10.0.0.9:4000"]))
        link.update(host: newHost)

        try await withTimeout(.seconds(3)) { await transport.dials.waitForDials(2) }
        try await Task.sleep(for: .milliseconds(200))
        #expect(await transport.dials.records.last?.directAddresses == newHost.directAddresses)
        await link.stop()
    }

    /// A network change while the link waits out a retry redials right away.
    @Test func networkChangeWhileWaitingRedialsRightAway() async throws {
        let transport = ScriptedTransport { _ in ReplyingConnection(reply: .unknownDevice) }
        let link = try await startLink(transport)
        await transport.dials.waitForDials(1)
        try await Task.sleep(for: .milliseconds(100))

        await link.networkChanged()

        try await withTimeout(.seconds(3)) { await transport.dials.waitForDials(2) }
        await link.stop()
    }

    /// A network change during a dial doesn't abandon it, but if that dial
    /// fails, the next one follows right away instead of after the delay.
    @Test func networkChangeDuringADialRetriesRightAfterItFails() async throws {
        let gate = Gate()
        let transport = ScriptedTransport { _ in
            await gate.wait()
            return ReplyingConnection(reply: .unknownDevice)
        }
        let link = try await startLink(transport)
        await transport.dials.waitForDials(1)

        await link.networkChanged()
        try await Task.sleep(for: .milliseconds(100))
        #expect(await transport.dials.records.count == 1)
        gate.open()

        try await withTimeout(.seconds(3)) { await transport.dials.waitForDials(2) }
        await link.stop()
    }

    /// A host that doesn't find this device in its registry — whether it
    /// says so on the control stream or turns the key away during SSH
    /// authentication — shows as not recognized, the state that tells the
    /// user iCloud Keychain is behind.
    @Test(arguments: [true, false])
    func unrecognizedDeviceIsReportedAsSuch(turnedAwayDuringAuthentication: Bool) async throws {
        let recorder = StateRecorder()
        let transport = ScriptedTransport { _ in
            if turnedAwayDuringAuthentication { throw RemoteAccessError.notRecognized }
            return ReplyingConnection(reply: .unknownDevice)
        }
        let link = try await startLink(transport, recorder: recorder)

        _ = try await withTimeout(.seconds(3)) { await recorder.first { $0 == .notRecognized } }
        await link.stop()
    }

    /// A dial Local Network privacy blocked says so, rather than showing
    /// the Mac as offline, since only the user can fix it.
    @Test func localNetworkDenialIsReported() async throws {
        let recorder = StateRecorder()
        let transport = ScriptedTransport { _ in throw RemoteAccessError.localNetworkDenied }
        let link = try await startLink(transport, recorder: recorder)

        _ = try await withTimeout(.seconds(3)) { await recorder.first { $0 == .localNetworkDenied } }
        await link.stop()
    }

    /// A dial that lands after the link stopped is closed, and the stopped
    /// link publishes nothing more.
    @Test func stoppedLinkIgnoresALateDial() async throws {
        let recorder = StateRecorder()
        let gate = Gate()
        let connection = FakeConnection()
        let transport = ScriptedTransport { _ in
            await gate.wait()
            return connection
        }
        let link = try await startLink(transport, recorder: recorder)
        await transport.dials.waitForDials(1)

        await link.stop()
        let published = await recorder.states.count
        gate.open()
        try await Task.sleep(for: .milliseconds(200))

        #expect(connection.isClosed)
        #expect(await recorder.states.count == published)
    }

    /// A tunnel through the relay keeps dialing the host directly. When a
    /// direct dial fails it stays on the relay; a network change sends the
    /// next dial at once, and the direct tunnel that succeeds replaces the
    /// relayed one on the same port, closing it. Probes never use the relay.
    @Test func relayedTunnelMovesToADirectOneWhenItCan() async throws {
        let recorder = StateRecorder()
        let relayed = ReplyingConnection(reply: .approved(token: "t", hostName: "Studio"), path: .relay)
        let direct = ReplyingConnection(reply: .approved(token: "t", hostName: "Studio"), path: .direct)
        let directDials = LockedCounter()
        let transport = ScriptedTransport(dialAllowingRelay: { _, allowingRelay in
            if allowingRelay { return relayed }
            directDials.increment()
            if directDials.value == 1 { throw RemoteAccessError.timedOut }
            return direct
        })
        let link = try await startLink(transport, recorder: recorder)
        let first = try await withTimeout(.seconds(3)) { await recorder.first { $0.connectedPath == .relay } }
        await transport.dials.waitForDials(2)
        try await waitUntil { directDials.value == 1 }
        try await Task.sleep(for: .milliseconds(100))
        #expect(await recorder.states.last?.connectedPath == .relay)

        await link.networkChanged()

        let moved = try await withTimeout(.seconds(3)) { await recorder.first { $0.connectedPath == .direct } }
        #expect(moved.connectedPort == first.connectedPort)
        #expect(relayed.isClosed)
        #expect(!direct.isClosed)
        #expect(await transport.dials.allowedRelay == [true, false, false])
        await link.stop()
    }

    /// A direct tunnel looks for nothing better: no further dials happen
    /// while it's open, even when the network changes.
    @Test func directTunnelDoesNotProbe() async throws {
        let recorder = StateRecorder()
        let transport = ScriptedTransport { _ in ReplyingConnection(reply: .approved(token: "t", hostName: "Studio")) }
        let link = try await startLink(transport, recorder: recorder)
        _ = try await withTimeout(.seconds(3)) { await recorder.first { $0.connectedPath == .direct } }

        await link.networkChanged()
        try await Task.sleep(for: .milliseconds(200))

        #expect(await transport.dials.records.count == 1)
        await link.stop()
    }

    /// When the relayed tunnel drops while a direct dial is still waiting
    /// for an answer, the link reports the loss and redials instead of
    /// sitting out the dial.
    @Test func lostRelayedTunnelRedials() async throws {
        let recorder = StateRecorder()
        let relayed = ReplyingConnection(reply: .approved(token: "t", hostName: "Studio"), path: .relay)
        let transport = ScriptedTransport(dialAllowingRelay: { _, allowingRelay in
            guard allowingRelay else {
                try await Task.sleep(for: .seconds(30))
                throw RemoteAccessError.timedOut
            }
            return relayed
        })
        let link = try await startLink(transport, recorder: recorder)
        _ = try await withTimeout(.seconds(3)) { await recorder.first { $0.connectedPath == .relay } }
        await transport.dials.waitForDials(2)

        relayed.close(reason: "relay went away")

        _ = try await withTimeout(.seconds(3)) { await recorder.first { $0.isUnreachable } }
        await link.stop()
    }

    /// A link whose own device, or whose host, is switched off in the
    /// circle never dials, and says so; switching it back on and telling
    /// the link connects it at once.
    @Test(arguments: [ScriptedTransport.endpointID, "host"])
    func switchedOffLinkWaitsWithoutDialing(switchedOff endpointID: String) async throws {
        let recorder = StateRecorder()
        let circle = CircleOfTrust(store: InMemoryKeychainStore(), configuration: makeConfiguration())
        try circle.setIncluded(false, endpointID: endpointID)
        let transport = ScriptedTransport { _ in ReplyingConnection(reply: .approved(token: "t", hostName: "Studio")) }
        let link = try await startLink(transport, recorder: recorder, circle: circle)

        _ = try await withTimeout(.seconds(3)) { await recorder.first(where: \.isExcluded) }
        try await Task.sleep(for: .milliseconds(200))
        #expect(await transport.dials.records.isEmpty)

        try circle.setIncluded(true, endpointID: endpointID)
        await link.circleChanged()
        _ = try await withTimeout(.seconds(3)) { await recorder.first { $0.connectedPort != nil } }
        await link.stop()
    }

    /// Switching the host off while the link is connected drops the
    /// tunnel as soon as the link hears the circle changed, and the link
    /// then waits as excluded.
    @Test func switchingTheHostOffDisconnectsALiveLink() async throws {
        let recorder = StateRecorder()
        let circle = CircleOfTrust(store: InMemoryKeychainStore(), configuration: makeConfiguration())
        let connection = ReplyingConnection(reply: .approved(token: "t", hostName: "Studio"))
        let transport = ScriptedTransport { _ in connection }
        let link = try await startLink(transport, recorder: recorder, circle: circle)
        _ = try await withTimeout(.seconds(3)) { await recorder.first { $0.connectedPort != nil } }

        try circle.setIncluded(false, endpointID: "host")
        await link.circleChanged()

        _ = try await withTimeout(.seconds(3)) { await recorder.first(where: \.isExcluded) }
        #expect(connection.isClosed)
        #expect(await transport.dials.records.count == 1)
        await link.stop()
    }

    /// A host that answers that one of the two is switched off leaves the
    /// link excluded, without retrying at the usual backoff.
    @Test func hostSayingExcludedLeavesTheLinkWaiting() async throws {
        let recorder = StateRecorder()
        let transport = ScriptedTransport { _ in ReplyingConnection(reply: .excluded(hostName: "Studio")) }
        let link = try await startLink(transport, recorder: recorder)

        _ = try await withTimeout(.seconds(3)) { await recorder.first { $0 == .excluded(hostName: "Studio") } }
        try await Task.sleep(for: .milliseconds(1500))
        #expect(await transport.dials.records.count == 1)
        await link.stop()
    }

    /// Opening a forwarded stream over a silent tunnel hits the idle timeout
    /// and closes the tunnel so the link reconnects cleanly.
    @Test func silentStreamOpenClosesTheTunnel() async throws {
        let recorder = StateRecorder()
        let connection = SlowStreamOpenConnection(delay: .seconds(5), keepActive: false)
        let transport = ScriptedTransport { _ in connection }
        let circle = CircleOfTrust(store: InMemoryKeychainStore(), configuration: makeConfiguration())
        let link = RemoteHostLink(
            transport: transport,
            host: oldHost,
            circle: circle,
            streamOpenIdleTimeout: .milliseconds(150),
            streamOpenMaxDuration: .seconds(3)
        ) { state in
            await recorder.record(state)
        }
        await link.start()
        let port = try #require(await recorder.first { $0.connectedPort != nil }.connectedPort)

        let tcp = try await TCPStream.connectToLoopback(port: port)
        try await waitUntil(timeout: .seconds(2)) { connection.isClosed }
        await tcp.abort()
        await link.stop()
    }

    /// Opening a forwarded stream while inbound bytes keep arriving on a busy
    /// tunnel does not close the tunnel when the wait exceeds the idle timeout;
    /// the stream opens once the peer confirms it.
    @Test func activeTrafficPreventsStreamOpenFromClosingTunnel() async throws {
        let recorder = StateRecorder()
        let connection = SlowStreamOpenConnection(delay: .milliseconds(350), keepActive: true)
        let transport = ScriptedTransport { _ in connection }
        let circle = CircleOfTrust(store: InMemoryKeychainStore(), configuration: makeConfiguration())
        let link = RemoteHostLink(
            transport: transport,
            host: oldHost,
            circle: circle,
            streamOpenIdleTimeout: .milliseconds(120),
            streamOpenMaxDuration: .seconds(3)
        ) { state in
            await recorder.record(state)
        }
        await link.start()
        let port = try #require(await recorder.first { $0.connectedPort != nil }.connectedPort)

        let reply = try await echo("hello", throughPort: port)
        #expect(reply == "hello")
        #expect(!connection.isClosed)
        await link.stop()
    }

    /// Hitting the overall cap while inbound traffic is still flowing fails
    /// only that single stream without closing the live tunnel.
    @Test func busyTunnelMaxDurationFailsOnlyThatStream() async throws {
        let recorder = StateRecorder()
        let connection = SlowStreamOpenConnection(delay: .seconds(5), keepActive: true)
        let transport = ScriptedTransport { _ in connection }
        let circle = CircleOfTrust(store: InMemoryKeychainStore(), configuration: makeConfiguration())
        let link = RemoteHostLink(
            transport: transport,
            host: oldHost,
            circle: circle,
            streamOpenIdleTimeout: .milliseconds(120),
            streamOpenMaxDuration: .milliseconds(250)
        ) { state in
            await recorder.record(state)
        }
        await link.start()
        let port = try #require(await recorder.first { $0.connectedPort != nil }.connectedPort)

        let tcp = try await TCPStream.connectToLoopback(port: port)
        // Once the max duration fires, the link aborts this TCP leg while
        // keeping the underlying tunnel open.
        _ = try? await withTimeout(.seconds(2)) { try await tcp.read(upTo: 16) }
        #expect(!connection.isClosed)
        await tcp.abort()
        await link.stop()
    }
}

/// A scripted connection whose handshake answers immediately, while subsequent
/// forwarded `openStream()` calls wait for `delay` — optionally ticking
/// inbound activity to simulate a busy, congested tunnel.
private final class SlowStreamOpenConnection: TunnelConnection {
    /// Endpoint ID reported for the fake host.
    let remoteEndpointID = "fake-host"
    /// Connection path reported for the fake host.
    let path: ConnectionPath = .direct
    /// How long each forwarded `openStream()` call waits before returning.
    private let delay: Duration
    /// Whether inbound activity ticks periodically while `openStream()` waits.
    private let keepActive: Bool
    /// Backing lifetime and activity tracker for this connection.
    private let lifetime = FakeConnection()
    /// Number of streams opened so far (the first is the handshake control stream).
    private let openedCount = Mutex(0)

    /// Creates a connection whose forwarded stream opens wait `delay`,
    /// advancing inbound activity while waiting when `keepActive` is true.
    init(delay: Duration, keepActive: Bool) {
        self.delay = delay
        self.keepActive = keepActive
    }

    /// Whether the link closed this connection.
    var isClosed: Bool { lifetime.isClosed }
    /// When inbound activity was last recorded on this connection.
    var lastInboundActivity: ContinuousClock.Instant { lifetime.lastInboundActivity }

    func openStream() async throws -> any ByteStream {
        let index = openedCount.withLock { count -> Int in
            count += 1
            return count
        }
        if index == 1 {
            // Handshake control stream answers immediately.
            let (linkEnd, hostEnd) = MemoryByteStream.pipe()
            Task {
                _ = try? await FrameCodec.read(ClientHello.self, from: hostEnd)
                try? await FrameCodec.write(HostReply.approved(token: "t", hostName: "Studio"), to: hostEnd)
                try? await hostEnd.finish()
            }
            return linkEnd
        }

        let ticker: Task<Void, Never>? = keepActive ? Task {
            while !Task.isCancelled && !lifetime.isClosed {
                lifetime.activity.recordInbound()
                try? await Task.sleep(for: .milliseconds(30))
            }
        } : nil
        defer { ticker?.cancel() }

        try await Task.sleep(for: delay)
        let (linkEnd, hostEnd) = MemoryByteStream.pipe()
        Task { await echoUntilFinished(hostEnd) }
        return linkEnd
    }

    func acceptStream() async throws -> any ByteStream { throw RemoteAccessError.unexpectedEndOfStream }
    func close(reason: String) { lifetime.close(reason: reason) }
    func waitUntilClosed() async { await lifetime.waitUntilClosed() }
}
