import Foundation
import os
import Synchronization

/// Accepts tunnels from the account's other devices and forwards their
/// streams to a local server on this device.
///
/// A device gets through when four things hold: it proved at the access
/// gate that it knows this host's gate key, SSH authentication proved it
/// owns its endpoint key, its record is in this host's copy of the
/// synchronized registry (so it's signed in to the same Apple Account), and
/// both it and this host are in the ``CircleOfTrust``: nobody switched
/// either off. It then receives an access token and each stream it opens
/// is spliced to a TCP connection to the local server.
///
/// The circle changes on other devices too, and iCloud Keychain delivers
/// those changes here in the background, so call ``enforceCircle()``
/// whenever the app rereads the registry: it closes the tunnels of devices
/// that left the circle, and every tunnel once this host is switched off.
///
/// The local server sees every tunneled stream as a loopback connection,
/// so it must not trust loopback: require the token on every request, and
/// ask ``tunneledDevice(fromLocalPort:)`` which device a connection carries.
public actor RemoteHostService {
    /// What the host needs from the app.
    public struct Environment: Sendable {
        /// The devices that may connect.
        public var circle: CircleOfTrust
        /// Name reported to connecting devices.
        public var hostName: @Sendable () async -> String
        /// Port of the local API server, or nil while it isn't serving.
        public var localPort: @Sendable () async -> UInt16?
        /// Returns the API token a device in the circle should use, issuing it if needed.
        public var token: @Sendable (_ endpointID: String) async -> String
        /// Stops accepting a device's API token.
        public var revokeToken: @Sendable (_ endpointID: String) async -> Void
        /// Whether this Mac currently accepts remote connections.
        public var isAcceptingConnections: @Sendable () async -> Bool
        /// Called whenever the set of connected devices changes.
        public var connectionsChanged: @Sendable (_ devices: [ConnectedDevice]) async -> Void

        /// Creates an environment.
        public init(
            circle: CircleOfTrust,
            hostName: @escaping @Sendable () async -> String,
            localPort: @escaping @Sendable () async -> UInt16?,
            token: @escaping @Sendable (_ endpointID: String) async -> String,
            revokeToken: @escaping @Sendable (_ endpointID: String) async -> Void,
            isAcceptingConnections: @escaping @Sendable () async -> Bool,
            connectionsChanged: @escaping @Sendable (_ devices: [ConnectedDevice]) async -> Void
        ) {
            self.circle = circle
            self.hostName = hostName
            self.localPort = localPort
            self.token = token
            self.revokeToken = revokeToken
            self.isAcceptingConnections = isAcceptingConnections
            self.connectionsChanged = connectionsChanged
        }
    }

    /// A device currently connected through a tunnel.
    public struct ConnectedDevice: Sendable, Hashable, Identifiable {
        public var id: String { endpointID }
        /// The device's endpoint ID.
        public let endpointID: String
        /// The device's name from the registry, which the device chose.
        public let name: String
        /// How the device's tunnel reaches this Mac.
        public let path: ConnectionPath
    }

    /// Oldest client protocol revision this host serves. A client older
    /// than the access gate's revision fails at the gate and never gets
    /// this far.
    static let minimumProtocolVersion = 6

    /// Most tunnels that may be between arriving and being authorized at once.
    static let maxPendingHandshakes = 32

    private enum Authorization {
        case granted(DeviceRecord, token: String)
        /// Refused with a reply the client should read before the host closes.
        case refused
    }

    private struct ActiveTunnel {
        let device: ConnectedDevice
        let connection: any TunnelConnection
    }

    /// How far a tunnel between arriving and being authorized has come.
    /// Earlier stages are turned away first when the handshake slots run
    /// out, so the cases' declaration order is the eviction order.
    private enum Stage: Int, Comparable {
        /// Running SSH.
        case connecting
        /// Authenticated; the device hasn't sent its hello yet.
        case authenticated
        /// Sent its hello; being looked up.
        case awaitingDecision
        /// In the circle; finishing the handshake. Never turned away for room.
        case admitted

        static func < (lhs: Stage, rhs: Stage) -> Bool { lhs.rawValue < rhs.rawValue }
    }

    /// A tunnel between arriving and being authorized.
    private struct PendingHandshake {
        let incoming: any IncomingTunnel
        let arrived: ContinuousClock.Instant
        var stage = Stage.connecting
    }

    private let transport: any TunnelTransport
    private let environment: Environment
    private var tunnels: [UUID: ActiveTunnel] = [:]
    private var pendingHandshakes: [UUID: PendingHandshake] = [:]
    /// The device each tunneled stream to the local server carries.
    private nonisolated let tunneledStreams = TunneledStreams()

    /// Creates a host service that accepts tunnels on `node`.
    public init(node: RemoteNode, environment: Environment) {
        self.init(transport: node, environment: environment)
    }

    init(transport: any TunnelTransport, environment: Environment) {
        self.transport = transport
        self.environment = environment
    }

    /// Accepts tunnels until the node closes.
    public func run() async {
        await withDiscardingTaskGroup { group in
            while let incoming = await transport.nextIncoming() {
                guard await makeRoomForHandshake() else {
                    RemoteLog.host.warning("Refusing a tunnel: \(Self.maxPendingHandshakes) devices already finishing their handshakes")
                    await incoming.refuse()
                    continue
                }
                let id = UUID()
                pendingHandshakes[id] = PendingHandshake(incoming: incoming, arrived: .now)
                group.addTask { await self.serve(incoming, id: id) }
            }
        }
    }

    /// Frees a handshake slot when they're all taken, so no device can lock
    /// out the others: turns away the least advanced tunnel that isn't
    /// admitted yet, oldest first. Returns false when every slot holds a
    /// device finishing its handshake.
    private func makeRoomForHandshake() async -> Bool {
        guard pendingHandshakes.count >= Self.maxPendingHandshakes else { return true }
        let victim = pendingHandshakes
            .filter { $0.value.stage < .admitted }
            .min { ($0.value.stage, $0.value.arrived) < ($1.value.stage, $1.value.arrived) }
        guard let (id, handshake) = victim else { return false }
        pendingHandshakes[id] = nil
        RemoteLog.host.info("Turning away a tunnel still in its handshake to make room")
        await handshake.incoming.refuse()
        return true
    }

    /// The endpoint ID of the device whose tunneled stream reaches the
    /// local server from `127.0.0.1:port`, or nil when that connection
    /// didn't come through a tunnel — some other process on this device
    /// made it, and it must be treated as untrusted. Look a connection up
    /// as soon as it's accepted, while the tunnel's end of it is still
    /// open, and still require the device's token: once a tunneled
    /// connection closes, another process may reuse its port.
    public nonisolated func tunneledDevice(fromLocalPort port: UInt16) -> String? {
        tunneledStreams.device(fromLocalPort: port)
    }

    /// Closes every tunnel from `endpointID` and revokes its API token.
    public func disconnect(endpointID: String) async {
        let matching = tunnels.filter { $0.value.device.endpointID == endpointID }
        for (id, tunnel) in matching {
            tunnel.connection.close(reason: "access revoked")
            tunnels[id] = nil
        }
        await environment.revokeToken(endpointID)
        if !matching.isEmpty {
            await publishConnections()
        }
    }

    /// Closes every tunnel and revokes the connected devices' tokens, e.g.
    /// when remote access is turned off.
    public func disconnectAll() async {
        for endpointID in Set(tunnels.values.map(\.device.endpointID)) {
            await disconnect(endpointID: endpointID)
        }
    }

    /// Applies the circle as the Keychain now holds it: closes the tunnels
    /// of devices that left it — switched off, or removed from the
    /// account — and every tunnel when this host is switched off. Fails
    /// closed: a Keychain error closes every tunnel.
    public func enforceCircle() async {
        let connected = Set(tunnels.values.map(\.device.endpointID))
        guard !connected.isEmpty else { return }
        let circle = environment.circle
        let stillAllowed: Set<String>
        do {
            let snapshot = try await circle.readSnapshot()
            if snapshot.includes(transport.localEndpointID) {
                let listed = Set(snapshot.records.map(\.endpointID))
                stillAllowed = connected.filter { listed.contains($0) && snapshot.includes($0) }
            } else {
                stillAllowed = []
            }
        } catch {
            RemoteLog.host.error("Keychain read failed while checking the circle: \(error.localizedDescription, privacy: .public)")
            stillAllowed = []
        }
        for endpointID in connected.subtracting(stillAllowed) {
            RemoteLog.host.info("\(endpointID.prefix(12), privacy: .public) left the circle")
            await disconnect(endpointID: endpointID)
        }
    }

    // MARK: - Serving one tunnel

    /// Authenticates and serves one tunnel until it closes.
    ///
    /// A device keeps one tunnel: once this one is authorized, every older
    /// tunnel from the same endpoint ID closes, since one abandoned across
    /// sleep may be half-open and keep pinning that device's SSE subscribers
    /// toward their per-session cap.
    private func serve(_ incoming: any IncomingTunnel, id: UUID) async {
        defer { pendingHandshakes[id] = nil }

        let connection: any TunnelConnection
        do {
            connection = try await withTimeout(.seconds(15)) { try await incoming.accept() }
        } catch RemoteAccessError.unexpectedEndOfStream {
            // A client racing several paths closes the ones that lose.
            RemoteLog.host.debug("Tunnel closed during its SSH handshake")
            await incoming.refuse()
            return
        } catch {
            RemoteLog.host.info("Tunnel handshake failed: \(error.localizedDescription, privacy: .public)")
            await incoming.refuse()
            return
        }

        let endpointID = connection.remoteEndpointID
        pendingHandshakes[id]?.stage = .authenticated
        let control: any ByteStream
        let hello: ClientHello
        do {
            control = try await withTimeout(.seconds(10)) { try await connection.acceptStream() }
            hello = try await withTimeout(.seconds(10)) { try await FrameCodec.read(ClientHello.self, from: control) }
        } catch {
            RemoteLog.host.info("No hello from \(endpointID.prefix(12), privacy: .public): \(error.localizedDescription, privacy: .public)")
            connection.close(reason: "no hello")
            return
        }
        pendingHandshakes[id]?.stage = .awaitingDecision

        let record: DeviceRecord
        let token: String
        switch await authorize(endpointID: endpointID, hello: hello, control: control) {
        case .granted(let granted, let grantedToken):
            record = granted
            token = grantedToken
            pendingHandshakes[id]?.stage = .admitted
        case .refused:
            try? await control.finish()
            // Give the refusal time to arrive; the client closes once it reads it.
            _ = try? await withTimeout(.seconds(5)) { await connection.waitUntilClosed() }
            connection.close(reason: "not authorized")
            return
        }

        do {
            try await FrameCodec.write(HostReply.approved(token: token, hostName: await environment.hostName()), to: control)
            try await control.finish()
        } catch {
            connection.close(reason: "handshake failed")
            await environment.revokeToken(endpointID)
            return
        }

        let tunnelID = UUID()
        tunnels[tunnelID] = ActiveTunnel(
            device: ConnectedDevice(endpointID: endpointID, name: record.name, path: connection.path),
            connection: connection
        )
        // A client holds one tunnel per host; an older one from this device
        // was abandoned (e.g. across sleep) and may be half-open, pinning
        // SSE subscribers.
        let superseded = tunnels.filter { $0.key != tunnelID && $0.value.device.endpointID == endpointID }
        for (olderID, older) in superseded {
            older.connection.close(reason: "replaced by a newer tunnel")
            tunnels[olderID] = nil
        }
        // A `disconnect` or `enforceCircle` that ran while this tunnel was
        // being authorized couldn't see it, and may have revoked the token
        // before it was issued. With the tunnel registered, any later one
        // will close it; re-checking covers the earlier ones.
        guard await isInCircle(endpointID), await environment.isAcceptingConnections() else {
            tunnels[tunnelID] = nil
            connection.close(reason: "access revoked")
            await environment.revokeToken(endpointID)
            return
        }
        pendingHandshakes[id] = nil
        RemoteLog.host.info("Tunnel open from \(record.name, privacy: .public) (\(endpointID.prefix(12), privacy: .public))")
        await publishConnections()

        await Self.forwardStreams(on: connection, endpointID: endpointID, localPort: environment.localPort, tunneledStreams: tunneledStreams)

        tunnels[tunnelID] = nil
        RemoteLog.host.info("Tunnel closed from \(record.name, privacy: .public)")
        await publishConnections()
    }

    /// Whether `endpointID` and this host are both in the circle. False on
    /// a Keychain error.
    private func isInCircle(_ endpointID: String) async -> Bool {
        let circle = environment.circle
        do {
            guard try await circle.checkIncluded(transport.localEndpointID) else { return false }
            return try await circle.checkMember(endpointID) != nil
        } catch {
            return false
        }
    }

    /// Decides what a hello earns: a token when the device and this host
    /// are both in the circle, and otherwise a reply saying why not.
    private func authorize(endpointID: String, hello: ClientHello, control: any ByteStream) async -> Authorization {
        let hostName = await environment.hostName()

        func refuse(_ reply: HostReply) async -> Authorization {
            try? await FrameCodec.write(reply, to: control)
            return .refused
        }

        guard hello.protocolVersion >= Self.minimumProtocolVersion else {
            return await refuse(.unsupportedProtocol(minimumVersion: Self.minimumProtocolVersion))
        }
        guard await environment.isAcceptingConnections() else {
            return await refuse(.unavailable(reason: "Remote access is turned off on \(hostName)."))
        }

        let circle = environment.circle
        let record: DeviceRecord
        do {
            guard let found = try await circle.checkRecord(for: endpointID) else {
                RemoteLog.host.info("Refusing \(endpointID.prefix(12), privacy: .public): not in the registry")
                return await refuse(.unknownDevice)
            }
            guard try await circle.checkAllowed(host: transport.localEndpointID, device: endpointID) else {
                RemoteLog.host.info("Refusing \(found.name, privacy: .public): it or this host is switched off")
                return await refuse(.excluded(hostName: hostName))
            }
            record = found
        } catch {
            RemoteLog.host.error("Keychain read failed while authorizing a device: \(error.localizedDescription, privacy: .public)")
            return await refuse(.unavailable(reason: "\(hostName) couldn't read its device list."))
        }

        guard await environment.localPort() != nil else {
            return await refuse(.unavailable(reason: "\(hostName) is still starting."))
        }
        return .granted(record, token: await environment.token(endpointID))
    }

    private func publishConnections() async {
        let devices = tunnels.values.map(\.device).sorted { $0.name < $1.name }
        await environment.connectionsChanged(devices)
    }

    /// Maximum concurrent forwarded TCP streams per tunnel, keeping one device
    /// from exhausting the local server's file descriptors.
    private static let maxConcurrentStreamsPerTunnel = 256

    /// Splices every stream the peer `endpointID` opens to a fresh TCP
    /// connection to the local server, until the tunnel closes, recording
    /// each connection's local port in `tunneledStreams` while it's open.
    private nonisolated static func forwardStreams(
        on connection: any TunnelConnection,
        endpointID: String,
        localPort: @escaping @Sendable () async -> UInt16?,
        tunneledStreams: TunneledStreams
    ) async {
        let activeStreams = Mutex(0)
        await withDiscardingTaskGroup { group in
            while let stream = try? await connection.acceptStream() {
                let admitted = activeStreams.withLock { count -> Bool in
                    guard count < maxConcurrentStreamsPerTunnel else { return false }
                    count += 1
                    return true
                }
                guard admitted else {
                    RemoteLog.host.warning("Dropped a stream from \(endpointID.prefix(12), privacy: .public): stream limit reached")
                    await stream.abort()
                    continue
                }
                group.addTask {
                    defer { activeStreams.withLock { $0 -= 1 } }
                    guard let port = await localPort() else {
                        RemoteLog.host.debug("Dropped a stream: the local server isn't running")
                        await stream.abort()
                        return
                    }
                    do {
                        let server = try await TCPStream.connectToLoopback(port: port)
                        guard let sourcePort = server.localPort else {
                            RemoteLog.host.error("Dropped a stream: its connection to the local server has no port")
                            await server.abort()
                            await stream.abort()
                            return
                        }
                        // Registered before any byte flows, so the server
                        // can look the connection up as soon as it reads,
                        // and kept until the connection is fully closed.
                        tunneledStreams.register(localPort: sourcePort, endpointID: endpointID)
                        await StreamSplice.run(stream, server)
                        tunneledStreams.unregister(localPort: sourcePort)
                    } catch {
                        RemoteLog.host.debug("Dropped a stream: \(error.localizedDescription, privacy: .public)")
                        await stream.abort()
                    }
                }
            }
        }
    }
}

/// Which device each tunneled connection to the local server carries, by
/// the connection's source port on the loopback interface.
final class TunneledStreams: Sendable {
    private let devices = Mutex<[UInt16: String]>([:])

    /// The endpoint ID of the device the connection from `port` carries.
    func device(fromLocalPort port: UInt16) -> String? {
        devices.withLock { $0[port] }
    }

    /// Records that the connection from `localPort` carries `endpointID`.
    func register(localPort: UInt16, endpointID: String) {
        devices.withLock { $0[localPort] = endpointID }
    }

    /// Forgets the connection from `localPort`, which has closed.
    func unregister(localPort: UInt16) {
        _ = devices.withLock { $0.removeValue(forKey: localPort) }
    }
}
