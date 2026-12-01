# device-tunnel

An end-to-end encrypted tunnel between the devices signed in to one Apple Account, with no certificates, servers, or pairing step: every device on the account is in a circle of trust and reaches every other one, in both directions, until someone switches it off. Devices find each other through iCloud Keychain and Bonjour, dial each other directly whenever they can, and fall back to a [rendezvous-relay](https://github.com/bunchjesse/rendezvous-relay) when they can't. Every tunnel is an SSH session keyed by each device's Ed25519 key, so the relay — and anything else on the path — sees only ciphertext.

The tunnel carries TCP. A host runs an ordinary local server on `127.0.0.1`; a client gets a loopback port of its own for each host, and every connection to that port reaches the host's server. App code on both ends talks plain HTTP (or any TCP protocol) and never deals with the tunnel.

| Product | Contents | Platforms |
|---------|----------|-----------|
| `DeviceTunnel` | Device identity, registry, and circle of trust, the host service, client links, Bonjour discovery, relay registration and dialing | macOS 26, iOS 26, visionOS 26 |

Everything is Swift built from source ([swift-nio-ssh](https://github.com/apple/swift-nio-ssh), [swift-nio-transport-services](https://github.com/apple/swift-nio-transport-services), rendezvous-relay's client), so it builds for every architecture an app does, including `arm64e`.

## How it works

```mermaid
flowchart LR
    subgraph Client device
        A[App code] -->|HTTP to 127.0.0.1:port| L[RemoteHostLink]
    end
    subgraph Host device
        S[RemoteHostService] -->|TCP to 127.0.0.1| H[Local server]
    end
    L -- SSH over direct TCP --> S
    L -. SSH through relay .-> R[(rendezvous-relay)] -.-> S
    K[(iCloud Keychain registry)] --- L
    K --- S
```

- **Identity.** Each device creates one Ed25519 key on first launch and keeps it in its local, device-pinned Keychain (`DeviceIdentity`). The public key, as 64 lowercase hex digits, is the device's **endpoint ID**. A **gate key** is derived from the private key.
- **Registry.** Each device publishes a `DeviceRecord` — name, platform, whether it hosts, its gate key, its direct addresses, its relay — as one synchronized Keychain item (`DeviceRegistry`). iCloud Keychain carries these end to end encrypted to every device on the account, so membership in the registry is what "same Apple Account" means. Every device on the account can write every record, so nothing trusts a record's name.
- **Access gate.** Before SSH starts, a host sends a nonce and a tag proving it knows its gate key, and the client must answer with a proof under the same key (`AccessGate`). Anyone without the account's records never reaches SSH, so they never see the host's key and can't use up its handshake slots. Connections waiting at the gate are bounded per source address.
- **Discovery.** A host listens on every interface, advertises over Bonjour under a random name with a salted tag keyed by its gate key — never its endpoint ID or device name — and renews that advertisement whenever its network changes. It also publishes its addresses (and their forward-confirmed DNS names) in its record. Clients browse for the service type and recognize the tags of hosts they've dialed before, whose gate keys they learned from those hosts' records (`ServiceBrowser`).
- **Dialing.** A client races every route it knows — Bonjour results first, then the record's addresses — and the first to pass the access gate and finish the SSH handshake wins (`RemoteNode`). A record without a gate key comes from a build too old to reach, and the dial fails with `outdatedPeer`. If the host publishes a relay and the client allows relays, the relay joins the race 750 ms late, so a direct route that answers always wins. A relayed tunnel keeps probing direct routes and moves onto one as soon as it works (`RemoteHostLink`).
- **Circle of trust.** A device is in the circle while its record is in the registry and nobody switched it off (`CircleOfTrust`). Every device in the circle can reach every other one in both directions; there's nothing to approve. Holding the account's iCloud Keychain is the credential: only a device signed in to the account, approved with an existing device's passcode, running an app with the access group's team signature, can read or write the registry. Any device can switch any device off, or back on, with `CircleOfTrust.updateIncluded(_:endpointID:)` (or `setIncluded(_:endpointID:)`); the switch is a synchronized item of its own, so it reaches every device and republishing a record never clears it. A switched-off device is turned away by every host (after the access gate and SSH auth, so it gets an explicit `.excluded` answer) and dials none. Because switches are keyed by endpoint ID and every account device holds the Keychain, a switched-off device could switch itself back on or re-register under a fresh identity: the switch keeps out a device the user doesn't want in the circle, and a lost or stolen one is shut out by removing it from the Apple Account, which takes iCloud Keychain away from it.
- **What outsiders can't do.** Anyone without the account's registry fails the access gate and never reaches SSH. Every tunnel authenticates both ends: the client checks the host's SSH key against the endpoint ID in the host's record, and the host accepts only a key whose record it holds, proven by a signature with that key's private half, which never leaves its device. SSH then encrypts and authenticates every byte both ways, so an outsider on the path, the relay included, can't read, alter, replay, or inject traffic, and can't pose as either device. Each direction between two hosts is its own tunnel, authenticated the same way.
- **Streams.** The first SSH channel is a control stream (`ClientHello`, then `HostReply`: an access token, or why not); every later channel carries one TCP connection to the host's local server, spliced byte for byte.

## Adopting it

Add the package:

```swift
.package(url: "https://github.com/bunchjesse/device-tunnel.git", from: "0.3.0"),
```

### Configuration

Pick names per build flavor so Debug and Release never see each other's devices:

```swift
let configuration = RemoteAccessConfiguration(
    keychainServicePrefix: "com.example.app",          // also the relay namespace
    keychainAccessGroup: "TEAMID.com.example.app",     // shared by the app's variants
    protocolName: "example/1",                         // SSH user name; never changes
    serviceType: "_example._tcp",                      // must be in NSBonjourServices
    localInstance: nil                                 // optional suffix to isolate debug instances
)
```

The app needs a `keychain-access-groups` entitlement naming the group, `NSLocalNetworkUsageDescription`, and the service type in `NSBonjourServices`.

### A host

```swift
let store = SystemKeychainStore(accessGroup: configuration.keychainAccessGroup)
let circle = CircleOfTrust(store: store, configuration: configuration)
let identity = try DeviceIdentity.loadOrCreate(store: store, configuration: configuration)

let node = try await RemoteNode.start(identity: identity, configuration: configuration, acceptingDevicesIn: circle.registry)
node.setRelay("relay.example.com")   // optional
try circle.registry.publish(DeviceRecord(
    endpointID: identity.endpointID, gateKey: identity.gateKey, name: "Studio", platform: .macOS, canHost: true,
    directAddresses: node.address(), relayAddress: "relay.example.com:3340"
))

let service = RemoteHostService(node: node, environment: .init(
    circle: circle,
    hostName: { "Studio" },
    localPort: { myServer.port },
    token: { endpointID in myServer.token(for: endpointID) },
    revokeToken: { endpointID in myServer.revoke(endpointID) },
    isAcceptingConnections: { true },
    connectionsChanged: { devices in /* update UI */ }
))
Task { await service.run() }
```

Republish the record when `node.onAddressChange` fires, after the addresses settle; registry writes are iCloud Keychain traffic to every device.

Reread the registry periodically and call `service.enforceCircle()` each time, so a device switched off or removed on another device is cut off here too. After flipping a switch on this device, call it at once.

#### What the local server must do

Every tunneled stream reaches the local server as a connection from `127.0.0.1`, exactly like one from any other process on the Mac, so the server must not treat loopback as trusted:

- **Require the token on every request**, and check it in constant time.
- **Check the `Host` header** against the hosts you expect, so a web page using DNS rebinding can't drive the server from a browser on either device.
- **Tell tunneled connections apart** with `service.tunneledDevice(fromLocalPort:)`, passing the connection's source port as soon as you accept it: it names the device a connection carries, or returns nil for a connection some local process made. It complements the token rather than replacing it, since a local process can reuse a port once its tunneled connection closes.

### A client

```swift
let link = RemoteHostLink(node: node, host: hostRecord, circle: circle) { state in
    switch state {
    case .connected(let port, let token, let path):
        // http://127.0.0.1:\(port), Authorization: Bearer \(token), via path
    case .excluded(let name):
        // This device or `name` is switched off in the circle.
    default: break
    }
}
await link.start()
```

A device that both hosts and dials other hosts (a Mac reaching another Mac) uses one `CircleOfTrust` for its service and its links.

Re-read the registry periodically, hand record changes to `link.update(host:)`, call `link.circleChanged()` after every reread and every switch flipped, and forward `node.onNetworkChange` / `node.onRoutesChange` to `link.networkChanged()` / `link.routesChanged()` so links redial at once when something that could help changes.

Any process on the client device can connect to the link's loopback port and reach the host as this device; the token is what keeps them out, so keep it in memory and don't hand the port to untrusted code.

## Relay

Run [rendezvous-relay](https://github.com/bunchjesse/rendezvous-relay) somewhere every device can reach on TCP 3340, allow your app's namespaces (`RELAY_ALLOWED_NAMESPACES=com.example.app,com.example.app.debug`), and give hosts its address. Clients use whichever relay a host publishes (`RemoteNode.setDialsThroughRelays(_:)`).

## Development

```bash
swift build
swift test
```

The tests run real hosts and clients on 127.0.0.1, and a relay in-process, so they need no deployment. See [AGENTS.md](AGENTS.md) for conventions.
