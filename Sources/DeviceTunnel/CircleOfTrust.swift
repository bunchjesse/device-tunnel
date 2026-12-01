import Foundation

/// The devices on the account that may reach each other.
///
/// A device is in the circle while its record is in the ``DeviceRegistry``
/// and nobody switched it off. Every device in the circle can reach every
/// other one, in both directions, with no pairing step: holding the
/// account's iCloud Keychain is what admits a device, since only a device
/// signed in to the account, with the app's Keychain access group, can
/// read or write the registry.
///
/// Any device can switch any device off (``setIncluded(_:endpointID:)``),
/// and the switch is a synchronized item of its own, so it reaches every
/// device and a device republishing its record never clears it. A device
/// that is switched off is turned away by every host and dials none. It
/// still holds the account's Keychain, so it could switch itself back on:
/// the switch keeps out a device the user doesn't want in the circle, and
/// a lost one is shut out by removing it from the Apple Account.
public struct CircleOfTrust: Sendable {
    /// One device on the account and whether it's in the circle.
    public struct Device: Sendable, Hashable, Identifiable {
        public var id: String { record.endpointID }
        /// The device's registry record.
        public let record: DeviceRecord
        /// Whether the device is in the circle: nobody switched it off.
        public let isIncluded: Bool
    }

    /// One consistent read of the account's device records and switches.
    public struct Snapshot: Sendable, Equatable {
        /// Every readable record on the account, sorted by name.
        public let records: [DeviceRecord]
        /// Endpoint IDs whose switch is off.
        public let excludedIDs: Set<String>

        /// Creates a snapshot from `records` and `excludedIDs`.
        public init(records: [DeviceRecord], excludedIDs: Set<String>) {
            self.records = records
            self.excludedIDs = excludedIDs
        }

        /// Whether nobody switched `endpointID` off.
        public func includes(_ endpointID: String) -> Bool {
            !excludedIDs.contains(endpointID)
        }

        /// Whether both `host` and `device` are switched on.
        public func allows(host: String, device: String) -> Bool {
            includes(host) && includes(device)
        }

        /// Whether `endpointID` appears in ``records``.
        public func isListed(_ endpointID: String) -> Bool {
            records.contains { $0.endpointID == endpointID }
        }

        /// Every record in ``records`` except `endpointID`.
        public func otherRecords(excluding endpointID: String) -> [DeviceRecord] {
            records.filter { $0.endpointID != endpointID }
        }

        /// Every device on the account with its switch state.
        public var devices: [Device] {
            records.map { Device(record: $0, isIncluded: includes($0.endpointID)) }
        }
    }

    /// The account's device records.
    public let registry: DeviceRegistry
    private let store: any KeychainStoring
    private let exclusionsService: String
    /// Serializes async Keychain operations and keeps blocking Security calls
    /// off Swift's cooperative thread pool. Shared across copies of this value.
    private let queue: DispatchQueue

    /// Creates the circle over `store`.
    public init(store: any KeychainStoring, configuration: RemoteAccessConfiguration) {
        self.registry = DeviceRegistry(store: store, configuration: configuration)
        self.store = store
        self.exclusionsService = configuration.exclusionsService
        self.queue = DispatchQueue(label: "dev.bunch.DeviceTunnel.circle", qos: .userInitiated)
    }

    /// Every device on the account, sorted by name, with whether each is
    /// in the circle.
    public func devices() throws -> [Device] {
        try snapshot().devices
    }

    /// Reads the registry and switches together in one pass.
    public func snapshot() throws -> Snapshot {
        let excluded = try excludedIDs()
        let records = try registry.records()
        return Snapshot(records: records, excludedIDs: excluded)
    }

    /// The record of `endpointID` while the device is in the circle: on
    /// the account and not switched off. Nil otherwise.
    public func member(_ endpointID: String) throws -> DeviceRecord? {
        guard try includes(endpointID), let record = try registry.record(for: endpointID) else { return nil }
        return record
    }

    /// Whether nobody switched `endpointID` off. Says nothing about
    /// whether the device is on the account; ``member(_:)`` checks both.
    public func includes(_ endpointID: String) throws -> Bool {
        try store.read(service: exclusionsService, account: endpointID, synchronized: true) == nil
    }

    /// Whether both `host` and `device` are switched on in the circle.
    public func allows(host: String, device: String) throws -> Bool {
        try includes(host) && includes(device)
    }

    /// Switches `endpointID` on or off for every device on the account.
    /// Hosts turn a device away once they see it switched off; call
    /// ``RemoteHostService/enforceCircle()`` and ``RemoteHostLink/circleChanged()``
    /// on this device to apply it here at once.
    public func setIncluded(_ included: Bool, endpointID: String) throws {
        if included {
            try store.delete(service: exclusionsService, account: endpointID, synchronized: true)
        } else {
            try store.write(Data(endpointID.utf8), service: exclusionsService, account: endpointID, synchronized: true)
        }
    }

    /// Removes a device from the account's list, for a device that is gone
    /// for good. A device that is still signed in publishes its record
    /// again; its switch stays as it was, so one switched off comes back
    /// switched off.
    public func remove(endpointID: String) throws {
        try registry.remove(endpointID: endpointID)
    }

    // MARK: - Serialized off-pool async API

    /// Reads the registry and switches together off the cooperative thread
    /// pool, ordered behind any pending write on this circle.
    public func readSnapshot() async throws -> Snapshot {
        try await onQueue { try self.snapshot() }
    }

    /// Reads every switched-off endpoint ID in one Keychain query, off the
    /// cooperative thread pool.
    public func readExcludedIDs() async throws -> Set<String> {
        try await onQueue { try self.excludedIDs() }
    }

    /// Switches `endpointID` on or off, serialized off the cooperative pool so
    /// rapid flips land in order.
    public func updateIncluded(_ included: Bool, endpointID: String) async throws {
        try await onQueue { try self.setIncluded(included, endpointID: endpointID) }
    }

    /// Publishes `record`, serialized off the cooperative pool so concurrent
    /// updates land in order.
    public func publish(_ record: DeviceRecord) async throws {
        try await onQueue { try self.registry.publish(record) }
    }

    /// Removes `endpointID`'s registry record, serialized off the cooperative pool.
    public func removeDevice(endpointID: String) async throws {
        try await onQueue { try self.remove(endpointID: endpointID) }
    }

    /// Checks ``allows(host:device:)`` off the cooperative thread pool.
    public func checkAllowed(host: String, device: String) async throws -> Bool {
        try await onQueue { try self.allows(host: host, device: device) }
    }

    /// Checks ``includes(_:)`` off the cooperative thread pool.
    public func checkIncluded(_ endpointID: String) async throws -> Bool {
        try await onQueue { try self.includes(endpointID) }
    }

    /// Checks ``member(_:)`` off the cooperative thread pool.
    public func checkMember(_ endpointID: String) async throws -> DeviceRecord? {
        try await onQueue { try self.member(endpointID) }
    }

    /// Checks ``DeviceRegistry/record(for:)`` off the cooperative thread pool.
    public func checkRecord(for endpointID: String) async throws -> DeviceRecord? {
        try await onQueue { try self.registry.record(for: endpointID) }
    }

    /// Runs blocking Keychain work on ``queue``, off Swift's cooperative pool.
    private func onQueue<T: Sendable>(_ work: @escaping @Sendable () throws -> T) async throws -> T {
        try await withCheckedThrowingContinuation { continuation in
            queue.async {
                continuation.resume(with: Result { try work() })
            }
        }
    }

    /// The endpoint IDs switched off.
    private func excludedIDs() throws -> Set<String> {
        Set(try store.readAll(service: exclusionsService, synchronized: true).map(\.account))
    }
}
