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

    /// The account's device records.
    public let registry: DeviceRegistry
    private let store: any KeychainStoring
    private let exclusionsService: String

    /// Creates the circle over `store`.
    public init(store: any KeychainStoring, configuration: RemoteAccessConfiguration) {
        self.registry = DeviceRegistry(store: store, configuration: configuration)
        self.store = store
        self.exclusionsService = configuration.exclusionsService
    }

    /// Every device on the account, sorted by name, with whether each is
    /// in the circle.
    public func devices() throws -> [Device] {
        let excluded = try excludedIDs()
        return try registry.records().map { Device(record: $0, isIncluded: !excluded.contains($0.endpointID)) }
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

    /// The endpoint IDs switched off.
    private func excludedIDs() throws -> Set<String> {
        Set(try store.readAll(service: exclusionsService, synchronized: true).map(\.account))
    }
}
