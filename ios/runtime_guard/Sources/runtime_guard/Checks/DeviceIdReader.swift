import Foundation

/// Gives one identifier for this app on this device.
///
/// The first call makes a random identifier and stores it in a Keychain
/// item that stays on this device. Each later call returns the stored
/// value. An app that already has an identifier gives it on the first
/// call, and that value is stored in place of a random one.
///
/// The item is not in a backup that another device can use, so a new
/// device gets a new identifier. The item is gone after the user erases
/// the device.
///
/// Limits: the system does not promise that a Keychain item stays when
/// the app is deleted. A device with a changed system can read and change
/// the item. Before the first unlock after a restart the item is not
/// readable: the answer then has no identifier.
enum DeviceIdReader {
  /// The item is not readable now. A later call can succeed.
  static let unavailableSignal = "keychain_unavailable"

  /// The longest identifier that an app can give.
  static let maximumLength = 128

  private static let lock = NSLock()
  private static let storedIdentifier = DeviceOnlyKeychainItem(
    service: "runtime_guard.device_id", account: "install_identifier")

  static func read(existingId: String?) -> DeviceIdMessage {
    // Two calls at the same time must not make two identifiers.
    lock.lock()
    defer { lock.unlock() }
    var answer = resolve(
      stored: storedIdentifier.read(), existingId: existingId,
      makeIdentifier: { UUID().uuidString }, write: storedIdentifier.write)
    if Runtime.isOnMac { answer.signals.append(Runtime.onMacReason) }
    return answer
  }

  /// The decision, with no access to the Keychain.
  static func resolve(
    stored: DeviceOnlyKeychainItem.ReadResult, existingId: String?,
    makeIdentifier: () -> String, write: (String) -> Bool
  ) -> DeviceIdMessage {
    let given = usable(existingId)
    let rejected = existingId != nil && given == nil ? ["existing_id_rejected"] : []
    switch stored {
    case .unavailable:
      return DeviceIdMessage(kind: .unknown, value: nil, signals: rejected + [unavailableSignal])
    case .value(let value, _):
      let differs = given != nil && given != value ? ["existing_id_differs"] : []
      return DeviceIdMessage(kind: .keychain, value: value, signals: rejected + differs)
    case .missing:
      let value = given ?? makeIdentifier()
      // An identifier that is not stored changes on the next start, so it is not an answer.
      guard write(value) else {
        return DeviceIdMessage(kind: .unknown, value: nil, signals: rejected + ["identifier_not_stored"])
      }
      let origin = given == nil ? "new_identifier" : "existing_id_stored"
      return DeviceIdMessage(kind: .keychain, value: value, signals: rejected + [origin])
    }
  }

  /// The identifier of the app, or nil when it is empty or too long.
  static func usable(_ identifier: String?) -> String? {
    guard let text = identifier?.trimmingCharacters(in: .whitespacesAndNewlines),
      !text.isEmpty, text.count <= maximumLength
    else { return nil }
    return text
  }
}
