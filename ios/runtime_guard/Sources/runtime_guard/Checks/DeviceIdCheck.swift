import Foundation
import UIKit

/// Compares the vendor identifier of the device with a stored copy.
///
/// The system gives a new identifier when the user deletes all apps of
/// the vendor and installs one again. The stored copy stays on the
/// device, so a change shows that the app was removed and installed
/// again.
///
/// Limits: development installs can also change the identifier. A developer
/// reported the same for a restore of the same iPhone from its own backup and
/// for a change between TestFlight and the App Store.
enum DeviceIdCheck {
  private static let lock = NSLock()
  private static let storedIdentifier = AppKeychainItem(
    service: "runtime_guard.device_id", account: "vendor_identifier")

  static func check() async -> CheckResultMessage {
    // The identifier is absent after a restart, before the first unlock.
    guard let current = await MainActor.run(body: { UIDevice.current.identifierForVendor?.uuidString }) else {
      return result(.appReinstalled, .unknown, ["vendor_identifier_unavailable"])
    }
    return compare(current)
  }

  /// Removes the stored copy. The next check records the current identifier.
  /// Throws when the Keychain does not remove it, for example before the first unlock.
  static func reset() throws {
    lock.lock()
    defer { lock.unlock() }
    guard storedIdentifier.clear() else { throw KeychainError.notRemoved }
    // An other app of the team must not start with this old value.
    _ = storedIdentifier.deleteShared()
  }

  private static func compare(_ current: String) -> CheckResultMessage {
    lock.lock()
    defer { lock.unlock() }
    if let answer = decide(current: current, stored: storedIdentifier.read()) { return answer }
    return storedIdentifier.write(current)
      ? result(.appReinstalled, .clean) : result(.appReinstalled, .unknown, ["identifier_not_stored"])
  }

  /// Nil when there is no stored copy, so the current identifier must be
  /// recorded. A Keychain that gives no answer is never a threat.
  static func decide(current: String, stored: DeviceOnlyKeychainItem.ReadResult) -> CheckResultMessage? {
    switch stored {
    case .unavailable:
      return result(.appReinstalled, .unknown, ["stored_identifier_unavailable"])
    case .missing:
      return nil
    case .value(let recorded, _):
      return verdict(.appReinstalled, signals: recorded == current ? [] : ["vendor_identifier_changed"])
    }
  }
}
