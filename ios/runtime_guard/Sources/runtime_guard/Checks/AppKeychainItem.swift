import Foundation

enum KeychainError: Error {
  case notRemoved
}

/// A Keychain value of this app only.
///
/// Apps of one team can share a Keychain group. A ``DeviceOnlyKeychainItem``
/// with a fixed account is then one item for all of them, and a reset in one
/// app looks like moved data in the other. So the account has the bundle
/// identifier.
///
/// Version 0.3.0 and earlier used the fixed account. Its value is copied one
/// time and stays where it is, because another app can still use it.
struct AppKeychainItem {
  private let own: DeviceOnlyKeychainItem
  private let shared: DeviceOnlyKeychainItem

  init(service: String, account: String, bundleIdentifier: String = Bundle.main.bundleIdentifier ?? "") {
    own = DeviceOnlyKeychainItem(service: service, account: "\(account).\(bundleIdentifier)")
    shared = DeviceOnlyKeychainItem(service: service, account: account)
  }

  func read() -> DeviceOnlyKeychainItem.ReadResult {
    switch own.read() {
    case .value("", _): return .missing
    case .missing: return copyShared()
    case let answer: return answer
    }
  }

  /// Returns true when the value is stored.
  func write(_ value: String) -> Bool {
    own.replace(with: value)
  }

  /// Leaves an empty value: with no item, the next read would copy the old
  /// shared value again. Returns true when the value is gone.
  func clear() -> Bool {
    own.replace(with: "")
  }

  /// Removes the old value for all apps of the team. Only for a value that an
  /// app can lose with no result against the user. Returns true when it is gone.
  func deleteShared() -> Bool {
    shared.delete()
  }

  private func copyShared() -> DeviceOnlyKeychainItem.ReadResult {
    let answer = shared.read()
    if case .value(let value, _) = answer, !own.replace(with: value) { return .unavailable }
    return answer
  }
}
