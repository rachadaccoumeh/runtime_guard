import Foundation

/// Reads values that the code signature gives to the app.
enum AppIdentity {
  private static let lock = NSLock()
  private static let probe = DeviceOnlyKeychainItem(service: "runtime_guard.app_identity", account: "probe")
  private static let prefixLength = 10

  /// The App ID prefix of the app. It is the Team ID for all apps but
  /// some old ones, which have their own prefix. The system puts it at
  /// the start of the Keychain access group of each item that the app
  /// stores.
  ///
  /// Returns nil when the access group has no such prefix, for example
  /// in a simulator build with no signature.
  static func appIdentifierPrefix() -> String? {
    lock.lock()
    defer { lock.unlock() }
    if case .missing = probe.read() { _ = probe.write("probe") }
    guard case .value(_, accessGroup: let accessGroup?) = probe.read() else { return nil }
    let prefix = String(accessGroup.prefix { $0 != "." })
    return isAppIdentifierPrefix(prefix) ? prefix : nil
  }

  /// An App ID prefix has 10 characters: capital letters and digits.
  static func isAppIdentifierPrefix(_ text: String) -> Bool {
    text.count == prefixLength && text.allSatisfy { $0.isASCII && ($0.isNumber || $0.isUppercase) }
  }
}
