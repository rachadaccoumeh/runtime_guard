import Foundation
import Security

/// One Keychain text value that stays on this device.
///
/// The item never syncs. A backup copy of it is usable only on the device
/// that made it, so the item is absent after a restore to a different
/// device. The item is readable after the first unlock of the device.
struct DeviceOnlyKeychainItem {
  let service: String
  let account: String

  enum ReadResult {
    case value(String, accessGroup: String?)
    case missing
    /// The Keychain gave no answer, for example before the first unlock.
    case unavailable
  }

  func read() -> ReadResult {
    var query = identity
    query[kSecReturnData as String] = true
    query[kSecReturnAttributes as String] = true
    query[kSecMatchLimit as String] = kSecMatchLimitOne
    var found: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &found)
    if status == errSecItemNotFound { return .missing }
    guard status == errSecSuccess,
      let attributes = found as? [String: Any],
      let data = attributes[kSecValueData as String] as? Data,
      let value = String(data: data, encoding: .utf8)
    else { return .unavailable }
    return .value(value, accessGroup: attributes[kSecAttrAccessGroup as String] as? String)
  }

  /// Returns true when the value is stored.
  func write(_ value: String) -> Bool {
    var attributes = identity
    attributes[kSecValueData as String] = Data(value.utf8)
    attributes[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
    return SecItemAdd(attributes as CFDictionary, nil) == errSecSuccess
  }

  /// Stores the value in place of the present one. The old value stays until
  /// the new one is there, also when the app stops in between.
  func replace(with value: String) -> Bool {
    let change = [kSecValueData as String: Data(value.utf8)]
    let status = SecItemUpdate(identity as CFDictionary, change as CFDictionary)
    return status == errSecItemNotFound ? write(value) : status == errSecSuccess
  }

  /// Returns true when the item is absent after the call.
  func delete() -> Bool {
    let status = SecItemDelete(identity as CFDictionary)
    return status == errSecSuccess || status == errSecItemNotFound
  }

  private var identity: [String: Any] {
    [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: account,
    ]
  }
}
