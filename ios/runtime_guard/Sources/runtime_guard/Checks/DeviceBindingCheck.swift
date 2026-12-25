import Foundation

/// Finds app data that came from a different device.
///
/// Two records hold the same random value:
/// - a marker file in the app data, which moves with a backup or a
///   device transfer;
/// - a Keychain item that stays on the device that made it.
///
/// A marker file with no Keychain item means that the app data moved.
/// A Keychain item with no marker file is a new install on the same
/// device, which is normal.
///
/// Limits: the system does not promise what happens to Keychain items
/// when the app is deleted, and a restore to the same device can lose
/// them. Both cases report "device key missing".
enum DeviceBindingCheck {
  private static let lock = NSLock()
  private static let keychainItem = AppKeychainItem(service: "runtime_guard.device_binding", account: "marker")
  private static let markerFolder = "runtime_guard"
  private static let markerName = "device_marker"

  static func check() -> CheckResultMessage {
    lock.lock()
    defer { lock.unlock() }
    guard let markerFile = markerFileURL() else { return unknown("marker_folder_unavailable") }
    let hasMarker = FileManager.default.fileExists(atPath: markerFile.path)
    let recorded = hasMarker ? try? String(contentsOf: markerFile, encoding: .utf8) : nil
    if hasMarker && recorded == nil { return unknown("marker_unreadable") }

    switch decide(marker: recorded, key: keychainItem.read()) {
    case .report(let answer):
      return answer
    case .recordNewKey:
      let value = UUID().uuidString
      // The Keychain item first: a stop between the two writes then looks
      // like a new install, not like moved data.
      guard keychainItem.write(value) else { return unknown("device_key_unavailable") }
      return write(value, to: markerFile) ? result(.deviceBinding, .clean) : unknown("marker_not_written")
    case .recordMarker(let value):
      return write(value, to: markerFile) ? result(.deviceBinding, .clean) : unknown("marker_not_written")
    }
  }

  enum Decision: Equatable {
    case report(CheckResultMessage)
    /// The first run on this device.
    case recordNewKey
    /// A new install on a device that already has a key.
    case recordMarker(String)
  }

  /// A Keychain that gives no answer, for example before the first unlock, is
  /// never a threat.
  static func decide(marker: String?, key: DeviceOnlyKeychainItem.ReadResult) -> Decision {
    switch (marker, key) {
    case (_, .unavailable):
      return .report(unknown("device_key_unavailable"))
    case (nil, .missing):
      return .recordNewKey
    case (nil, .value(let value, _)):
      return .recordMarker(value)
    case (.some, .missing):
      return .report(result(.deviceBinding, .detected, ["device_key_missing"]))
    case (.some(let recorded), .value(let value, _)):
      return .report(verdict(.deviceBinding, signals: recorded == value ? [] : ["device_key_changed"]))
    }
  }

  /// Removes both records. The next check records this device.
  ///
  /// The marker first: a marker with no Keychain item looks like moved data,
  /// also when the app stops in between. Throws when the marker stays.
  static func reset() throws {
    lock.lock()
    defer { lock.unlock() }
    if let markerFile = markerFileURL(), FileManager.default.fileExists(atPath: markerFile.path) {
      try FileManager.default.removeItem(at: markerFile)
    }
    _ = keychainItem.clear()
  }

  private static func unknown(_ reason: String) -> CheckResultMessage {
    result(.deviceBinding, .unknown, [reason])
  }

  /// The marker is in a folder that the system includes in backups.
  private static func markerFileURL() -> URL? {
    guard
      let support = try? FileManager.default.url(
        for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
    else { return nil }
    let folder = support.appendingPathComponent(markerFolder, isDirectory: true)
    do {
      try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    } catch {
      return nil
    }
    return folder.appendingPathComponent(markerName)
  }

  private static func write(_ value: String, to file: URL) -> Bool {
    (try? value.write(to: file, atomically: true, encoding: .utf8)) != nil
  }
}
