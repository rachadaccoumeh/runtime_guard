import Darwin
import Foundation

/// Compares the device clock with a trusted time that the app supplies
/// from its server (see `ClockRule`). The trusted time is saved with a
/// clock that the user cannot set and that also counts the time in sleep.
///
/// Limit: iOS gives an app no identifier of the run of the device. So after
/// a restart of the app a right clock gives "unknown", not "clean".
enum TimeCheck {
  // One for the process: all Flutter engines share the record.
  private static let store = ClockRecordStore(
    tick: { milliseconds(fromTicks: mach_continuous_time()) },
    awake: { milliseconds(fromTicks: mach_absolute_time()) },
    wall: { Int64(Date().timeIntervalSince1970 * 1000) },
    read: item.read, write: item.replace)

  /// Apps of one team can share a Keychain group, so each app has an item
  /// of its own. Readable for tests.
  static let item = DeviceOnlyKeychainItem(
    service: "runtime_guard.trusted_time", account: Bundle.main.bundleIdentifier ?? "")

  static func setTrustedTime(serverEpochMilliseconds: Int64) {
    store.setTrustedTime(serverEpochMilliseconds)
  }

  /// Writes the trusted time to the Keychain. When it fails, each check tries again.
  static func saveTrustedTime() {
    store.save()
  }

  static func check(config: NativeConfigMessage) -> CheckResultMessage {
    let answer = store.check(tolerance: config.timeToleranceSeconds * 1000)
    return result(.timeSpoofing, answer.state, answer.reason.map { [$0] } ?? [])
  }

  /// The length of a raw tick can change with an update of the app, so it is never saved.
  private static func milliseconds(fromTicks ticks: UInt64) -> Int64 {
    var timebase = mach_timebase_info_data_t()
    mach_timebase_info(&timebase)
    return Int64(Double(ticks) * Double(timebase.numer) / Double(timebase.denom) / 1_000_000)
  }
}
