import Darwin
import Foundation

/// Compares the device clock with a trusted time that the app supplies
/// from its server. The anchor uses a clock that the user cannot set and
/// that also counts the time in sleep.
///
/// Limit: the anchor is lost when the process ends. Without an anchor the
/// result is "unknown".
enum TimeCheck {
  private static let lock = NSLock()
  private static var anchorServerSeconds: Double = 0
  private static var anchorTicks: UInt64 = 0

  static func setTrustedTime(serverEpochMilliseconds: Int64) {
    lock.lock()
    defer { lock.unlock() }
    anchorServerSeconds = Double(serverEpochMilliseconds) / 1000
    anchorTicks = mach_continuous_time()
  }

  static func check(config: NativeConfigMessage) -> CheckResultMessage {
    guard let skew = skewSeconds() else { return result(.timeSpoofing, .unknown, ["no_trusted_time"]) }
    return verdict(.timeSpoofing, signals: abs(skew) > Double(config.timeToleranceSeconds) ? ["clock_skew"] : [])
  }

  private static func skewSeconds() -> Double? {
    lock.lock()
    defer { lock.unlock() }
    guard anchorTicks != 0 else { return nil }
    let trustedNow = anchorServerSeconds + seconds(fromTicks: mach_continuous_time() - anchorTicks)
    return Date().timeIntervalSince1970 - trustedNow
  }

  private static func seconds(fromTicks ticks: UInt64) -> Double {
    var timebase = mach_timebase_info_data_t()
    mach_timebase_info(&timebase)
    return Double(ticks) * Double(timebase.numer) / Double(timebase.denom) / 1_000_000_000
  }
}
