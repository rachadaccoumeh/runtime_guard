import Foundation

/// The saved trusted time. All times are in milliseconds. A tick is the
/// time since the start of the device, with sleep: the user cannot set it.
///
/// The device clock is never in the record. A record with the highest
/// clock value would alarm an honest user whose clock was ahead one time.
struct ClockRecord: Codable, Equatable {
  static let currentVersion = 1

  var version = Self.currentVersion
  /// The trusted time, or a time that the real time is not below.
  var trusted: Int64
  /// The largest error of `trusted`.
  var error: Int64
  /// The tick at `trusted`.
  var trustedTick: Int64
  /// The last tick that was saved.
  var lastTick: Int64
  /// The time without sleep at `lastTick`.
  var lastAwake: Int64
  /// True for a trusted time of one known run of the device, false for a
  /// lower limit only.
  var isExact: Bool

  /// The real time is not below this value at `tick` of the same run of the device.
  func floor(at tick: Int64) -> Int64 { trusted - error + (tick - trustedTick) - drift(at: tick) }

  /// The largest error of the tick itself: 100 parts in a million.
  func drift(at tick: Int64) -> Int64 { (tick - trustedTick) / 10_000 }
}

/// The values of one moment.
struct ClockReading {
  let tick: Int64
  /// The time since the start of the device, without sleep.
  let awake: Int64
  let wall: Int64
  /// True when this process got the trusted time of the record. A process
  /// does not live through a restart of the device, and iOS gives an app no
  /// other proof of the same run.
  let isSameProcess: Bool
}

/// The answer of the rule.
struct ClockAnswer {
  let state: CheckState
  let reason: String?
  /// The record to save, nil when there is none.
  var record: ClockRecord?
}

/// Compares the device clock with the saved trusted time. It calls no
/// system code. The Kotlin code has the same rule.
enum ClockRule {
  /// Two reads can come in the wrong order, so a value that is a little lower proves nothing.
  private static let margin: Int64 = 5_000

  /// - Parameter tolerance: the permitted difference
  static func assess(_ saved: ClockRecord?, now: ClockReading, tolerance: Int64) -> ClockAnswer {
    guard let saved = saved else { return ClockAnswer(state: .unknown, reason: "no_trusted_time") }

    let record = prepare(saved, now: now)
    let error = record.error + record.drift(at: now.tick)
    let isBehind = now.wall < record.floor(at: now.tick) - tolerance
    let isAhead = now.wall > record.trusted + (now.tick - record.trustedTick) + tolerance + error
    var moved = record
    if now.tick > record.lastTick {
      moved.lastTick = now.tick
      moved.lastAwake = now.awake
    }

    if record.isExact && now.isSameProcess {
      return isBehind || isAhead
        ? ClockAnswer(state: .detected, reason: "clock_skew", record: moved)
        : ClockAnswer(state: .clean, reason: nil, record: moved)
    }
    // An exact record with no proof of the same run stays as it is.
    let next = record.isExact ? record : moved
    if isBehind { return ClockAnswer(state: .detected, reason: "clock_behind", record: next) }
    if record.isExact && !isAhead {
      // A new run can look like this one when the trusted time came soon
      // after a start. A last tick of the new run would then give a false
      // "clock_ahead" later.
      let isSurelyThisRun = record.trustedTick > 2 * (tolerance + error)
      return ClockAnswer(state: .unknown, reason: "same_boot_not_proved", record: isSurelyThisRun ? moved : record)
    }
    // Too late for the same run, and too early for a new one, which adds its full tick to the last saved one.
    let earliestInNewRun = record.floor(at: record.lastTick) + now.tick - now.tick / 10_000
    if record.isExact && now.wall < earliestInNewRun - tolerance {
      return ClockAnswer(state: .detected, reason: "clock_ahead", record: next)
    }
    return ClockAnswer(state: .unknown, reason: "not_verified_since_reboot", record: next)
  }

  /// Makes the record a lower limit when the run of the device is surely another one.
  private static func prepare(_ record: ClockRecord, now: ClockReading) -> ClockRecord {
    var lowerLimit = record
    lowerLimit.isExact = false
    if now.tick < record.lastTick - margin {
      // The device started again, so the full tick is new time.
      lowerLimit.trusted = record.floor(at: record.lastTick)
      lowerLimit.error = 0
      lowerLimit.trustedTick = 0
      lowerLimit.lastTick = now.tick
      lowerLimit.lastAwake = now.awake
      return lowerLimit
    }
    // In one run, the time without sleep and the time in sleep never go down.
    let isAwakeLower = now.awake < record.lastAwake - margin
    let isSleepLower = now.tick - now.awake < record.lastTick - record.lastAwake - margin
    return !now.isSameProcess && (isAwakeLower || isSleepLower) ? lowerLimit : record
  }
}
