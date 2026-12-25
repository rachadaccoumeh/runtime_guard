import Foundation

/// Keeps the trusted time in the Keychain, so that it is still there after
/// a restart of the app or of the device.
///
/// An error of the Keychain never throws: the trusted time of this process
/// also stays in memory, and each check tries to save it again.
///
/// Only one process of an app runs at a time, so the trusted time of this
/// process is always the newest one.
final class ClockRecordStore {
  /// Reads one clock in milliseconds.
  typealias Clock = () -> Int64

  /// The app does not tell how long its request took.
  static let trustedTimeError: Int64 = 60_000

  /// A Keychain write has a cost for the device, so a record with only a slightly newer tick waits.
  private static let writeInterval: Int64 = 60_000
  private static let sameTimeDifference: Int64 = 2_000
  private static let maximumReads = 3
  private static let maximumReadMilliseconds: Int64 = 1_000
  /// The last date that Dart can hold. Swift stops the app when a sum is too large.
  private static let largestValue: Int64 = 8_640_000_000_000_000

  private let tick: Clock
  private let awake: Clock
  private let wall: Clock
  private let read: () -> DeviceOnlyKeychainItem.ReadResult
  private let write: (String) -> Bool

  /// Apart from `storageLock`: the main thread must not wait for the Keychain.
  private let arrivalLock = NSLock()
  private var arrived: ClockRecord?
  /// The last trusted time that counted. It stays after a check took it.
  private var newest: ClockRecord?

  private let storageLock = NSLock()
  /// The record of the trusted time that this process got.
  private var own: ClockRecord?
  /// The record that is in the Keychain, as far as this process knows.
  private var saved: ClockRecord?

  init(
    tick: @escaping Clock, awake: @escaping Clock, wall: @escaping Clock,
    read: @escaping () -> DeviceOnlyKeychainItem.ReadResult, write: @escaping (String) -> Bool
  ) {
    self.tick = tick
    self.awake = awake
    self.wall = wall
    self.read = read
    self.write = write
  }

  /// Does not use the Keychain, so it can run on the main thread. The next
  /// check sees the new time. An app can call this after each server response,
  /// so a time that says the same as a very new one changes nothing.
  func setTrustedTime(_ milliseconds: Int64) {
    arrivalLock.lock()
    defer { arrivalLock.unlock() }
    let tickNow = tick()
    if let known = newest {
      let passed = tickNow - known.trustedTick
      let difference = abs(milliseconds - known.trusted - passed)
      if (0..<Self.writeInterval).contains(passed), difference <= Self.sameTimeDifference { return }
    }
    newest = ClockRecord(
      trusted: milliseconds, error: Self.trustedTimeError, trustedTick: tickNow,
      lastTick: tickNow, lastAwake: awake(), isExact: true)
    arrived = newest
  }

  /// Writes the latest trusted time, when no check did it before.
  func save() {
    storageLock.lock()
    defer { storageLock.unlock() }
    takeArrived()
    if let own = own { store(own) }
  }

  func check(tolerance: Int64) -> ClockAnswer {
    storageLock.lock()
    defer { storageLock.unlock() }
    takeArrived()
    // The record comes first. A tick that is older than the record would look like a restart.
    var record = own
    if record == nil {
      switch read() {
      case .unavailable: return ClockAnswer(state: .unknown, reason: "state_not_readable")
      case .missing: break
      case .value(let text, _): record = Self.decode(text)
      }
      saved = record
    }
    guard let now = readClocks() else { return ClockAnswer(state: .unknown, reason: "clock_not_readable") }
    let answer = ClockRule.assess(record, now: now, tolerance: tolerance)
    if let next = answer.record {
      if own != nil { own = next }
      store(next)
    }
    return answer
  }

  private func takeArrived() {
    arrivalLock.lock()
    defer { arrivalLock.unlock() }
    guard let record = arrived else { return }
    own = record
    arrived = nil
  }

  private func store(_ record: ClockRecord) {
    guard isWorthWriting(record), let text = Self.encode(record), write(text) else { return }
    saved = record
  }

  private func isWorthWriting(_ record: ClockRecord) -> Bool {
    guard var same = saved else { return true }
    let passed = record.lastTick - same.lastTick
    same.lastTick = record.lastTick
    same.lastAwake = record.lastAwake
    return same != record || passed >= Self.writeInterval
  }

  /// The system can stop the process between two reads, so the tick is
  /// read before and after the other clocks.
  private func readClocks() -> ClockReading? {
    for _ in 0..<Self.maximumReads {
      let before = tick()
      let reading = ClockReading(tick: before, awake: awake(), wall: wall(), isSameProcess: own != nil)
      if tick() - before <= Self.maximumReadMilliseconds { return reading }
    }
    return nil
  }

  static func encode(_ record: ClockRecord) -> String? {
    (try? JSONEncoder().encode(record)).flatMap { String(data: $0, encoding: .utf8) }
  }

  /// Nil for a text that is not a full record of this version.
  static func decode(_ text: String) -> ClockRecord? {
    guard let record = try? JSONDecoder().decode(ClockRecord.self, from: Data(text.utf8)),
      record.version == ClockRecord.currentVersion,
      [record.trusted, record.error, record.trustedTick, record.lastTick, record.lastAwake]
        .allSatisfy({ (-largestValue...largestValue).contains($0) })
    else { return nil }
    return record
  }
}
