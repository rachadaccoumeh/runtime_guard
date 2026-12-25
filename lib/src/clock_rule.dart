import 'dart:math';

// This file and the other clock files import no Flutter library, so plain Dart
// can compile them for the memory tools in tool/soak.

/// The saved trusted time. All times are in milliseconds. A tick is the time
/// since the start of the device: the user cannot set it.
///
/// The device clock is never in the record. A record with the highest clock
/// value would alarm an honest user whose clock was ahead one time.
class ClockRecord {
  /// Creates a record.
  const ClockRecord({
    required this.trusted,
    required this.error,
    required this.trustedTick,
    required this.lastTick,
    required this.isExact,
    required this.boot,
    required this.device,
    required this.salt,
    this.counter,
    this.counterFloor,
  });

  /// The trusted time, or a time that the real time is not below.
  final int trusted;

  /// The largest error of [trusted].
  final int error;

  /// The tick at [trusted].
  final int trustedTick;

  /// The last tick that was saved.
  final int lastTick;

  /// True for a trusted time of one known run of the device, false for a
  /// lower limit only.
  final bool isExact;

  /// Salted hash of the boot identifier, empty when it could not be read.
  final String boot;

  /// Salted hash of the device identifier, empty when it could not be read.
  final String device;

  /// The salt of the two hashes.
  final String salt;

  /// A counter that goes on over a restart of the device (macOS), at the
  /// moment of the trusted time.
  final int? counter;

  /// The real time was not below this value at [counter].
  final int? counterFloor;

  /// The real time is not below this value at [tick] of the same run of the device.
  int floor(int tick) => trusted - error + (tick - trustedTick) - drift(tick);

  /// The largest error of the tick itself: 100 parts in a million.
  int drift(int tick) => _drift(tick - trustedTick);

  /// The lower limit that the counter gives. A counter that is not higher
  /// started again, so it gives none.
  int? floorOfCounter(int? now) {
    final (start, floor) = (counter, counterFloor);
    if (now == null || start == null || floor == null || now <= start) return null;
    return floor + (now - start) - _drift(now - start);
  }

  static int _drift(int milliseconds) => milliseconds ~/ 10000;

  /// Adds the hashes that this record does not have yet. Only for a record of
  /// this process: for another one, they can be from another run of the device.
  ClockRecord withIds({required String boot, required String device}) => _copyWith(
        boot: this.boot.isEmpty ? boot : null,
        device: this.device.isEmpty ? device : null,
      );

  ClockRecord _copyWith({int? lastTick, bool? isExact, String? boot, String? device}) => ClockRecord(
        trusted: trusted,
        error: error,
        trustedTick: trustedTick,
        lastTick: lastTick ?? this.lastTick,
        isExact: isExact ?? this.isExact,
        boot: boot ?? this.boot,
        device: device ?? this.device,
        salt: salt,
        counter: counter,
        counterFloor: counterFloor,
      );
}

/// The values of one moment.
class ClockReading {
  /// Creates a reading.
  const ClockReading({
    required this.tick,
    required this.wall,
    required this.boot,
    required this.device,
    required this.isSameProcess,
    this.counter,
  });

  /// The time since the start of the device.
  final int tick;

  /// The device clock.
  final int wall;

  /// Hash of the boot identifier with the salt of the record, empty when it cannot be read.
  final String boot;

  /// Hash of the device identifier with the salt of the record, empty when it cannot be read.
  final String device;

  /// True when this process got the trusted time of the record. A process
  /// does not live through a restart of the device, so this proves the same run.
  final bool isSameProcess;

  /// See [ClockRecord.counter]. Null when the system has none.
  final int? counter;
}

/// The states of the time check, as in `CheckState`, which needs Flutter.
enum ClockState {
  /// The clock is right.
  clean,

  /// The clock is wrong.
  detected,

  /// There is no proof.
  unknown,
}

/// The answer of the rule. [record] is the record to save, null when there is none.
/// [rest] is for a detected answer: the reason why the check could not be clean here,
/// also with a right clock. Null when it could.
typedef ClockAnswer = ({ClockState state, String? reason, String? rest, ClockRecord? record});

/// Two reads can come in the wrong order, so a tick that is a little lower proves nothing.
const int _tickMargin = 5000;

/// Compares the device clock with the saved trusted time. It calls no platform
/// code. The Kotlin and the Swift code have the same rule, but here each
/// detected reason is weak: the user can change the saved record.
///
/// [tolerance] is the permitted difference. [countsSleep] is false when the
/// tick can stop while the device sleeps: a clock that is ahead then proves
/// nothing.
ClockAnswer assessClock(ClockRecord? saved, ClockReading now, int tolerance, {bool countsSleep = true}) {
  if (saved == null) return (state: ClockState.unknown, reason: 'no_trusted_time', rest: null, record: null);

  final record = _prepare(saved, now);
  final isSameBoot = _isSameBoot(record, now);
  final error = record.error + record.drift(now.tick);
  final isBehind = now.wall < record.floor(now.tick) - tolerance;
  final isAhead = now.wall > record.trusted + (now.tick - record.trustedTick) + tolerance + error;
  final moved = now.tick > record.lastTick ? record._copyWith(lastTick: now.tick) : record;

  if (record.isExact && isSameBoot) {
    return switch ((isBehind, isAhead)) {
      (true, _) => (state: ClockState.detected, reason: 'clock_behind', rest: null, record: moved),
      (_, false) => (state: ClockState.clean, reason: null, rest: null, record: moved),
      _ when countsSleep => (state: ClockState.detected, reason: 'clock_ahead', rest: null, record: moved),
      _ => (state: ClockState.unknown, reason: 'clock_ahead_not_proved', rest: null, record: moved),
    };
  }
  // An exact record with no proof of the same run stays as it is.
  final next = record.isExact ? record : moved;
  final counterFloor = record.floorOfCounter(now.counter);
  final unproved = record.isExact && !isAhead ? 'same_boot_not_proved' : 'not_verified_since_reboot';
  if (isBehind || (counterFloor != null && now.wall < counterFloor - tolerance)) {
    return (state: ClockState.detected, reason: 'clock_behind', rest: unproved, record: next);
  }
  if (record.isExact && !isAhead) {
    return (
      state: ClockState.unknown,
      reason: unproved,
      rest: null,
      // A new run can look like this one when the trusted time came soon after a start.
      record: record.trustedTick > 2 * (tolerance + error) ? moved : record,
    );
  }
  return (state: ClockState.unknown, reason: unproved, rest: null, record: next);
}

/// The earliest and the latest possible real time. [record] is the record that
/// [assessClock] gave for this run of the device. The latest time is null when
/// the same run is not proved, and when the tick can stop while the device
/// sleeps. The device clock is not in the answer.
({int earliest, int? latest}) rangeOf(ClockRecord record, ClockReading now, {bool countsSleep = true}) {
  final floor = record.floor(now.tick);
  final isProved = countsSleep && record.isExact && _isSameBoot(record, now);
  return (
    earliest: max(floor, record.floorOfCounter(now.counter) ?? floor),
    latest: isProved ? record.trusted + (now.tick - record.trustedTick) + record.error + record.drift(now.tick) : null,
  );
}

bool _isSameBoot(ClockRecord record, ClockReading now) =>
    now.isSameProcess || (record.boot.isNotEmpty && record.boot == now.boot);

/// Makes the record a lower limit when the device or its run is not surely the same.
ClockRecord _prepare(ClockRecord record, ClockReading now) {
  // One failed read of the identifier must not cost the user the trusted time:
  // the same run of a device is also the same device.
  final isDeviceKnown = record.device.isNotEmpty && now.device.isNotEmpty;
  final isOtherDevice = isDeviceKnown
      ? !now.isSameProcess && now.device != record.device
      : !_isSameBoot(record, now);
  final isTickLower = now.tick < record.lastTick - _tickMargin;
  final isBootKnown = record.boot.isNotEmpty && now.boot.isNotEmpty;

  // The tick and the counter of another device, or of a copy of a virtual
  // machine, say nothing about the saved time.
  final isCopy = isOtherDevice || (isTickLower && isBootKnown && record.boot == now.boot);
  if (isCopy || isTickLower) {
    return ClockRecord(
      trusted: record.floor(record.lastTick),
      error: 0,
      // After a restart of the device the full tick is new time.
      trustedTick: isCopy ? now.tick : 0,
      lastTick: now.tick,
      isExact: false,
      boot: now.boot,
      device: now.device,
      salt: record.salt,
      counter: isCopy ? null : record.counter,
      counterFloor: isCopy ? null : record.counterFloor,
    );
  }
  // A container can give a new identifier while the tick goes on, and
  // Windows forgets it at a sign-out, so this proves no restart.
  if (!now.isSameProcess && isBootKnown && record.boot != now.boot) {
    return record._copyWith(isExact: false, boot: now.boot);
  }
  return record;
}
