import 'dart:async';
import 'dart:math';

import 'clock_rule.dart';
import 'sha256.dart';
import 'trusted_time_range.dart';

/// The clocks, the identifiers and the storage of one system. Each call can
/// throw. The identifiers are read only when there is a trusted time.
///
/// [tick] and [counter] are short and run in the main isolate. The other calls
/// can wait for a disk or for a service of the system, so the store makes them
/// only in [slow].
abstract class ClockDevice {
  /// Constant constructor for the subclasses.
  const ClockDevice();

  /// False when [tick] can stop while the device sleeps.
  bool get countsSleep => true;

  /// The milliseconds since the start of the device. The user cannot set it.
  int tick();

  /// A counter in milliseconds that goes on over a restart of the device, or null.
  int? counter() => null;

  /// A value that stays the same for one run of the device.
  String bootId();

  /// A value that another device does not have.
  String deviceId();

  /// The saved text, null when there is none. It throws when there is one
  /// that cannot be read.
  String? read();

  /// Replaces the saved text.
  void write(String text);

  /// Runs [action], which calls this device, for at most [limit]. A desktop
  /// system runs it in a helper isolate with a copy of this device. [key] is as
  /// in `SlowReads.run`.
  Future<T> slow<T>(Object key, T Function() action, {required Duration limit}) async => action();
}

/// What the storage and the system gave. An identifier is empty when it was not read.
typedef _Stored = ({String? text, bool isReadable, String boot, String device});

/// The answer and the clocks of its moment, null when they were not read.
typedef _Checked = ({ClockAnswer answer, ClockReading? now});

/// Keeps the trusted time in the storage of the app, so that it is still
/// there after a restart of the app or of the device.
///
/// It never throws an error of its own. When the storage fails, the trusted time of this process
/// stays in memory, and each check tries to save it again.
///
/// More than one process of the app, or more than one page of a browser, can
/// use the storage.
///
/// The clocks and the trusted time of this process stay in the main isolate: a
/// helper isolate gets only a copy, so it would lose them.
class ClockRecordStore {
  /// Creates the store. A test gives [wall].
  ClockRecordStore(this._device, {int Function()? wall}) : _wall = wall ?? _deviceClock;

  /// The app does not tell how long its request took.
  static const int trustedTimeError = 60000;

  /// The longest request of [updateTrustedTime].
  static const int maxTrip = 10000;

  /// The error of [updateTrustedTime] next to the trip: a server can send
  /// whole seconds, and the tick of Windows moves in steps of about 16 ms.
  static const int readError = 2000;

  /// The longest wait of the app for a save. A slower save goes on.
  static const Duration saveLimit = Duration(seconds: 5);

  /// The longest wait for the storage when the caller gives none.
  static const Duration checkLimit = Duration(seconds: 15);
  static const int _maxReads = 3;
  static const int _maxReadMilliseconds = 1000;

  final ClockDevice _device;
  final int Function() _wall;

  /// The record of the trusted time that this process got.
  ClockRecord? _own;

  /// True when the app gave a trusted time and the clock could not be read.
  bool _isTimeLost = false;

  static int _deviceClock() => DateTime.now().millisecondsSinceEpoch;

  /// Runs [fetch], the request of the app, and saves its answer when it is
  /// fresh. False when it is not saved: the earlier trusted time then stays.
  /// An error of [fetch] goes to the caller.
  Future<bool> updateTrustedTime(Future<DateTime> Function() fetch) async {
    final start = _orNull(_device.tick);
    final wall = _wall();
    final time = await fetch();
    final end = _orNull(_device.tick);
    if (start == null || end == null || end < start) return false;
    // The tick of a browser can stop in sleep. Only the device clock shows it.
    final slept = _device.countsSleep ? 0 : (_wall() - wall).abs();
    final trip = end - start;
    if (max(trip, slept) > maxTrip) return false;
    // The server read its clock between the two ticks. A stop of the app after
    // the second one changes nothing, because the tick of the middle is saved.
    await setTrustedTime(time.millisecondsSinceEpoch, error: (trip + 1) ~/ 2 + readError, tick: start + trip ~/ 2);
    return !_isTimeLost;
  }

  /// Saves the trusted time with the clocks of this moment, or with [tick]. It
  /// counts for this process at once, and the answer comes after the save.
  Future<void> setTrustedTime(int milliseconds, {int error = trustedTimeError, int? tick}) async {
    final ClockRecord own;
    try {
      tick ??= _device.tick();
      final counter = _orNull(_device.counter);
      own = _own = ClockRecord(
        trusted: milliseconds,
        error: error,
        trustedTick: tick,
        lastTick: tick,
        isExact: true,
        // This process needs no identifier to know its own record.
        boot: '',
        device: '',
        salt: randomHex(),
        counter: counter,
        counterFloor: counter == null ? null : milliseconds - error,
      );
      _isTimeLost = false;
    } on Object {
      _isTimeLost = true;
      return;
    }
    await _save(own, isOwn: true);
  }

  /// Null when the app never gave a trusted time: the check then has nothing to compare.
  ///
  /// Throws a [TimeoutException] when the storage does not answer in [limit]. The
  /// trusted time of this process needs no storage: then the answer comes after
  /// half of the [limit].
  Future<ClockAnswer?> check(int tolerance, {Duration limit = checkLimit}) async =>
      (await _check(tolerance, limit))?.answer;

  /// The earliest and the latest possible real time, empty when they are not
  /// known. It also saves the tick, as [check] does.
  Future<TrustedTimeRange> trustedNow(int tolerance, {Duration limit = checkLimit}) async {
    try {
      if (await _check(tolerance, limit) case (answer: (record: final record?, state: _, reason: _, rest: _), now: final now?)) {
        final (:earliest, :latest) = rangeOf(record, now, countsSleep: _device.countsSleep);
        return TrustedTimeRange(earliest: _utc(earliest), latest: latest == null ? null : _utc(latest));
      }
    } on ArgumentError {
      // The user can write a number in the record that is no date.
    } on TimeoutException {
      // The storage does not answer.
    }
    return const TrustedTimeRange();
  }

  static DateTime _utc(int milliseconds) => DateTime.fromMillisecondsSinceEpoch(milliseconds, isUtc: true);

  Future<_Checked?> _check(int tolerance, Duration limit) async {
    final hasOwn = _own != null;
    _Stored? stored;
    try {
      stored = await _device.slow((this, hasOwn), _loader(_device, hasOwn: hasOwn), limit: hasOwn ? limit ~/ 2 : limit);
    } on TimeoutException {
      if (_own == null) rethrow;
    } on Object {
      // The helper isolate did not start.
      if (_own == null) return _unknown('state_not_readable');
    }
    // From here to the end nothing waits, so no other call changes the record.
    if (_own case final own? when stored != null) {
      _own = own.withIds(boot: _hash(own.salt, stored.boot), device: _hash(own.salt, stored.device));
    }
    final text = stored?.text;
    final loaded = text == null ? null : decode(text);
    if (loaded != null && _isReplacedBy(loaded, stored!)) _own = null;
    final record = _own ?? loaded;
    if (record == null) {
      if (!stored!.isReadable) return _unknown('state_not_readable');
      if (_isTimeLost) return _unknown('clock_not_readable');
      // A text that is no record: there was a trusted time, and it is lost.
      return text == null ? null : _unknown('no_trusted_time');
    }
    final now = _readClocks(record, stored);
    if (now == null) return _unknown('clock_not_readable');
    final answer = assessClock(record, now, tolerance, countsSleep: _device.countsSleep);
    final next = answer.record!;
    if (_own != null) _own = next;
    // The answer does not wait for the save. A storage that did not answer gets no second call.
    if (stored != null && encode(next) != text) unawaited(_save(next, isOwn: _own != null));
    return (answer: answer, now: now);
  }

  static _Checked _unknown(String reason) =>
      (answer: (state: ClockState.unknown, reason: reason, rest: null, record: null), now: null);

  /// True when another process saved a newer trusted time. The boot
  /// identifier proves that the ticks fit together.
  bool _isReplacedBy(ClockRecord other, _Stored stored) {
    final own = _own;
    return own != null &&
        other.isExact &&
        other.trustedTick > own.trustedTick &&
        other.boot.isNotEmpty &&
        other.boot == _hash(other.salt, stored.boot);
  }

  /// The system can stop the process between two reads, so the tick is read
  /// before and after the clock. It comes after the load: a tick that is older
  /// than the record would look like a restart.
  ClockReading? _readClocks(ClockRecord record, _Stored? stored) {
    try {
      for (var i = 0; i < _maxReads; i++) {
        final tick = _device.tick();
        final counter = _orNull(_device.counter);
        final wall = _wall();
        if (_device.tick() - tick > _maxReadMilliseconds) continue;
        return ClockReading(
          tick: tick,
          wall: wall,
          boot: _hash(record.salt, stored?.boot ?? ''),
          device: _hash(record.salt, stored?.device ?? ''),
          isSameProcess: identical(record, _own),
          counter: counter,
        );
      }
    } on Object {
      // The same answer as for a clock that cannot be read in one step.
    }
    return null;
  }

  /// A failed save changes no answer: the trusted time of this process stays in
  /// memory, and the next check saves it again.
  Future<void> _save(ClockRecord record, {required bool isOwn}) async {
    try {
      await _device.slow(record, _saver(_device, record, isOwn: isOwn), limit: saveLimit);
    } on Object {
      // See above.
    }
  }

  // The next two functions are static, because their closures go to the helper
  // isolate: they must not hold the store.

  static _Stored Function() _loader(ClockDevice device, {required bool hasOwn}) => () {
        String? text;
        var isReadable = true;
        try {
          text = device.read();
        } on Object {
          isReadable = false;
        }
        final needsIds = hasOwn || text != null;
        return (
          text: text,
          isReadable: isReadable,
          boot: needsIds ? _orNull(device.bootId) ?? '' : '',
          device: needsIds ? _orNull(device.deviceId) ?? '' : '',
        );
      };

  static void Function() _saver(ClockDevice device, ClockRecord record, {required bool isOwn}) => () {
        var full = record;
        if (isOwn && (record.boot.isEmpty || record.device.isEmpty)) {
          full = record.withIds(
            boot: _hash(record.salt, _orNull(device.bootId) ?? ''),
            device: _hash(record.salt, _orNull(device.deviceId) ?? ''),
          );
        }
        device.write(encode(full));
      };

  static String _hash(String salt, String value) => value.isEmpty ? '' : sha256Hex(salt + value);

  static T? _orNull<T>(T Function() read) {
    try {
      return read();
    } on Object {
      return null;
    }
  }

  static const String _version = '1';
  static const String _empty = '-';

  /// The last part, so a text with a missing or a wrong end is found.
  static const String _end = 'END';

  /// The text of [record] for the storage.
  static String encode(ClockRecord record) => [
        _version,
        record.trusted,
        record.error,
        record.trustedTick,
        record.lastTick,
        record.isExact,
        if (record.boot.isEmpty) _empty else record.boot,
        if (record.device.isEmpty) _empty else record.device,
        record.salt,
        record.counter ?? _empty,
        record.counterFloor ?? _empty,
        _end,
      ].join(' ');

  /// Null for a text that is not a full record of this version.
  static ClockRecord? decode(String text) {
    final parts = text.split(' ');
    if (parts.length != 12 || parts.first != _version || parts.last != _end) return null;
    if (parts.sublist(1, 5).map(_number).toList()
        case [final trusted?, final error?, final trustedTick?, final lastTick?]) {
      final isExact = bool.tryParse(parts[5]);
      if (isExact == null) return null;
      return ClockRecord(
        trusted: trusted,
        error: error,
        trustedTick: trustedTick,
        lastTick: lastTick,
        isExact: isExact,
        boot: parts[6] == _empty ? '' : parts[6],
        device: parts[7] == _empty ? '' : parts[7],
        salt: parts[8],
        counter: _number(parts[9]),
        counterFloor: _number(parts[10]),
      );
    }
    return null;
  }

  /// Null for a number above the largest [DateTime]. The user can write any
  /// text, and JavaScript reads a very long number as Infinity.
  static int? _number(String text) {
    final number = int.tryParse(text);
    // JavaScript also reads `-0`, and its text is no whole number. The sum is 0.
    return number == null || number.abs() > 8640000000000000 ? null : number + 0;
  }
}
