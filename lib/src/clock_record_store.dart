import 'clock_rule.dart';
import 'messages.g.dart';
import 'sha256.dart';

/// The clocks, the identifiers and the storage of one system. Each call can
/// throw. The identifiers are read only when there is a trusted time.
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
}

/// Keeps the trusted time in the storage of the app, so that it is still
/// there after a restart of the app or of the device.
///
/// It never throws. When the storage fails, the trusted time of this process
/// stays in memory, and each check tries to save it again.
///
/// More than one process of the app, or more than one page of a browser, can
/// use the storage.
class ClockRecordStore {
  /// Creates the store. A test gives [wall].
  ClockRecordStore(this._device, {int Function()? wall}) : _wall = wall ?? _deviceClock;

  /// The app does not tell how long its request took.
  static const int trustedTimeError = 60000;
  static const int _maxReads = 3;
  static const int _maxReadMilliseconds = 1000;

  final ClockDevice _device;
  final int Function() _wall;

  /// The record of the trusted time that this process got.
  ClockRecord? _own;

  /// True when the app gave a trusted time and the clock could not be read.
  bool _isTimeLost = false;

  static int _deviceClock() => DateTime.now().millisecondsSinceEpoch;

  /// Saves the trusted time with the clocks of this moment.
  void setTrustedTime(int milliseconds) {
    try {
      final tick = _device.tick();
      final counter = _orNull(_device.counter);
      final salt = randomHex();
      final own = _own = ClockRecord(
        trusted: milliseconds,
        error: trustedTimeError,
        trustedTick: tick,
        lastTick: tick,
        isExact: true,
        boot: _hash(salt, _device.bootId),
        device: _hash(salt, _device.deviceId),
        salt: salt,
        counter: counter,
        counterFloor: counter == null ? null : milliseconds - trustedTimeError,
      );
      _isTimeLost = false;
      _write(encode(own));
    } on Object {
      _isTimeLost = true;
    }
  }

  /// Null when the app never gave a trusted time: the check then has nothing to compare.
  ClockAnswer? check(int tolerance) {
    final String? text;
    try {
      text = _device.read();
    } on Object {
      if (_own case final own?) return _compare(own, null, tolerance);
      return (state: CheckState.unknown, reason: 'state_not_readable', record: null);
    }
    final loaded = text == null ? null : decode(text);
    if (loaded != null && _isReplacedBy(loaded)) _own = null;
    final record = _own ?? loaded;
    if (record != null) return _compare(record, text, tolerance);
    if (_isTimeLost) return _clockNotReadable;
    // A text that is no record: there was a trusted time, and it is lost.
    return text == null ? null : (state: CheckState.unknown, reason: 'no_trusted_time', record: null);
  }

  static const ClockAnswer _clockNotReadable =
      (state: CheckState.unknown, reason: 'clock_not_readable', record: null);

  /// [text] is the saved text, null when there is none or when it cannot be read.
  ClockAnswer _compare(ClockRecord record, String? text, int tolerance) {
    // The record comes first. A tick that is older than the record would look like a restart.
    final now = _readClocks(record);
    if (now == null) return _clockNotReadable;
    final answer = assessClock(record, now, tolerance, countsSleep: _device.countsSleep);
    final next = answer.record!;
    if (_own != null) _own = next;
    final nextText = encode(next);
    if (nextText != text) _write(nextText);
    return answer;
  }

  /// True when another process saved a newer trusted time. The boot
  /// identifier proves that the ticks fit together.
  bool _isReplacedBy(ClockRecord other) {
    final own = _own;
    return own != null &&
        other.isExact &&
        other.trustedTick > own.trustedTick &&
        other.boot.isNotEmpty &&
        other.boot == _hash(other.salt, _device.bootId);
  }

  /// The system can stop the process between two reads, so the tick is read
  /// before and after the clock.
  ClockReading? _readClocks(ClockRecord record) {
    final boot = _hash(record.salt, _device.bootId);
    final device = _hash(record.salt, _device.deviceId);
    try {
      for (var i = 0; i < _maxReads; i++) {
        final tick = _device.tick();
        final counter = _orNull(_device.counter);
        final wall = _wall();
        if (_device.tick() - tick > _maxReadMilliseconds) continue;
        return ClockReading(
          tick: tick,
          wall: wall,
          boot: boot,
          device: device,
          isSameProcess: identical(record, _own),
          counter: counter,
        );
      }
    } on Object {
      // The same answer as for a clock that cannot be read in one step.
    }
    return null;
  }

  void _write(String text) => _orNull(() => _device.write(text));

  static String _hash(String salt, String Function() read) {
    final value = _orNull(read) ?? '';
    return value.isEmpty ? '' : sha256Hex(salt + value);
  }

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
    if (parts.sublist(1, 5).map(int.tryParse).toList()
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
        counter: int.tryParse(parts[9]),
        counterFloor: int.tryParse(parts[10]),
      );
    }
    return null;
  }
}
