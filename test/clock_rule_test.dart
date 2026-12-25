import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/src/clock_rule.dart';

const _minute = 60 * 1000;
const _hour = 60 * _minute;
const _day = 24 * _hour;
const _tolerance = 5 * _minute;

/// The trusted time of the cases.
const _t = 1800000000000;

const _clean = (ClockState.clean, null);
const _behind = (ClockState.detected, 'clock_behind');
const _ahead = (ClockState.detected, 'clock_ahead');
const _notVerified = (ClockState.unknown, 'not_verified_since_reboot');
const _notProved = (ClockState.unknown, 'same_boot_not_proved');

/// The trusted time came 10 hours after the start of the device, the last check 2 hours later.
ClockRecord _record({String boot = 'boot', int trustedTick = 10 * _hour, int lastTick = 12 * _hour}) => ClockRecord(
      trusted: _t,
      error: _minute,
      trustedTick: trustedTick,
      lastTick: lastTick,
      isExact: true,
      boot: boot,
      device: 'device',
      salt: 'salt',
      counter: 1000 * _hour,
      counterFloor: _t - _minute,
    );

ClockAnswer _assess(
  int tick,
  int wall, {
  String boot = 'boot',
  String device = 'device',
  bool isSameProcess = false,
  bool countsSleep = true,
  int? counter,
  ClockRecord? saved,
}) =>
    assessClock(
      saved ?? _record(),
      ClockReading(
        tick: tick,
        wall: wall,
        boot: boot,
        device: device,
        isSameProcess: isSameProcess,
        counter: counter,
      ),
      _tolerance,
      countsSleep: countsSleep,
    );

extension on ClockAnswer {
  (ClockState, String?) get result => (state, reason);
}

void main() {
  test('in the same run a right clock is clean and a wrong one is found, also after an app restart', () {
    final right = _assess(13 * _hour, _t + 3 * _hour);
    expect(right.result, _clean);
    expect(right.record!.lastTick, 13 * _hour);
    expect(right.record!.isExact, isTrue);

    expect(_assess(13 * _hour, _t + 2 * _hour).result, _behind);
    expect(_assess(13 * _hour, _t + 27 * _hour).result, _ahead);
    expect(_assess(13 * _hour, 0).result, _behind);
  });

  test('a computer identifier that cannot be read changes nothing when the boot identifier is the same', () {
    final failed = _assess(13 * _hour, _t + 3 * _hour, device: '');
    expect(failed.result, _clean);
    expect(_assess(14 * _hour, _t + 4 * _hour, saved: failed.record).result, _clean);
    expect(_assess(13 * _hour, _t + 27 * _hour, device: '').result, _ahead);

    // With no proof of the same run, or with another computer, it is a lower limit only.
    for (final other in [
      _assess(13 * _hour, _t + 3 * _hour, device: '', boot: 'other'),
      _assess(13 * _hour, _t + 3 * _hour, device: '', boot: ''),
      _assess(13 * _hour, _t + 3 * _hour, device: 'other'),
    ]) {
      expect(other.result, _notVerified);
      expect(other.record!.isExact, isFalse);
    }
  });

  test('the limit is the tolerance plus the error of the trusted time and of the tick', () {
    const limit = _tolerance + _minute + 10 * _hour ~/ 10000;
    expect(_assess(20 * _hour, _t + 10 * _hour + limit).result, _clean);
    expect(_assess(20 * _hour, _t + 10 * _hour + limit + 1).result, _ahead);
    expect(_assess(20 * _hour, _t + 10 * _hour - limit).result, _clean);
    expect(_assess(20 * _hour, _t + 10 * _hour - limit - 1).result, _behind);
  });

  test('a clock that is ahead proves nothing when the tick can stop in sleep', () {
    expect(
      _assess(13 * _hour, _t + 27 * _hour, countsSleep: false).result,
      (ClockState.unknown, 'clock_ahead_not_proved'),
    );
    expect(_assess(13 * _hour, _t + 2 * _hour, countsSleep: false).result, _behind);
    expect(_assess(13 * _hour, _t + 3 * _hour, countsSleep: false).result, _clean);
  });

  test('after a restart of the device only a clock below the lower limit is found', () {
    const quarter = _hour ~/ 4;
    final behind = _assess(quarter, _t + _hour, boot: 'other');
    expect(behind.result, _behind);
    final record = behind.record!;
    expect(record.trusted, _t + 2 * _hour - _minute - 2 * _hour ~/ 10000);
    expect(
      (record.error, record.trustedTick, record.lastTick, record.isExact, record.boot),
      (0, 0, quarter, false, 'other'),
    );

    expect(_assess(quarter, _t + 5 * _hour ~/ 2, boot: 'other').result, _notVerified);
    expect(_assess(quarter, _t + 30 * _day, boot: 'other').result, _notVerified);
    // A lower tick proves the restart, also when the boot identifier cannot be read.
    expect(_assess(quarter, _t + _hour, boot: '').result, _behind);
    // The next checks of the new run go on with the lower limit.
    expect(_assess(_hour, _t + 30 * _day, boot: 'other', saved: record).result, _notVerified);
    expect(_assess(_hour, _t + 2 * _hour, boot: 'other', saved: record).result, _behind);
  });

  test('a new boot identifier with a tick that goes on is no proof of a restart', () {
    final answer = _assess(15 * _hour, _t + 5 * _hour, boot: 'other');
    expect(answer.result, _notVerified);
    expect((answer.record!.isExact, answer.record!.boot, answer.record!.trusted), (false, 'other', _t));
    // With the new identifier in the record, the next check does not say "same run".
    expect(_assess(16 * _hour, _t + 6 * _hour, boot: 'other', saved: answer.record).result, _notVerified);
    expect(_assess(15 * _hour, _t + 4 * _hour, boot: 'other').result, _behind);
  });

  test('with no boot identifier only the process that got the trusted time has an exact answer', () {
    expect(_assess(13 * _hour, _t + 3 * _hour, boot: '', isSameProcess: true).result, _clean);
    expect(_assess(13 * _hour, _t + 27 * _hour, boot: '', isSameProcess: true).result, _ahead);

    expect(_assess(13 * _hour, _t + 3 * _hour, boot: '').result, _notProved);
    expect(_assess(13 * _hour, _t + 2 * _hour, boot: '').result, _behind);
    expect(_assess(13 * _hour, _t + 30 * _day, boot: '').result, _notVerified);
    expect(_assess(13 * _hour, _t + 3 * _hour, boot: '', saved: _record(boot: '')).result, _notProved);
  });

  test('an exact record with no proof of the same run gets a new last tick only near the line', () {
    expect(_assess(13 * _hour, _t + 3 * _hour, boot: '').record!.lastTick, 13 * _hour);
    expect(_assess(13 * _hour, _t + 30 * _day, boot: '').record!.lastTick, 12 * _hour);

    // The trusted time came 2 minutes after a start, so a quick restart looks the same.
    final early = _record(trustedTick: 2 * _minute, lastTick: 2 * _minute);
    expect(_assess(3 * _minute, _t + _minute, boot: '', saved: early).record!.lastTick, 2 * _minute);
    // The error of the trusted time counts two times, as in the Swift rule.
    const limit = 2 * (_tolerance + _minute);
    for (final (trustedTick, lastTick) in [(limit, limit), (limit + 1000, limit + _minute)]) {
      final saved = _record(trustedTick: trustedTick, lastTick: trustedTick);
      expect(_assess(limit + _minute, _t + _minute, boot: '', saved: saved).record!.lastTick, lastTick);
    }
  });

  test('the tick and the counter of another device or page or of a copied virtual machine are not added', () {
    // An identifier that cannot be read is another device only without the same boot identifier.
    for (final (device, boot) in [('other', 'boot'), ('', 'other'), ('', '')]) {
      final copied = _assess(100 * _hour, _t + 3 * _hour, device: device, boot: boot, counter: 9000 * _hour);
      expect(copied.result, _notVerified);
      expect(copied.record!.trusted, _t + 2 * _hour - _minute - 2 * _hour ~/ 10000);
      expect(copied.record!.trustedTick, 100 * _hour);
      expect(copied.record!.counter, isNull);
    }
    final snapshot = _assess(11 * _hour, _t + 3 * _hour);
    expect(snapshot.result, _notVerified);
    expect(snapshot.record!.trustedTick, 11 * _hour);
    // The process that got the trusted time is on the same device, also when its identifier cannot be read.
    expect(_assess(13 * _hour, _t + 3 * _hour, device: '', isSameProcess: true).result, _clean);
  });

  test('a tick that is a little lower is two reads in the wrong order, not a restart', () {
    final answer = _assess(12 * _hour - 5000, _t + 2 * _hour);
    expect(answer.result, _clean);
    expect(answer.record!.lastTick, 12 * _hour);
  });

  test('a counter that goes on over a restart gives a higher lower limit', () {
    // The Mac was off for 48 hours. The counter knows it, the tick does not.
    const counter = 1050 * _hour;
    expect(_assess(_hour, _t + 40 * _hour, boot: 'other').result, _notVerified);
    final behind = _assess(_hour, _t + 40 * _hour, boot: 'other', counter: counter);
    expect(behind.result, _behind);
    expect(_assess(_hour, _t + 40 * _hour, boot: 'other', counter: counter, saved: behind.record).result, _behind);
    // It never proves a right clock, and a counter that started again says nothing.
    expect(_assess(_hour, _t + 50 * _hour, boot: 'other', counter: counter).result, _notVerified);
    expect(_assess(_hour, _t + 40 * _hour, boot: 'other', counter: 5).result, _notVerified);
  });

  test('a wrong clock with no proof of the same run keeps the reason why a right one is not clean', () {
    String? restOf(int wall, {String boot = 'boot', String device = 'device'}) =>
        _assess(13 * _hour, wall, boot: boot, device: device).rest;
    expect(restOf(_t), isNull);
    for (final (boot, device) in [('other', 'device'), ('', '')]) {
      final right = _assess(13 * _hour, _t + 3 * _hour, boot: boot, device: device);
      expect(right.state, ClockState.unknown);
      expect(_assess(13 * _hour, _t - 24 * _hour, boot: boot, device: device).result, _behind);
      expect(restOf(_t - 24 * _hour, boot: boot, device: device), right.reason);
    }
  });

  test('with no record there is no trusted time', () {
    const now = ClockReading(tick: _hour, wall: _t, boot: 'boot', device: 'device', isSameProcess: false);
    expect(assessClock(null, now, _tolerance), (state: ClockState.unknown, reason: 'no_trusted_time', rest: null, record: null));
  });
}
