import 'dart:math';

import 'package:flutter/foundation.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/runtime_guard.dart';
import 'package:runtime_guard/src/clock_record_store.dart';
import 'package:runtime_guard/src/clock_rule.dart';
import 'package:runtime_guard/src/sha256.dart';
import 'package:runtime_guard/src/system_checks.dart';
import 'package:runtime_guard/src/unsupported_host.dart';

const _second = 1000;
const _minute = 60 * _second;
const _hour = 60 * _minute;
const _day = 24 * _hour;
const _tolerance = 5 * _minute;
const _t = 1800000000000;

const _clean = (ClockState.clean, null);

/// The storage that all processes share.
class _Disk {
  String? text;
  bool isReadable = true;
  bool isWritable = true;
}

class _Device extends ClockDevice {
  _Device(this.disk);

  final _Disk disk;
  int now = 10 * _hour;
  int? counterNow;
  String boot = 'boot-1';
  String device = 'device-1';
  bool isClockReadable = true;
  bool hasHelper = true;
  int idReads = 0;

  /// What the clock moves at each read.
  int step = 0;

  /// The tick moves in steps of this size.
  int resolution = 1;

  @override
  bool countsSleep = true;

  @override
  int tick() => isClockReadable ? (now += step) ~/ resolution * resolution : throw StateError('no clock');

  @override
  int? counter() => counterNow;

  @override
  String bootId() {
    idReads++;
    return boot.isEmpty ? throw StateError('no boot id') : boot;
  }

  @override
  String deviceId() => device.isEmpty ? throw StateError('no device id') : device;

  @override
  String? read() => disk.isReadable ? disk.text : throw StateError('locked');

  @override
  void write(String text) => disk.isWritable ? disk.text = text : throw StateError('full');

  @override
  Future<T> slow<T>(Object key, T Function() action, {required Duration limit}) async =>
      hasHelper ? action() : throw StateError('no helper isolate');
}

extension on ClockRecordStore {
  Future<(ClockState, String?)?> get result async => switch (await check(_tolerance)) {
        (:final state, :final reason, rest: _, record: _) => (state, reason),
        null => null,
      };
}

void main() {
  late _Disk disk;
  late _Device device;
  late int wall;

  setUp(() {
    disk = _Disk();
    device = _Device(disk);
    wall = _t;
  });

  /// A new start of the app.
  ClockRecordStore process() => ClockRecordStore(device, wall: () => wall);

  void pass(int milliseconds) {
    device.now += milliseconds;
    wall += milliseconds;
  }

  ClockRecord saved() => ClockRecordStore.decode(disk.text!)!;

  test('with no trusted time the check has no answer, reads no identifier and writes nothing', () async {
    expect(await process().result, isNull);
    device.isClockReadable = false;
    expect(await process().result, isNull);
    expect(device.idReads, 0);
    expect(disk.text, isNull);
  });

  test('the next process finds a clock change from the time when no process ran', () async {
    await process().setTrustedTime(_t);
    pass(3 * _hour);
    expect(await process().result, _clean);
    expect(saved().lastTick, 13 * _hour);
    wall -= _hour;
    expect(await process().result, (ClockState.detected, 'clock_behind'));
    wall += 48 * _hour;
    expect(await process().result, (ClockState.detected, 'clock_ahead'));
  });

  test('a new trusted time always replaces the old one', () async {
    await process().setTrustedTime(_t + 30 * _day);
    expect(await process().result, (ClockState.detected, 'clock_behind'));
    await process().setTrustedTime(_t);
    expect(await process().result, _clean);
  });

  test('a broken, a half and a newer record count as a lost trusted time and stay as they are', () async {
    await process().setTrustedTime(_t);
    final text = disk.text!;
    for (final broken in ['', 'x', text.substring(0, text.length - 1), text.replaceFirst('1', '2'), '$text 1']) {
      disk.text = broken;
      expect(await process().result, (ClockState.unknown, 'no_trusted_time'), reason: broken);
      expect(disk.text, broken);
    }
  });

  test('a record that cannot be read is unknown and is not written', () async {
    await process().setTrustedTime(_t);
    final text = disk.text;
    disk.isReadable = false;
    expect(await process().result, (ClockState.unknown, 'state_not_readable'));
    expect(disk.text, text);
  });

  test('the trusted time of this process counts when the storage fails and is saved later', () async {
    disk
      ..isReadable = false
      ..isWritable = false;
    final own = process();
    await own.setTrustedTime(_t);
    expect(await own.result, _clean);
    wall += _day;
    expect(await own.result, (ClockState.detected, 'clock_ahead'));
    wall -= _day;
    disk
      ..isReadable = true
      ..isWritable = true;
    expect(await own.result, _clean);
    expect(await process().result, _clean);
  });

  test('a helper that cannot start is a failed storage and gives no error', () async {
    device.hasHelper = false;
    final own = process();
    expect(await own.result, (ClockState.unknown, 'state_not_readable'));
    expect((await own.trustedNow(_tolerance)).earliest, isNull);
    await own.setTrustedTime(_t);
    expect(await own.result, _clean);
    expect((await own.trustedNow(_tolerance)).isProved, isTrue);
  });

  test('a clock that cannot be read is unknown only after a trusted time', () async {
    device.isClockReadable = false;
    final own = process();
    expect(await own.result, isNull);
    await own.setTrustedTime(_t);
    expect(await own.result, (ClockState.unknown, 'clock_not_readable'));

    device.isClockReadable = true;
    await own.setTrustedTime(_t);
    expect(await own.result, _clean);
    device.isClockReadable = false;
    expect(await own.result, (ClockState.unknown, 'clock_not_readable'));
  });

  test('a process that stops between the clock reads tries again, 3 times', () async {
    final own = process();
    await own.setTrustedTime(_t);
    device.step = 2 * _second;
    expect(await own.result, (ClockState.unknown, 'clock_not_readable'));
    expect(device.now, 10 * _hour + 6 * 2 * _second);
  });

  test('a trusted time that comes while a check waits for the storage counts and is saved in full', () async {
    final own = process();
    final result = own.result;
    await own.setTrustedTime(_t);
    expect(await result, _clean);
    expect([saved().boot, saved().device], everyElement(isNotEmpty));
    expect(await process().result, _clean);
  });

  test('a newer trusted time of another process counts', () async {
    final first = process();
    await first.setTrustedTime(_t + 30 * _day);
    pass(_minute);
    await process().setTrustedTime(_t + _minute);
    expect(await first.result, _clean);
    expect(saved().trusted, _t + _minute);
  });

  test('two pages of a browser keep their own answer, and a later page has a lower limit', () async {
    device.countsSleep = false;
    device.boot = device.device = 'page-1';
    final first = process();
    await first.setTrustedTime(_t);
    final other = _Device(disk)
      ..countsSleep = false
      ..boot = 'page-2'
      ..device = 'page-2'
      ..now = 100 * _day;
    final second = ClockRecordStore(other, wall: () => wall);
    expect(await second.result, (ClockState.unknown, 'not_verified_since_reboot'));
    await second.setTrustedTime(_t);
    expect(await first.result, _clean);
    expect(await second.result, _clean);
    wall += 8 * _hour; // the computer slept
    expect(await first.result, (ClockState.unknown, 'clock_ahead_not_proved'));
    wall = _t - _hour;
    device
      ..boot = 'page-3'
      ..device = 'page-3'
      ..now = 5;
    expect(await process().result, (ClockState.detected, 'clock_behind'));
  });

  /// A request of the app: the server reads its clock after [before], and the answer needs [after].
  Future<DateTime> Function() request(int before, int after) => () async {
        pass(before);
        final answer = DateTime.fromMillisecondsSinceEpoch(wall);
        pass(after);
        return answer;
      };

  test('a fresh answer is saved with the middle and half of the trip', () async {
    await process().setTrustedTime(_t - _day);
    expect(await process().updateTrustedTime(request(2 * _second, 4 * _second)), isTrue);
    final record = saved();
    expect(record.trusted, _t + 2 * _second);
    expect(record.trustedTick, 10 * _hour + 3 * _second);
    expect(record.error, 3 * _second + ClockRecordStore.readError);
    expect(await process().result, _clean);
  });

  test('an answer that is too old is refused and the earlier trusted time stays', () async {
    await process().setTrustedTime(_t);
    final text = disk.text;
    expect(await process().updateTrustedTime(request(5 * _second, 5 * _second + 1)), isFalse);
    // The system stopped the app after the answer.
    expect(await process().updateTrustedTime(request(0, _hour)), isFalse);
    expect(await process().updateTrustedTime(() async {
      device.now -= _second;
      return DateTime.fromMillisecondsSinceEpoch(_t);
    }), isFalse);
    device.isClockReadable = false;
    expect(await process().updateTrustedTime(request(0, 0)), isFalse);
    expect(disk.text, text);
  });

  test('the device clock counts only where the tick can stop in sleep', () async {
    Future<DateTime> sleep() async {
      final answer = DateTime.fromMillisecondsSinceEpoch(wall);
      wall += _hour;
      return answer;
    }

    expect(await process().updateTrustedTime(sleep), isTrue);
    device.countsSleep = false;
    expect(await process().updateTrustedTime(sleep), isFalse);
  });

  test('an error of the request goes to the app and changes nothing', () async {
    await expectLater(process().updateTrustedTime(() async => throw StateError('offline')), throwsStateError);
    await expectLater(process().updateTrustedTime(() => throw StateError('offline')), throwsStateError);
    expect(disk.text, isNull);
    expect(await process().result, isNull);
  });

  test('the range has both ends in the same run, and only the earliest time after a restart', () async {
    await process().setTrustedTime(_t);
    pass(10 * _hour);
    // The device clock is not in the answer.
    wall = 0;
    final range = await process().trustedNow(_tolerance);
    expect(range.isProved, isTrue);
    expect(range.earliest, DateTime.fromMillisecondsSinceEpoch(_t + 10 * _hour - _minute - 3600, isUtc: true));
    expect(range.latest, DateTime.fromMillisecondsSinceEpoch(_t + 10 * _hour + _minute + 3600, isUtc: true));

    device
      ..now = _hour
      ..boot = 'boot-2';
    final after = await process().trustedNow(_tolerance);
    expect((after.isProved, after.latest), (false, null));
    // The error of the tick in one hour is 360 ms.
    expect(after.earliest, range.earliest!.add(const Duration(hours: 1, milliseconds: -360)));
  });

  test('the range has no latest time when the same run is not proved or the tick can stop in sleep', () async {
    device.boot = '';
    final own = process();
    await own.setTrustedTime(_t);
    expect((await own.trustedNow(_tolerance)).isProved, isTrue);
    expect((await process().trustedNow(_tolerance)).latest, isNull);
    expect((await process().trustedNow(_tolerance)).earliest, isNotNull);
    device.countsSleep = false;
    expect((await own.trustedNow(_tolerance)).latest, isNull);
    expect((await own.trustedNow(_tolerance)).earliest, isNotNull);
  });

  test('the counter of macOS gives a later earliest time after a restart', () async {
    device.counterNow = 1000 * _hour;
    await process().setTrustedTime(_t);
    device
      ..now = _hour
      ..boot = 'boot-2'
      ..counterNow = 1050 * _hour;
    expect(
      (await process().trustedNow(_tolerance)).earliest!.millisecondsSinceEpoch,
      _t + 50 * _hour - _minute - 50 * _hour ~/ 10000,
    );
  });

  test('the range is empty with no trusted time and after an error', () async {
    Future<void> expectEmpty(String reason) async {
      final range = await process().trustedNow(_tolerance);
      expect((range.earliest, range.latest, range.isProved), (null, null, false), reason: reason);
    }

    await expectEmpty('no trusted time');
    await process().setTrustedTime(_t);
    final text = disk.text!;
    disk.text = 'x';
    await expectEmpty('broken record');
    disk.text = text.replaceFirst('$_t', '8640000000000000');
    await expectEmpty('a number that is no date');
    // JavaScript reads a very long number as Infinity.
    disk.text = text.replaceAll('${10 * _hour}', '9' * 400);
    await expectEmpty('a very long number');
    disk
      ..text = text
      ..isReadable = false;
    await expectEmpty('storage error');
    disk.isReadable = true;
    device.isClockReadable = false;
    await expectEmpty('no clock');
  });

  test('the text has no plain identifier and no equal hash in two records', () async {
    await process().setTrustedTime(_t);
    final first = saved();
    await process().setTrustedTime(_t);
    expect(disk.text, isNot(contains('boot-1')));
    expect(disk.text, isNot(contains('device-1')));
    expect(saved().boot, isNot(first.boot));
    expect(first.boot, sha256Hex('${first.salt}boot-1'));
  });

  test('a record is the same after a write and a read, also with no identifiers', () async {
    device
      ..boot = ''
      ..device = ''
      ..counterNow = 77;
    await process().setTrustedTime(_t);
    final record = saved();
    expect((record.boot, record.device, record.counter), ('', '', 77));
    expect(record.counterFloor, _t - _minute);
    expect(ClockRecordStore.encode(record), disk.text);
  });

  test('sha256Hex gives the published values', () {
    expect(sha256Hex(''), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
    expect(sha256Hex('abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
    expect(
      sha256Hex('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq'),
      '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1',
    );
    expect(sha256Hex('a' * 1000), '41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3');
  });

  test('the guard gives not supported until the first trusted time, and every reason is weak', () async {
    final guard = RuntimeGuard.withHost(UnsupportedHost(clock: process()));
    addTearDown(guard.stop);
    await guard.start(
      const RuntimeGuardConfig(
        checks: {Threat.timeSpoofing: ThreatAction.blockScreen, Threat.hooks: ThreatAction.blockScreen},
        enforce: true,
        unknownIsThreat: {Threat.timeSpoofing, Threat.hooks},
      ),
    );
    Future<ThreatResult> afterTrustedTime(int time) async {
      await guard.setTrustedTime(DateTime.fromMillisecondsSinceEpoch(time));
      await guard.scan();
      return guard.latestResults[Threat.timeSpoofing]!;
    }

    var result = guard.latestResults[Threat.timeSpoofing]!;
    expect((result.state, result.reasons.single), (CheckState.notSupported, platformNotSupported));

    result = await afterTrustedTime(_t);
    expect(result.state, CheckState.clean);
    for (final (time, reason) in [(_t - 2 * _day, 'clock_ahead'), (_t + 2 * _day, 'clock_behind')]) {
      result = await afterTrustedTime(time);
      expect((result.state, result.reasons.single), (CheckState.detected, reason));
      expect(result.isThreat, isFalse);
    }
    expect(guard.latestResults[Threat.hooks]!.state, CheckState.notSupported);
    expect(guard.blockingThreats.value, isEmpty);

    // A fresh answer runs the check at once, a refused one does not.
    expect(await guard.updateTrustedTime(request(0, _hour)), isFalse);
    await pumpEventQueue();
    expect(guard.latestResults[Threat.timeSpoofing]!.state, CheckState.detected);
    expect(await guard.updateTrustedTime(request(0, 0)), isTrue);
    await pumpEventQueue();
    expect(guard.latestResults[Threat.timeSpoofing]!.state, CheckState.clean);
    final range = await guard.trustedNow();
    expect(range.earliest!.millisecondsSinceEpoch, wall - ClockRecordStore.readError);
    expect(range.latest!.millisecondsSinceEpoch, wall + ClockRecordStore.readError);
  });

  // A debug build in a browser needs minutes and gigabytes for 4000.
  const histories = kIsWeb ? 400 : 4000;
  for (final system in _System.values) {
    test('random histories of honest ${system.name} users give no threat and a range with the real time', () async {
      final random = Random(20261224);
      var provedRanges = 0;
      for (var history = 0; history < histories; history++) {
        final user = _HonestUser(system, random);
        await user.run();
        provedRanges += user.provedRanges;
      }
      expect(provedRanges, system == _System.web ? 0 : greaterThan(histories));
    });
  }
}

enum _System { linux, container, macos, windows, noBootId, web }

/// A user with a right clock: up to one minute wrong, and a tick and a
/// counter with an error of up to 80 parts in a million. Two processes, or
/// two pages of a browser, use the storage.
class _HonestUser {
  _HonestUser(this.system, this.random) : speed = 1 + (random.nextInt(161) - 80) / 1000000 {
    devices = [for (var i = 0; i < 2; i++) _Device(disk)];
    for (final device in devices) {
      device
        ..now = 0
        ..countsSleep = system != _System.web
        // The tick of Windows moves in steps.
        ..resolution = system == _System.windows ? 16 : 1;
    }
    _setTicks(_upTo(_day));
    final counter = _upTo(900 * _day);
    if (system == _System.macos) _eachDevice((device) => device.counterNow = counter);
    startProcess(0);
    startProcess(1);
  }

  final _System system;
  final Random random;
  final double speed;
  final _Disk disk = _Disk();
  late final List<_Device> devices;
  final List<ClockRecordStore> stores = List.filled(2, ClockRecordStore(_Device(_Disk())));
  int real = _t;
  int ids = 0;
  int provedRanges = 0;

  /// `nextInt` stops at 49 days.
  int _upTo(int milliseconds) => (random.nextDouble() * milliseconds).toInt();

  void _eachDevice(void Function(_Device) action) => devices.forEach(action);

  void _setTicks(int tick) => _eachDevice((device) => device.now = tick);

  void startProcess(int number) {
    final device = devices[number];
    if (system == _System.web) {
      device
        ..now = random.nextInt(5 * _second)
        ..boot = 'page-${ids++}';
      device.device = device.boot;
    }
    stores[number] = ClockRecordStore(device, wall: () => real + random.nextInt(2 * _minute) - _minute);
  }

  void newBootId() {
    ids++;
    _eachDevice((device) => device.boot = system == _System.noBootId ? '' : 'boot-$ids');
  }

  void pass(int milliseconds, {bool isSleep = false}) {
    real += milliseconds;
    final counted = (milliseconds * speed).toInt();
    _eachDevice((device) {
      if (system != _System.web || !isSleep) device.now += counted;
      if (device.counterNow case final counter?) device.counterNow = counter + counted;
    });
  }

  void restart(int off) {
    if (system == _System.web) return pass(off, isSleep: true);
    // Windows hibernates the kernel at a shut down, so the tick goes on.
    final isFastStartup = system == _System.windows && random.nextBool();
    pass(off);
    // An empty battery starts the counter again.
    if (random.nextInt(10) == 0) _eachDevice((device) => device.counterNow = device.counterNow == null ? null : 0);
    if (!isFastStartup) _setTicks(0);
    pass(random.nextInt(2 * _minute));
    newBootId();
    startProcess(0);
    startProcess(1);
  }

  void moveToOtherDevice() {
    _setTicks(_upTo(200 * _day));
    final counter = _upTo(2000 * _day);
    _eachDevice((device) => device
      ..device = 'moved-$ids'
      ..counterNow = device.counterNow == null ? null : counter);
    newBootId();
    startProcess(0);
    startProcess(1);
  }

  Future<void> update(int number) async {
    final before = random.nextInt(8 * _second);
    final after = random.nextInt(8 * _second);
    final isSleep = random.nextBool();
    // Some servers send whole seconds.
    final unit = random.nextBool() ? _second : 1;
    final isAccepted = await stores[number].updateTrustedTime(() async {
      pass(before);
      final answer = real ~/ unit * unit;
      pass(after, isSleep: isSleep);
      return DateTime.fromMillisecondsSinceEpoch(answer);
    });
    // The clock of this user jumps, and in a browser it also counts.
    if (system == _System.web) return;
    if (before + after < 9 * _second) expect(isAccepted, isTrue);
    if (before + after > 11 * _second) expect(isAccepted, isFalse);
  }

  Future<void> run() async {
    newBootId();
    if (system == _System.web) [0, 1].forEach(startProcess);
    for (var i = 0; i < 25; i++) {
      final number = random.nextInt(2);
      switch (random.nextInt(16)) {
        case 0 || 1:
          pass(_upTo(3 * _day), isSleep: random.nextBool());
        case 2:
          pass(random.nextInt(10 * _minute));
        case 3:
          startProcess(number);
        case 4:
          restart(_upTo(90 * _day));
        case 5:
          restart(random.nextInt(_minute));
        case 6 || 7:
          // One second less than the permitted error, for the rounding of this device.
          await stores[number].setTrustedTime(real - random.nextInt(_minute - _second));
        case 8 when system == _System.container:
          newBootId();
          startProcess(0);
          startProcess(1);
        case 9 when random.nextInt(4) == 0 && system != _System.web:
          moveToOtherDevice();
        case 10:
          disk.isWritable = random.nextInt(4) != 0;
        case 11 || 12:
          await update(number);
        default:
          await check(number);
      }
    }
    await check(0);
    await check(1);
  }

  Future<void> check(int number) async {
    final range = await stores[number].trustedNow(_tolerance);
    final now = DateTime.fromMillisecondsSinceEpoch(real, isUtc: true);
    String reason() => '${system.name} $range $now ${disk.text}';
    expect(range.earliest?.isAfter(now) ?? false, isFalse, reason: reason());
    expect(range.latest?.isBefore(now) ?? false, isFalse, reason: reason());
    if (range.isProved) provedRanges++;

    final answer = await stores[number].check(_tolerance);
    if (answer == null) return;
    expect(answer.state, isNot(ClockState.detected), reason: '${system.name} ${answer.reason} ${disk.text}');
    final record = answer.record;
    if (record == null) return;
    final device = devices[number];
    expect(record.floor(device.now), lessThanOrEqualTo(real), reason: disk.text);
    expect(record.floorOfCounter(device.counterNow) ?? 0, lessThanOrEqualTo(real), reason: disk.text);
  }
}
