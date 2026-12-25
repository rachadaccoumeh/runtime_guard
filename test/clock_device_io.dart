import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/runtime_guard.dart';
import 'package:runtime_guard/src/clock_device_io.dart';
import 'package:runtime_guard/src/clock_device_linux.dart';
import 'package:runtime_guard/src/clock_device_macos.dart';
import 'package:runtime_guard/src/clock_device_windows.dart';
import 'package:runtime_guard/src/clock_file_device.dart';
import 'package:runtime_guard/src/clock_record_store.dart';
import 'package:runtime_guard/src/clock_rule.dart';
import 'package:runtime_guard/src/slow_reads.dart';
import 'package:runtime_guard/src/unsupported_host.dart';

/// The real clocks of this computer with the file in a test folder.
ClockFileDevice _device(String folder) => switch (Platform.operatingSystem) {
      'macos' => _Macos(folder),
      'windows' => _Windows(folder),
      _ => _Linux(folder),
    };

class _Macos extends MacosClockDevice {
  _Macos(this.dataFolder);
  @override
  final String dataFolder;
}

class _Windows extends WindowsClockDevice {
  _Windows(this.dataFolder);
  @override
  final String dataFolder;
}

class _Linux extends LinuxClockDevice {
  _Linux(this.dataFolder);
  @override
  final String dataFolder;
}

void main() {
  late Directory folder;

  setUp(() => folder = Directory.systemTemp.createTempSync('runtime_guard_clock'));
  tearDown(() async {
    // A check does not wait for its save.
    await _waitForSaves();
    folder.deleteSync(recursive: true);
  });

  test('a test of an app does not write to the real folder', () => expect(systemClockDevice(), isNull));

  test('the values of this computer can be read and are the same for the next process', () async {
    final device = _device(folder.path);
    final next = _device(folder.path);
    expect(device.bootId(), hasLength(greaterThan(30)));
    expect(next.bootId(), device.bootId());
    expect(device.deviceId(), isNotEmpty);
    expect(next.deviceId(), device.deviceId());

    final tick = device.tick();
    final time = DateTime.now();
    await Future<void>.delayed(const Duration(milliseconds: 300));
    final passed = DateTime.now().difference(time).inMilliseconds;
    expect(device.tick() - tick, closeTo(passed, 100));
  });

  test('the counter of macOS goes on', () async {
    final device = MacosClockDevice();
    final counter = device.counter();
    // A virtual machine can have none.
    if (counter == null) return;
    await Future<void>.delayed(const Duration(milliseconds: 300));
    expect(device.counter()! - counter, inInclusiveRange(200, 5000));
  }, testOn: 'mac-os');

  test('the next process reads the trusted time from the file', () async {
    final now = DateTime.now().millisecondsSinceEpoch;
    ClockRecordStore process() => ClockRecordStore(_device(folder.path));
    await process().setTrustedTime(now);
    expect((await process().check(300000))?.state, ClockState.clean);

    await process().setTrustedTime(now + 172800000);
    expect((await process().check(300000))?.reason, 'clock_behind');

    await _waitForSaves();
    final files = folder.listSync(recursive: true).whereType<File>().toList();
    expect(files, hasLength(1), reason: 'no temporary file stays');
    if (Platform.isLinux) expect(files.single.statSync().mode & 0x1ff, 0x180);
  });

  test('a save deletes the old temporary files of a process that ended, and no other file', () {
    final device = _device(folder.path);
    device.write('first');
    final record = device.file!;
    final old = DateTime.now().subtract(const Duration(minutes: 2));
    final parts = {
      for (final name in ['${record.path}.1.tmp', '${record.path}.2.tmp', '${record.path}x.tmp', '${record.path}.3.txt'])
        name: File(name)..createSync(),
    };
    for (final MapEntry(key: name, value: part) in parts.entries) {
      if (!name.endsWith('.2.tmp')) part.setLastModifiedSync(old);
    }
    device.write('second');
    expect(device.read(), 'second');
    expect([for (final part in parts.values) part.existsSync()], [false, true, true, true]);
  });

  test('a file that is no record is a lost trusted time, and no folder is no record', () async {
    final device = _device(folder.path);
    device.file!
      ..createSync(recursive: true)
      ..writeAsBytesSync(Uint8List.fromList([0xff, 1, 2]));
    expect((await ClockRecordStore(device).check(300000))?.reason, 'no_trusted_time');

    final blocked = _device('${device.file!.path}/below_a_file');
    expect(await ClockRecordStore(blocked).check(300000), isNull);
    final store = ClockRecordStore(blocked);
    await store.setTrustedTime(DateTime.now().millisecondsSinceEpoch);
    expect((await store.check(300000))?.state, ClockState.clean, reason: 'it stays in memory');
  });

  test('the Windows code knows a user profile that moved to another computer', () {
    expect(WindowsClockDevice().deviceId(), Platform.localHostname);
  });

  test('the Linux code closes the file for other users', () {
    final file = File('${folder.path}/file')..createSync();
    LinuxClockDevice().protect(file);
    expect(file.statSync().mode & 0x1ff, 0x180);
  }, testOn: '!windows');

  test('a file that cannot be read is unknown', () async {
    final device = _device(folder.path);
    device.file!.createSync(recursive: true);
    Process.runSync('chmod', ['000', device.file!.path]);
    expect((await ClockRecordStore(device).check(300000))?.reason, 'state_not_readable');
  }, testOn: 'mac-os');

  group('a storage that needs 2 seconds', () {
    const tolerance = 300000;
    late _Slow device;
    late ClockRecordStore store;

    setUp(() {
      device = _Slow(folder.path);
      store = ClockRecordStore(device);
    });

    test('does not stop the app, and the trusted time counts at once and is correct', () async {
      final gaps = <int>[];
      final watch = Stopwatch()..start();
      final timer = Timer.periodic(const Duration(milliseconds: 50), (_) {
        gaps.add(watch.elapsedMilliseconds);
        watch.reset();
      });
      final save = store.setTrustedTime(DateTime.now().millisecondsSinceEpoch);
      final range = await store.trustedNow(tolerance, limit: const Duration(milliseconds: 200));
      final now = DateTime.now();
      expect(range.isProved, isTrue, reason: 'it needs no storage');
      expect(range.earliest!.isBefore(now) && range.latest!.isAfter(now), isTrue);
      await save;
      timer.cancel();
      expect(gaps.length, greaterThan(20));
      expect(gaps.reduce((a, b) => a > b ? a : b), lessThan(1000));

      // The next start of the app. The record has the tick of the call, not of the save.
      final record = ClockRecordStore.decode(device.read()!)!;
      expect(device.tick() - record.trustedTick, greaterThan(1900));
      expect((await ClockRecordStore(_device(folder.path)).check(tolerance))?.state, ClockState.clean);
    });

    test('gives a timeout after the limit, and the range is then empty', () async {
      const limit = Duration(milliseconds: 200);
      final watch = Stopwatch()..start();
      await expectLater(store.check(tolerance, limit: limit), throwsA(isA<TimeoutException>()));
      expect((await store.trustedNow(tolerance, limit: limit)).earliest, isNull);
      expect(watch.elapsedMilliseconds, lessThan(1900));
    });

    test('ends a scan at its time limit with unknown', () async {
      final guard = RuntimeGuard.withHost(UnsupportedHost(clock: store));
      addTearDown(guard.stop);
      final watch = Stopwatch()..start();
      await guard.start(
        const RuntimeGuardConfig(
          checks: {Threat.timeSpoofing: ThreatAction.blockScreen},
          enforce: true,
          scanTimeout: Duration(milliseconds: 200),
        ),
      );
      expect(watch.elapsedMilliseconds, lessThan(1900));
      final result = guard.latestResults[Threat.timeSpoofing]!;
      expect((result.state, result.reasons.single), (CheckState.unknown, 'scan_timeout'));
      expect(guard.blockingThreats.value, isEmpty);
    });
  });
}

Future<void> _waitForSaves() => SlowReads.shared.run('saves', _nothing, limit: const Duration(seconds: 20));

void _nothing() {}

/// A company computer with no network: each call of the storage waits.
class _Slow extends ClockFileDevice {
  _Slow(this.dataFolder);

  static const _wait = Duration(seconds: 2);

  @override
  final String dataFolder;

  @override
  String get appId => _device(dataFolder).appName;

  @override
  int tick() => _device(dataFolder).tick();

  @override
  String bootId() => _device(dataFolder).bootId();

  @override
  String deviceId() => _device(dataFolder).deviceId();

  @override
  Uint8List seal(Uint8List bytes) {
    sleep(_wait);
    return _device(dataFolder).seal(bytes);
  }

  @override
  Uint8List unseal(Uint8List bytes) => _device(dataFolder).unseal(bytes);

  @override
  String? read() {
    sleep(_wait);
    return super.read();
  }
}
