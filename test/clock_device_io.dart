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
  tearDown(() => folder.deleteSync(recursive: true));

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

  test('the next process reads the trusted time from the file', () {
    final now = DateTime.now().millisecondsSinceEpoch;
    ClockRecordStore(_device(folder.path)).setTrustedTime(now);
    expect(ClockRecordStore(_device(folder.path)).check(300000)?.state, CheckState.clean);

    ClockRecordStore(_device(folder.path)).setTrustedTime(now + 172800000);
    expect(ClockRecordStore(_device(folder.path)).check(300000)?.reason, 'clock_behind');

    final files = folder.listSync(recursive: true).whereType<File>().toList();
    expect(files, hasLength(1), reason: 'no temporary file stays');
    if (Platform.isLinux) expect(files.single.statSync().mode & 0x1ff, 0x180);
  });

  test('a file that is no record is a lost trusted time, and no folder is no record', () {
    final device = _device(folder.path);
    device.file!
      ..createSync(recursive: true)
      ..writeAsBytesSync(Uint8List.fromList([0xff, 1, 2]));
    expect(ClockRecordStore(device).check(300000)?.reason, 'no_trusted_time');

    final blocked = _device('${device.file!.path}/below_a_file');
    expect(ClockRecordStore(blocked).check(300000), isNull);
    final store = ClockRecordStore(blocked)..setTrustedTime(DateTime.now().millisecondsSinceEpoch);
    expect(store.check(300000)?.state, CheckState.clean, reason: 'it stays in memory');
  });

  test('the Windows code knows a user profile that moved to another computer', () {
    expect(WindowsClockDevice().deviceId(), Platform.localHostname);
  });

  test('the Linux code closes the file for other users', () {
    final file = File('${folder.path}/file')..createSync();
    LinuxClockDevice().protect(file);
    expect(file.statSync().mode & 0x1ff, 0x180);
  }, testOn: '!windows');

  test('a file that cannot be read is unknown', () {
    final device = _device(folder.path);
    device.file!.createSync(recursive: true);
    Process.runSync('chmod', ['000', device.file!.path]);
    expect(ClockRecordStore(device).check(300000)?.reason, 'state_not_readable');
  }, testOn: 'mac-os');
}
