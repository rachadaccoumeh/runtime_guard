import 'dart:convert';
import 'dart:io';

import 'package:runtime_guard/runtime_guard.dart';
// ignore_for_file: implementation_imports
import 'package:runtime_guard/src/device_record.dart';
import 'package:runtime_guard/src/device_record_linux.dart';
import 'package:runtime_guard/src/device_record_macos.dart';
import 'package:runtime_guard/src/device_record_windows.dart';

import 'own_copy.dart';

/// Prints the answer of `deviceId()` and the check `deviceBinding`. `START_APP_RECORD`
/// first changes the record, because another program can have no right to do it:
///
/// - `remove`: deletes it, tests that a new file never replaces another one, and reads nothing.
/// - `other`: gives it the hash of another computer.
/// - `broken`: leaves only its first half.
/// - `reset`: calls `resetDeviceBinding()`.
///
/// The scripts `device_*` in this folder compare the lines.
Future<bool> readsDevice(void Function(String name, Object? value) print) async {
  final DeviceRecord record = switch (Platform.operatingSystem) {
    'macos' => MacosDeviceRecord(),
    'windows' => WindowsDeviceRecord(),
    _ => LinuxDeviceRecord(),
  };
  final file = record.file!;
  print('device_file', file.path);
  print('device_file_exists', file.existsSync());
  final guard = RuntimeGuard.instance;
  switch (settings['START_APP_RECORD']) {
    case 'remove':
      if (file.existsSync()) file.deleteSync();
      return _keepsOtherFile(record, '${file.path}.test');
    case 'other':
      final values = jsonDecode(file.readAsStringSync()) as List;
      file.writeAsStringSync(jsonEncode([...values.take(3), '0' * 64]));
    case 'broken':
      final text = file.readAsStringSync();
      file.writeAsStringSync(text.substring(0, text.length ~/ 2));
    case 'reset':
      await guard.resetDeviceBinding();
  }

  final id = await guard.deviceId();
  print('device_id', id.value);
  print('device_mark', id.signals.join(' '));
  const checks = {Threat.deviceBinding};
  final results = await guard.start(const RuntimeGuardConfig(
    checks: {Threat.deviceBinding: ThreatAction.report},
    enforce: false,
    windows: WindowsGuardConfig(checks: checks),
    macos: MacosGuardConfig(checks: checks),
    linux: LinuxGuardConfig(checks: checks),
  ));
  final result = results.single;
  print(result.threat.name, [result.state.name, ...result.reasons].join(' '));
  if (!Platform.isWindows) print('device_mode', (file.statSync().mode & 0x1ff).toRadixString(8));
  // The value of the computer must not be in the file.
  return !file.readAsStringSync().contains(record.machineValue());
}

/// The first of two processes wins, and the second one must get no.
bool _keepsOtherFile(DeviceRecord record, String path) {
  final (one, two, target) = (File('$path.1'), File('$path.2'), File(path));
  try {
    one
      ..createSync(recursive: true)
      ..writeAsStringSync('1');
    two.writeAsStringSync('2');
    return record.moveNew(one.path, path) && !record.moveNew(two.path, path) && target.readAsStringSync() == '1';
  } finally {
    for (final file in [one, two, target]) {
      if (file.existsSync()) file.deleteSync();
    }
  }
}
