import 'dart:convert';
import 'dart:io';
import 'dart:isolate';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/runtime_guard.dart';
import 'package:runtime_guard/src/app_files.dart';
import 'package:runtime_guard/src/clock_device_linux.dart';
import 'package:runtime_guard/src/device_record.dart';
import 'package:runtime_guard/src/device_record_linux.dart';
import 'package:runtime_guard/src/device_record_macos.dart';
import 'package:runtime_guard/src/device_record_rules.dart';
import 'package:runtime_guard/src/device_record_windows.dart';
import 'package:runtime_guard/src/messages.g.dart' show DeviceIdMessage;
import 'package:runtime_guard/src/sha256.dart';
import 'package:runtime_guard/src/system_call.dart';

import 'answer_text.dart';

const _limit = Duration(seconds: 20);
const _machine = '4C4C4544-0051-3010-8052-B4C04F4D4D32';

/// The real files of this computer in a test folder, with a false machine value.
DeviceRecord _record(String? folder, {String? machine = _machine, String? appId = 'com.example.app'}) =>
    switch (Platform.operatingSystem) {
      'macos' => _Macos(folder, machine, appId),
      'windows' => _Windows(folder, machine, appId),
      _ => _Linux(folder, machine, appId),
    };

String _valueOf(String? machine) => machine ?? (throw StateError('no machine value'));

class _Macos extends MacosDeviceRecord {
  _Macos(this.dataFolder, this.machine, this.appId);
  final String? machine;
  @override
  final String? dataFolder;
  @override
  final String? appId;
  @override
  String machineValue() => _valueOf(machine);
}

class _Windows extends WindowsDeviceRecord {
  _Windows(this.dataFolder, this.machine, this.appId);
  final String? machine;
  @override
  final String? dataFolder;
  @override
  final String? appId;
  @override
  String machineValue() => _valueOf(machine);
}

class _Linux extends LinuxDeviceRecord {
  _Linux(this.dataFolder, this.machine, this.appId);
  final String? machine;
  @override
  final String? dataFolder;
  @override
  final String? appId;
  @override
  String machineValue() => _valueOf(machine);
}

Future<DeviceIdMessage> _deviceId(DeviceRecord record, [String? existingId]) =>
    readDeviceId(record, existingId, otherDevice: 'other', unreadable: 'unreadable', fromPath: 'path', limit: _limit);

Future<String> _id(DeviceRecord record, [String? existingId]) async {
  final id = await _deviceId(record, existingId);
  expect(id.kind, id.value == null ? DeviceIdKind.unknown : DeviceIdKind.localFile);
  return [id.value, ...id.signals].join(' ');
}

Future<String> _binding(DeviceRecord record) async =>
    textOf(await checkDeviceRecord(record, otherDevice: 'other', unreadable: 'unreadable', limit: _limit));

void main() {
  late Directory folder;
  late File file;

  setUp(() {
    folder = Directory.systemTemp.createTempSync('runtime_guard_device');
    file = _record(folder.path).file!;
  });
  tearDown(() {
    failingSystemCall = null;
    folder.deleteSync(recursive: true);
  });

  /// The only file, so that no temporary file stays.
  Uint8List bytes() {
    final files = folder.listSync(recursive: true).whereType<File>().toList();
    expect(files.single.path, file.path);
    return file.readAsBytesSync();
  }

  test('a missing record is made one time, by the identifier or by the check', () async {
    final first = await _deviceId(_record(folder.path));
    expect(first.value, matches(RegExp(r'^[0-9a-f]{32}$')));
    expect(first.signals, ['new_identifier']);
    final before = bytes();
    expect(await _id(_record(folder.path)), first.value);
    expect(await _binding(_record(folder.path)), 'clean');
    expect(bytes(), before);

    file.deleteSync();
    expect(await _binding(_record(folder.path)), 'clean');
    bytes();
    final second = await _id(_record(folder.path));
    expect(second, matches(RegExp(r'^[0-9a-f]{32}$')), reason: 'no new_identifier');
    expect(second, isNot(first.value));
  });

  test('the record of another computer keeps its identifier and its file, until the reset', () async {
    final id = (await _deviceId(_record(folder.path))).value;
    final before = bytes();
    DeviceRecord other() => _record(folder.path, machine: 'other computer');
    expect(await _id(other()), '$id other');
    expect(await _binding(other()), 'detected other');
    expect(bytes(), before);

    await other().reset(limit: _limit);
    expect(await _id(other()), '$id');
    expect(await _binding(other()), 'clean');
    expect(await _binding(_record(folder.path)), 'detected other');
    final after = jsonDecode(utf8.decode(bytes())) as List;
    expect(after[2], isNot((jsonDecode(utf8.decode(before)) as List)[2]), reason: 'a new salt');
  });

  test('a record that is not readable is unknown and stays, and the reset deletes it', () async {
    await _deviceId(_record(folder.path));
    final good = bytes();
    final [format as int, id as String, salt as String, hash as String] = jsonDecode(utf8.decode(good)) as List;
    for (final wrong in <List<int>>[
      [],
      [0xff, 1, 2],
      for (var length = 1; length < good.length; length += 7) good.sublist(0, length),
      for (final values in [
        [format + 1, id, salt, hash],
        [format, '', salt, hash],
        [format, 1, salt, hash],
        [format, id, '', hash],
        [format, id, salt, hash.substring(1)],
        [format, id, salt],
        [format, id, salt, hash, ''],
        {'id': id},
      ])
        utf8.encode(jsonEncode(values)),
    ]) {
      file.writeAsBytesSync(wrong);
      expect(await _id(_record(folder.path)), 'null unreadable', reason: '$wrong');
      expect(await _binding(_record(folder.path)), 'unknown unreadable');
      expect(bytes(), wrong);
    }
    await _record(folder.path).reset(limit: _limit);
    expect(file.existsSync(), isFalse);
    expect(await _id(_record(folder.path)), endsWith(' new_identifier'));
  });

  test('with no machine value there is no answer, and no file is made, changed or deleted', () async {
    DeviceRecord unknown() => _record(folder.path, machine: null);
    expect(await _id(unknown()), 'null unreadable');
    expect(await _binding(unknown()), 'unknown unreadable');
    expect(folder.listSync(), isEmpty);

    await _deviceId(_record(folder.path));
    final before = bytes();
    expect(await _id(unknown()), 'null unreadable');
    await expectLater(unknown().reset(limit: _limit), throwsStateError);
    expect(bytes(), before);

    file.writeAsStringSync('broken');
    await expectLater(unknown().reset(limit: _limit), throwsStateError);
    expect(file.readAsStringSync(), 'broken');
  });

  test('with no home folder, or one that nobody can write, there is no answer', () async {
    file
      ..createSync(recursive: true)
      ..writeAsStringSync('a file and not a folder');
    for (final home in [null, file.path]) {
      expect(await _id(_record(home)), 'null unreadable');
      expect(await _binding(_record(home)), 'unknown unreadable');
      await _record(home).reset(limit: _limit);
    }
    bytes();
  });

  test('a reset while the disk gives an error keeps the record', () async {
    final id = (await _deviceId(_record(folder.path))).value;
    Process.runSync('chmod', ['000', file.path]);
    await expectLater(_record(folder.path).reset(limit: _limit), throwsA(isA<FileSystemException>()));
    Process.runSync('chmod', ['600', file.path]);
    expect((await _deviceId(_record(folder.path))).value, id);
  }, skip: Platform.isWindows ? 'needs chmod' : false);

  test('a reset with no record makes none', () async {
    await _record(folder.path).reset(limit: _limit);
    expect(folder.listSync(), isEmpty);
  });

  test('the identifier of the app is stored only in a new record', () async {
    expect(await _id(_record(folder.path), ' my id "é" '), 'my id "é" existing_id_stored');
    expect(await _id(_record(folder.path), 'my id "é"'), 'my id "é"');
    expect(await _id(_record(folder.path), 'b'), 'my id "é" existing_id_differs');
    expect(await _id(_record(folder.path), ' '), 'my id "é" existing_id_rejected');
    expect(await _id(_record(folder.path, machine: 'other'), 'b'), 'my id "é" existing_id_differs other');
    file.deleteSync();
    expect(await _id(_record(folder.path), 'a' * 129), matches(RegExp(r'^\w{32} existing_id_rejected new_identifier$')));
    file.deleteSync();
    expect(await _id(_record(folder.path), 'a' * 128), '${'a' * 128} existing_id_stored');
  });

  test('first calls at the same time give one identifier', () async {
    final ids = await Future.wait([
      for (final existing in [null, null, 'a', 'b']) _deviceId(_record(folder.path), existing),
    ]);
    expect({for (final id in ids) id.value}, hasLength(1));
    bytes();
  });

  // Each isolate has its own queue, as each process of the app.
  test('first calls of several processes give one identifier', () async {
    // Windows refuses a file that another process moves, so it gets more rounds.
    for (var i = 0; i < (Platform.isWindows ? 200 : 20); i++) {
      final path = folder.path;
      final answers = await Future.wait([
        for (var process = 0; process < 6; process++) Isolate.run(() => _record(path).openNow(null)),
      ]);
      expect({for (final answer in answers) answer.id}, hasLength(1));
      expect(answers.where((answer) => answer.state == DeviceRecordState.made), hasLength(1));
      bytes();
      file.deleteSync();
    }
  });

  test('a busy file is tried again, and another error is not', () {
    int calls(int code, int failures) {
      var count = 0;
      try {
        AppFiles.whenFree(() {
          if (++count <= failures) throw FileSystemException('', '', OSError('', code));
        });
      } on FileSystemException {
        return -count;
      }
      return count;
    }

    expect(calls(32, 2), 3);
    expect(calls(2, 2), -1);
    expect(calls(5, 1000), -15);
  });

  test('a disk that cannot make a second name for a file still gets the record', () async {
    failingSystemCall = Platform.isWindows ? 'MoveFileExW' : 'link';
    final first = _record(folder.path).openNow(null);
    expect(first.state, DeviceRecordState.made);
    bytes();
    final second = _record(folder.path).openNow(null);
    expect((second.state, second.id), (DeviceRecordState.same, first.id));
  });

  test('the file has no machine value and no plain hash of it, and only the user can open it', () async {
    await _deviceId(_record(folder.path));
    final text = utf8.decode(bytes());
    expect(text, isNot(contains(_machine)));
    expect(text, isNot(contains(sha256Hex(_machine))));
    if (!Platform.isWindows) expect(file.statSync().mode & 0x1ff, 0x180);
  });

  test('an app with no identifier in the system tells that a moved app gets a new one', () async {
    expect(await _id(_record(folder.path, appId: null)), matches(RegExp(r'^\w{32} new_identifier path$')));
    expect(await _id(_record(folder.path, appId: '../other')), endsWith(' path'));
  });

  test('the real machine value of this computer can be read and stays the same', () {
    final (first, second) = switch (Platform.operatingSystem) {
      'macos' => (MacosDeviceRecord().machineValue(), MacosDeviceRecord().machineValue()),
      'windows' => (WindowsDeviceRecord().machineValue(), WindowsDeviceRecord().machineValue()),
      _ => (LinuxDeviceRecord().machineValue(), LinuxDeviceRecord().machineValue()),
    };
    expect(first.length, greaterThan(20));
    expect(first == second, isTrue);
  });

  test('a failed read of the real machine value is an error', () {
    failingSystemCall = Platform.isWindows ? 'RegGetValueW' : 'gethostuuid';
    expect(Platform.isWindows ? WindowsDeviceRecord().machineValue : MacosDeviceRecord().machineValue, throwsStateError);
  }, testOn: '!linux');

  test('Linux: only a complete machine-id counts', () {
    const good = '0123456789abcdef0123456789abcdef';
    expect(linuxMachineId('$good\n'), good);
    for (final wrong in ['', '\n', 'uninitialized\n', '0' * 32, good.substring(1), '${good}0', 'g$good'.substring(0, 32)]) {
      expect(() => linuxMachineId(wrong), throwsFormatException, reason: wrong);
    }
  });

  test('Linux: the record is in the data folder and not in the state folder', () {
    expect(linuxFolder({'HOME': '/home/a'}, 'XDG_DATA_HOME', '.local/share'), '/home/a/.local/share');
    expect(linuxFolder({'HOME': '/home/a', 'XDG_DATA_HOME': '/b'}, 'XDG_DATA_HOME', '.local/share'), '/b');
    expect(linuxFolder({'HOME': '/home/a', 'XDG_DATA_HOME': 'b'}, 'XDG_DATA_HOME', '.local/share'), '/home/a/.local/share');
    expect(linuxFolder({'HOME': ''}, 'XDG_DATA_HOME', '.local/share'), isNull);
    expect(linuxStateFolder({'HOME': '/home/a'}), '/home/a/.local/state');
    const flatpak = {'HOME': '/home/a', 'FLATPAK_ID': 'org.example.App'};
    expect(linuxStateFolder(flatpak), '/home/a/.var/app/org.example.App/.local/state', reason: 'Flatpak before 1.14');
    expect(linuxStateFolder({...flatpak, 'XDG_STATE_HOME': '/b'}), '/b');
  });
}
