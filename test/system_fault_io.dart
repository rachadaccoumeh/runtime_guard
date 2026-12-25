import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:isolate';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/src/clock_device_linux.dart';
import 'package:runtime_guard/src/clock_device_macos.dart';
import 'package:runtime_guard/src/clock_device_windows.dart';
import 'package:runtime_guard/src/clock_file_device.dart';
import 'package:runtime_guard/src/clock_record_store.dart';
import 'package:runtime_guard/src/clock_rule.dart';
import 'package:runtime_guard/src/macos_native.dart';
import 'package:runtime_guard/src/system_call.dart';

import 'process_usage.dart';
import 'system_functions.dart';

const _tolerance = 300000;

/// The functions that give no error, or whose error leaves nothing to do.
const _withNoError = {
  'GetTickCount64', 'LocalFree', 'RegCloseKey', 'GetCurrentProcessId', 'GetCurrentProcess', 'GetSystemInfo', 'IsWindowVisible', //
  'CloseClipboard', 'IsDebuggerPresent', 'GlobalUnlock', 'GlobalFree', 'WTSFreeMemory', //
  'free', 'CFRelease', 'objc_autoreleasePoolPush', 'objc_autoreleasePoolPop', 'pthread_main_np', 'sel_registerName', //
  'CFGetTypeID', 'CFStringGetTypeID', 'CFNumberGetTypeID', 'CFBooleanGetTypeID', 'CFArrayGetTypeID', //
  'CFDictionaryGetTypeID', 'CFStringGetLength', 'CFBooleanGetValue', 'CFArrayGetCount', //
  'CloseHandle', 'geteuid', 'close', 'acl_free', 'GetSystemMetrics', 'CertEnumCertificatesInStore', 'CertCloseStore', //
  'IOObjectRelease',
};

/// The reason for `unknown` at the next start of an honest user when one system call fails.
final Map<String, String> _nextStart = switch (Platform.operatingSystem) {
  'macos' => {
      'clock_gettime_nsec_np': 'clock_not_readable',
      'sysctlbyname': 'same_boot_not_proved',
    },
  'windows' => {
      'GetSystemDirectoryW': 'state_not_readable',
      'LocalAlloc': 'state_not_readable',
      'RegCreateKeyExW': 'same_boot_not_proved',
      'RegQueryValueExW': 'same_boot_not_proved',
      'CryptUnprotectData': 'no_trusted_time',
    },
  _ => {'clock_gettime': 'clock_not_readable'},
};

/// With these the record is not saved, the boot identifier alone proves the same
/// computer, or the app gets its name from its path, as this test program always
/// does. The answer stays right.
final Set<String> _notNeeded = switch (Platform.operatingSystem) {
  'windows' => {'CryptProtectData', 'RegSetValueExW', 'GetCurrentPackageFamilyName'},
  'linux' => {'chmod', 'calloc', 'g_application_get_default', 'g_application_get_application_id'},
  _ => {'gethostuuid', 'calloc', 'CFBundleGetMainBundle', 'CFBundleGetIdentifier', 'CFStringGetCString'},
};

void main() {
  late Directory folder;

  setUp(() async {
    folder = Directory.systemTemp.createTempSync('runtime_guard_fault');
    await ClockRecordStore(_device(folder.path)).setTrustedTime(DateTime.now().millisecondsSinceEpoch);
  });
  tearDown(() => folder.deleteSync(recursive: true));

  test('each system function in the code can fail in a test', () {
    final functions = {
      for (final MapEntry(:key, :value) in systemFunctions().entries)
        if (value != 'Web' && !key.startsWith('/')) key,
    };
    final wrapped = {
      for (final file in Directory('lib').listSync(recursive: true).whereType<File>())
        for (final match in RegExp(r"systemCall\(\s*r?'([\w$]+)'").allMatches(file.readAsStringSync())) match[1]!,
    };
    expect(functions, containsAll(['RegCreateKeyExW', 'sysctlbyname', 'clock_gettime']));
    expect(wrapped, functions.difference(_withNoError));
  });

  test('with no failure the next start is clean', () async {
    expect((await _run(folder.path, null)).next, ('clean', null));
  });

  for (final name in {..._nextStart.keys, ..._notNeeded}) {
    test('a failure of $name throws nothing, leaves nothing open and never looks like a wrong clock', () async {
      final answer = await _run(folder.path, name);
      final reason = _nextStart[name];
      expect(
        answer.next,
        reason == null ? ('clean', null) : ('unknown', reason),
      );
      final isClock = name.startsWith('clock_gettime');
      expect(answer.own, isClock ? ('unknown', 'clock_not_readable') : ('clean', null));
      // Dart itself opens and closes some handles for its threads.
      expect(answer.handles, lessThan(_repeats ~/ 2));
      expect(_temporaryFiles(folder), isEmpty);
    });
  }

  test('each failure of a file gives unknown or keeps the old record, and no temporary file stays', () async {
    final answers = <String?>[];
    for (var number = 1;; number++) {
      final faults = _FileFaults(number);
      // A check saves the record only when the tick moved, on Windows after 16 ms.
      sleep(const Duration(milliseconds: 20));
      final answer = await IOOverrides.runWithIOOverrides(
        () => ClockRecordStore(_device(folder.path)).check(_tolerance),
        faults,
      );
      if (faults.calls < number) break;
      answers.add(answer?.reason ?? answer?.state.name);
      expect(_temporaryFiles(folder), isEmpty, reason: 'call $number');
      expect((await ClockRecordStore(_device(folder.path)).check(_tolerance))?.state, ClockState.clean);
    }
    expect(answers, [
      'state_not_readable', 'state_not_readable', // exists, read
      if (Platform.isLinux) ...['same_boot_not_proved', 'clean'], // the identifiers of the boot and of the computer
      'clean', 'clean', 'clean', // create, write, rename
    ]);
  });

  test('a failure in the macOS base gives null or an error, and frees its memory', () {
    addTearDown(() => failingSystemCall = null);
    withMacMemory((memory) {
      final text = memory.text('text');
      failingSystemCall = 'CFStringGetCString';
      expect(macText(text), isNull);
      failingSystemCall = 'CFStringCreateWithCString';
      late MacMemory used;
      expect(() => withMacMemory((memory) => (used = memory).text('text')), throwsStateError);
      expect(used.isEmpty, isTrue);
      failingSystemCall = 'calloc';
      expect(() => withMacMemory((memory) => memory<Uint8>(1)), throwsA(isA<OutOfMemoryError>()));
      failingSystemCall = 'objc_getClass';
      expect(() => macClass('NSObject'), returnsNormally);
      expect(macClass('NSObject'), nullptr);
    });
  }, testOn: 'mac-os');
}

const _repeats = 40;

typedef _Answer = (String state, String? reason)?;
typedef _Outcome = ({_Answer next, _Answer own, int handles});

/// A new isolate opens each library again, as the next start of the app does.
Future<_Outcome> _run(String folder, String? failing) => Isolate.run(() async {
      _Answer short(ClockAnswer? answer) => answer == null ? null : (answer.state.name, answer.reason);
      // The files of the record before the failure, for each repeat.
      final before = _files(folder);
      failingSystemCall = failing;
      _Answer next, own;
      var handles = 0;
      for (var i = 0; i <= _repeats; i++) {
        for (final MapEntry(:key, :value) in before.entries) {
          File(key).writeAsBytesSync(value);
        }
        if (i == 1) handles = openHandles();
        next = short(await ClockRecordStore(_device(folder)).check(_tolerance));
        final store = ClockRecordStore(_device(folder));
        await store.setTrustedTime(DateTime.now().millisecondsSinceEpoch);
        own = short(await store.check(_tolerance));
      }
      return (next: next, own: own, handles: openHandles() - handles);
    });

Map<String, Uint8List> _files(String folder) => {
      for (final file in Directory(folder).listSync(recursive: true).whereType<File>())
        file.path: file.readAsBytesSync(),
    };

Iterable<String> _temporaryFiles(Directory folder) =>
    folder.listSync(recursive: true).map((file) => file.path).where((path) => path.endsWith('.tmp'));

/// The real clocks of this computer. Each call runs in this isolate, because a
/// helper isolate does not get the failure.
ClockFileDevice _device(String folder) => switch (Platform.operatingSystem) {
      'macos' => _Macos(folder),
      'windows' => _Windows(folder),
      _ => _Linux(folder),
    };

mixin _InThisIsolate on ClockFileDevice {
  @override
  Future<T> slow<T>(Object key, T Function() action, {required Duration limit}) async => action();
}

class _Macos extends MacosClockDevice with _InThisIsolate {
  _Macos(this.dataFolder);
  @override
  final String dataFolder;
}

class _Windows extends WindowsClockDevice with _InThisIsolate {
  _Windows(this.dataFolder);
  @override
  final String dataFolder;
}

class _Linux extends LinuxClockDevice with _InThisIsolate {
  _Linux(this.dataFolder);
  @override
  final String dataFolder;
}

/// Files whose call [number] fails.
final class _FileFaults extends IOOverrides {
  _FileFaults(this.number);

  final int number;
  int calls = 0;

  @override
  File createFile(String path) => _File(super.createFile(path), this);

  T run<T>(T Function() call) => ++calls == number ? throw const FileSystemException('planted') : call();
}

/// It has only the calls that the package uses.
class _File implements File {
  _File(this._file, this._faults);

  final File _file;
  final _FileFaults _faults;

  @override
  String get path => _file.path;
  @override
  bool existsSync() => _faults.run(_file.existsSync);
  @override
  Uint8List readAsBytesSync() => _faults.run(_file.readAsBytesSync);
  @override
  String readAsStringSync({Encoding encoding = utf8}) => _faults.run(_file.readAsStringSync);
  @override
  void createSync({bool recursive = false, bool exclusive = false}) =>
      _faults.run(() => _file.createSync(recursive: recursive));
  @override
  void writeAsBytesSync(List<int> bytes, {FileMode mode = FileMode.write, bool flush = false}) =>
      _faults.run(() => _file.writeAsBytesSync(bytes));
  @override
  File renameSync(String newPath) => _faults.run(() => _file.renameSync(newPath));
  @override
  void deleteSync({bool recursive = false}) => _faults.run(_file.deleteSync);

  @override
  dynamic noSuchMethod(Invocation invocation) => fail('no fault for ${invocation.memberName}');
}
