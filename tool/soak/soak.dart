import 'dart:ffi';
import 'dart:io';

import 'package:runtime_guard/src/clock_device_linux.dart';
import 'package:runtime_guard/src/clock_device_macos.dart';
import 'package:runtime_guard/src/clock_device_windows.dart';
import 'package:runtime_guard/src/clock_file_device.dart';
import 'package:runtime_guard/src/clock_record_store.dart';
import 'package:runtime_guard/src/clock_rule.dart';
import 'package:runtime_guard/src/device_record.dart';
import 'package:runtime_guard/src/device_record_linux.dart';
import 'package:runtime_guard/src/device_record_macos.dart';
import 'package:runtime_guard/src/device_record_windows.dart';
import 'package:runtime_guard/src/linux_computer.dart';
import 'package:runtime_guard/src/linux_facts.dart';
import 'package:runtime_guard/src/linux_macos_native.dart';
import 'package:runtime_guard/src/linux_network.dart';
import 'package:runtime_guard/src/linux_package.dart';
import 'package:runtime_guard/src/linux_process.dart';
import 'package:runtime_guard/src/linux_protections.dart';
import 'package:runtime_guard/src/macos_computer.dart';
import 'package:runtime_guard/src/macos_facts.dart';
import 'package:runtime_guard/src/macos_network.dart';
import 'package:runtime_guard/src/macos_process.dart';
import 'package:runtime_guard/src/macos_protections.dart';
import 'package:runtime_guard/src/macos_signature.dart';
import 'package:runtime_guard/src/network_route.dart';
import 'package:runtime_guard/src/slow_reads.dart';
import 'package:runtime_guard/src/system_fact.dart';
import 'package:runtime_guard/src/windows_app_code.dart';
import 'package:runtime_guard/src/windows_computer.dart';
import 'package:runtime_guard/src/windows_facts.dart';
import 'package:runtime_guard/src/windows_network.dart';
import 'package:runtime_guard/src/windows_process.dart';
import 'package:runtime_guard/src/windows_protections.dart';
import 'package:runtime_guard/src/windows_signature.dart';

import '../../test/process_usage.dart';

const _tolerance = 300000;
const _warmUp = 1000;

/// Dart opens and closes some handles for its threads.
const _maxHandles = 20;

/// Each helper isolate leaves objects that Dart frees late, on macOS about 9 MiB
/// after 10,000 scans. So start the program with `--old_gen_heap_size=12` (MiB) in
/// `DART_VM_OPTIONS`: then a growth above it is a leak.
///
/// shortcut: a wide limit for Windows and Linux, make it smaller when some CI
/// runs show their normal growth.
int _maxMemory({required bool inMain}) => inMain && Platform.isMacOS ? _maxMacMemory : 16 << 20;

/// AppKit keeps almost 1 MiB for the clipboard of `--calls`, also after 50,000 calls.
const _maxMacMemory = 4 << 20;

/// The memory and the handles that [_leak] loses.
const _leakedBytes = 4096;
const _scansPerHandle = 25;

/// Runs the native code of the package many times and compares the open handles
/// and the memory with the values after 1,000 scans. It ends with exit code 0
/// only when both stayed the same. Compile it with `dart compile exe`, because
/// the memory tools of the systems cannot start a Flutter app:
///
/// - `soak 10000`: the number of scans. Below 1,000 it only prints the values,
///   because a memory tool keeps freed memory for a while.
/// - `soak 10000 --leak`: loses memory and handles, so this run must fail.
/// - `soak 200 --in-main`: with no helper isolate, for the memory tools: they
///   then see each call in the same thread.
/// - `soak 10000 --calls`: the protection calls and the reads of the own signature, the
///   own process, the computer and its network, the facts, and the device record in place of
///   the scans. On Windows it empties the clipboard.
/// - `soak --bad-write`: writes one byte behind a block. A memory tool must stop
///   it, so the text `BAD_WRITE_NOT_FOUND` must not come.
Future<void> main(List<String> arguments) async {
  if (arguments.contains('--bad-write')) return _writeBehindBlock();
  final scans = int.parse(arguments.first);
  final leaks = arguments.contains('--leak');
  final folder = Directory.systemTemp.createTempSync('runtime_guard_soak');
  var passed = false;
  try {
    final callsOnly = arguments.contains('--calls');
    final inMain = arguments.contains('--in-main') || callsOnly;
    passed = await _soak(
      callsOnly ? _protections(folder.path) : _scans(folder.path, inMain: inMain),
      scans,
      inMain: inMain,
      leaks: leaks,
    );
  } finally {
    // A check does not wait for its save, and Windows cannot delete an open file.
    await SlowReads.shared.run('saves', _nothing, limit: const Duration(seconds: 20));
    folder.deleteSync(recursive: true);
  }
  stdout.writeln(passed ? 'SOAK_OK' : 'SOAK_FAILED');
  // Not exit(): `leaks --atExit` needs a normal end.
  exitCode = passed ? 0 : 1;
}

void _nothing() {}

/// Runs one scan, or one call of each protection. False when an answer is wrong.
typedef _Step = Future<bool> Function(int number);

_Step _scans(String folder, {required bool inMain}) {
  final store = ClockRecordStore(_device(folder, inMain: inMain));
  return (number) async {
    if (number % 100 == 0) await store.setTrustedTime(DateTime.now().millisecondsSinceEpoch);
    // The second one reads the file, as the next start of the app.
    final own = await store.check(_tolerance);
    final next = await ClockRecordStore(_device(folder, inMain: inMain)).check(_tolerance);
    if (own?.state == ClockState.clean && next?.state == ClockState.clean) return true;
    stdout.writeln('scan $number: $own $next');
    return false;
  };
}

/// Each protection that needs no window, and the reads about the own app.
_Step _protections(String folder) {
  final file = File('$folder/file')..createSync();
  final macClipboard = MacClipboard(name: 'runtime_guard_soak_$pid');
  const windows = WindowsDesktop();
  final device = _record(folder);
  return (number) async {
    // Each answer is right: a CI computer can have no user at its screen.
    if (Platform.isWindows) isWindowsLocked();
    // It writes a file, so not each time.
    if (number % 10 == 0 && !_keepsDevice(device, isNew: number % 100 == 0)) return false;
    if (number % 10 == 0 && !_readsFacts()) return false;
    final answers = switch (Platform.operatingSystem) {
      'windows' => [
          windows.windows().length < 100,
          windows.formatOf('CanIncludeInClipboardHistory') != 0,
          !windows.openClipboard(0) || _emptiesClipboard(windows),
          hardenWindowsProcess(),
          // It reads the whole file, so not each time.
          number % 10 != 0 || readWindowsSignature(signedProgram).status == 0,
          readWindowsOrigin() == null,
          !hasWindowsDebugger(),
          number % 10 != 0 || readWindowsLibraries() != null,
          number % 10 != 0 || readUnlistedWindowsLibraries() != null,
          isWindowsElevated() != null,
          readWindowsBoot() != null,
          readWindowsHardware().maker != null,
          readWindowsRoutes().adapters != null,
          readWindowsProxy().isComputerSet != null,
          number % 10 != 0 || readWindowsPrograms(const ['rg_none.exe']).running?.isEmpty == true,
        ],
      'macos' => [
          macClipboard.empty(macClipboard.write('a')!)!,
          setFileMode(file.path, 0x180),
          _readsMacSignature(),
          // It reads the files of the app, so not each time.
          number % 10 != 0 || readMacSeal(_macApp, 'anchor apple').control == 0,
          readMacDebugger().isTraced == false,
          number % 10 != 0 || readMacCode() != null,
          readMacPrivileges().bootArguments != null,
          isMacVirtualMachine() != null,
          readMacRoutes() != null,
          readMacProxy() != null,
          // These ask other programs of macOS, so not each time.
          number % 10 != 0 || _readsMacServices(),
        ],
      _ => [
          limitLinuxCoreFile(),
          setFileMode(file.path, 0x180),
          readLinuxPackage('/usr/bin/env', environment: const {}).format != LinuxFormat.flatpak,
          readLinuxTracer('/usr/bin/env', environment: const {}).tracer == 0,
          number % 10 != 0 || readLinuxCode().threads != null,
          readLinuxUser().user != null,
          readLinuxHardware('/usr/bin/env', environment: const {}).hasFolder,
          !(await readLinuxRoutes()).contains(NetworkRoute.unreadable),
        ],
    };
    if (!answers.contains(false)) return true;
    stdout.writeln('call $number: $answers');
    return false;
  };
}

/// Reads each fact. This program has no window, and a CI computer has no microphone, so only
/// the reads that each computer has must give an answer.
bool _readsFacts() {
  final reads = switch (Platform.operatingSystem) {
    'windows' => windowsFacts,
    'macos' => macosFacts,
    _ => linuxFacts,
  };
  final failed = <String>[];
  for (final MapEntry(:key, :value) in reads.entries) {
    try {
      if (value() == null) failed.add(key.name);
    } on Object {
      failed.add(key.name);
    }
  }
  if (Platform.isWindows && readChangedWindowsCode(const [null]) == null) failed.add('code of this program');
  if (!const [SystemFact.sandbox, SystemFact.foreignLibraries].any((fact) => failed.contains(fact.name)) &&
      !failed.contains('code of this program')) {
    return true;
  }
  stdout.writeln('facts with no answer: $failed');
  return false;
}

/// Makes the device record or reads it, and then binds it to this computer again.
bool _keepsDevice(DeviceRecord device, {required bool isNew}) {
  final file = device.file!;
  if (isNew && file.existsSync()) file.deleteSync();
  final first = device.openNow(null);
  device.resetNow();
  final second = device.openNow(null);
  if (first.id != null && first.id == second.id && second.state == DeviceRecordState.same) return true;
  stdout.writeln('device record: ${first.state}, ${second.state}');
  return false;
}

/// An app of macOS. It has no `App.framework`, so this is not the way of a Flutter app.
const _macApp = '/System/Applications/Calculator.app';

bool _readsMacSignature() {
  final origin = readMacOrigin(_macApp, const {MacRequirement.apple: 'anchor apple generic'});
  return origin.signature.validity != null && !origin.isQuarantined;
}

bool _readsMacServices() {
  // A CI computer has no Wi-Fi.
  readMacWifiSecurity();
  return readMacPassword() != null && readMacPrograms(const ['com.example.none'])!.isEmpty;
}

bool _emptiesClipboard(WindowsDesktop windows) {
  final isEmpty = windows.emptyClipboard();
  // With no window, Windows can refuse the text. Then the memory must go back.
  windows.putOnClipboard(13, const [0x61, 0, 0, 0]);
  windows.closeClipboard();
  return isEmpty;
}

Future<bool> _soak(_Step step, int scans, {required bool inMain, required bool leaks}) async {
  Future<bool> scan(int number) {
    if (leaks) _leak(number);
    return step(number);
  }

  for (var i = 0; i < _warmUp; i++) {
    if (!await scan(i)) return false;
  }
  final limit = _maxMemory(inMain: inMain);
  final handles = openHandles();
  // Linux can keep more memory once. A leak grows again by the same amount.
  for (final maxMemory in [limit, limit ~/ 2]) {
    final memory = privateMemory();
    final watch = Stopwatch()..start();
    for (var i = 0; i < scans; i++) {
      if (!await scan(i)) return false;
    }
    final (moreHandles, moreMemory) = (openHandles() - handles, privateMemory() - memory);
    stdout.writeln('${Platform.operatingSystem}: $scans scans in ${watch.elapsedMilliseconds} ms');
    stdout.writeln('handles: $handles, growth $moreHandles');
    stdout.writeln('private memory: ${memory >> 10} KiB, growth ${moreMemory >> 10} KiB');
    if (scans < _warmUp) return true;
    if (moreHandles > _maxHandles) return false;
    if (moreMemory <= maxMemory) return true;
  }
  return false;
}

/// Loses a block of memory with each scan and a handle with some scans. More
/// handles would reach the limit of macOS, 256 open files.
void _leak(int number) {
  final block = allocate(_leakedBytes);
  // Memory that nobody wrote does not count as used.
  block.asTypedList(_leakedBytes).fillRange(0, _leakedBytes, 1);
  if (number % _scansPerHandle != 0 || number ~/ _scansPerHandle >= 100) return;
  final opened = Platform.isWindows ? _createEvent(nullptr, 0, 0, nullptr) : _duplicate(1);
  if (opened == (Platform.isWindows ? 0 : -1)) throw StateError('no handle');
}

Future<void> _writeBehindBlock() async {
  const size = 32;
  final block = allocate(size);
  stdout.writeln('BAD_WRITE');
  await stdout.flush();
  // AddressSanitizer watches the C functions, page heap and Guard Malloc each write.
  if (!Platform.isWindows) _fill(block, 1, size + 1);
  block[size] = 1;
  release(block);
  stdout.writeln('BAD_WRITE_NOT_FOUND');
}

/// The real clocks of this computer with the file in a test folder.
ClockFileDevice _device(String folder, {required bool inMain}) => switch (Platform.operatingSystem) {
      'macos' => inMain ? _MacosInMain(folder) : _Macos(folder),
      'windows' => inMain ? _WindowsInMain(folder) : _Windows(folder),
      _ => inMain ? _LinuxInMain(folder) : _Linux(folder),
    };

class _Linux extends LinuxClockDevice {
  _Linux(this.dataFolder);
  @override
  final String dataFolder;
}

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

DeviceRecord _record(String folder) => switch (Platform.operatingSystem) {
      'macos' => _MacosRecord(folder),
      'windows' => _WindowsRecord(folder),
      _ => _LinuxRecord(folder),
    };

class _LinuxRecord extends LinuxDeviceRecord {
  _LinuxRecord(this.dataFolder);
  @override
  final String dataFolder;
}

class _MacosRecord extends MacosDeviceRecord {
  _MacosRecord(this.dataFolder);
  @override
  final String dataFolder;
}

class _WindowsRecord extends WindowsDeviceRecord {
  _WindowsRecord(this.dataFolder);
  @override
  final String dataFolder;
}

mixin _InMain on ClockFileDevice {
  @override
  Future<T> slow<T>(Object key, T Function() action, {required Duration limit}) async => action();
}

class _LinuxInMain = _Linux with _InMain;
class _MacosInMain = _Macos with _InMain;
class _WindowsInMain = _Windows with _InMain;

final _process = DynamicLibrary.process();
final _duplicate = _process.lookupFunction<Int Function(Int), int Function(int)>('dup');
final _fill = _process.lookupFunction<Pointer<Void> Function(Pointer<Uint8>, Int, Size),
    Pointer<Void> Function(Pointer<Uint8>, int, int)>('memset');
final _createEvent = DynamicLibrary.open('kernel32.dll').lookupFunction<
    IntPtr Function(Pointer<Void>, Int32, Int32, Pointer<Void>),
    int Function(Pointer<Void>, int, int, Pointer<Void>)>('CreateEventW');
