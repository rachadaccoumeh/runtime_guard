import 'dart:ffi';
import 'dart:io';

import 'package:runtime_guard/src/clock_device_linux.dart';
import 'package:runtime_guard/src/clock_device_macos.dart';
import 'package:runtime_guard/src/clock_device_windows.dart';
import 'package:runtime_guard/src/clock_file_device.dart';
import 'package:runtime_guard/src/clock_record_store.dart';
import 'package:runtime_guard/src/clock_rule.dart';
import 'package:runtime_guard/src/slow_reads.dart';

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
int _maxMemory({required bool inMain}) => inMain && Platform.isMacOS ? 1 << 20 : 16 << 20;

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
/// - `soak --bad-write`: writes one byte behind a block. A memory tool must stop
///   it, so the text `BAD_WRITE_NOT_FOUND` must not come.
Future<void> main(List<String> arguments) async {
  if (arguments.contains('--bad-write')) return _writeBehindBlock();
  final scans = int.parse(arguments.first);
  final leaks = arguments.contains('--leak');
  final folder = Directory.systemTemp.createTempSync('runtime_guard_soak');
  var passed = false;
  try {
    passed = await _soak(folder.path, scans, inMain: arguments.contains('--in-main'), leaks: leaks);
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

Future<bool> _soak(String folder, int scans, {required bool inMain, required bool leaks}) async {
  final device = _device(folder, inMain: inMain);
  final store = ClockRecordStore(device);
  Future<bool> scan(int number) async {
    if (number % 100 == 0) await store.setTrustedTime(DateTime.now().millisecondsSinceEpoch);
    if (leaks) _leak(number);
    // The second one reads the file, as the next start of the app.
    final own = await store.check(_tolerance);
    final next = await ClockRecordStore(_device(folder, inMain: inMain)).check(_tolerance);
    if (own?.state == ClockState.clean && next?.state == ClockState.clean) return true;
    stdout.writeln('scan $number: $own $next');
    return false;
  }

  for (var i = 0; i < _warmUp; i++) {
    if (!await scan(i)) return false;
  }
  final (handles, memory) = (openHandles(), privateMemory());
  final watch = Stopwatch()..start();
  for (var i = 0; i < scans; i++) {
    if (!await scan(i)) return false;
  }
  final (moreHandles, moreMemory) = (openHandles() - handles, privateMemory() - memory);
  stdout.writeln('${Platform.operatingSystem}: $scans scans in ${watch.elapsedMilliseconds} ms');
  stdout.writeln('handles: $handles, growth $moreHandles');
  stdout.writeln('private memory: ${memory >> 10} KiB, growth ${moreMemory >> 10} KiB');
  if (scans < _warmUp) return true;
  return moreHandles <= _maxHandles && moreMemory <= _maxMemory(inMain: inMain);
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
