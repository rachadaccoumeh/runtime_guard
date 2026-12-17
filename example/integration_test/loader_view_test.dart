import 'dart:ffi';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:runtime_guard/runtime_guard.dart';

/// Proof of the signs of the library list on an Android device.
///
/// A clean app must have none of the 3 signs. Then the test makes memory
/// with no file that starts as a library file starts and is executable,
/// which is what a loader of a tool leaves. It runs no code from that
/// memory. The sign `library_outside_loader` must show.
///
/// The test also prints the counters of the system loader, for a record of
/// the normal values of the device.
///
/// Run: `flutter test integration_test/loader_view_test.dart -d <device>`
void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('memory that starts as a library and that the loader does not hold is a hook sign', (tester) async {
    final guard = RuntimeGuard.instance;
    final before = (await guard.start(
      const RuntimeGuardConfig(enforce: false, checks: {Threat.hooks: ThreatAction.report}),
    )).single;
    // ignore: avoid_print
    print('LOADER counters: ${_loaderCounters()}');
    final isMapped = _mapLibraryStart();
    final after = (await guard.scan()).single;
    await guard.stop();
    // ignore: avoid_print
    print('LOADER before: ${before.state.name} ${before.reasons}');
    // ignore: avoid_print
    print('LOADER after (memory mapped: $isMapped): ${after.state.name} ${after.reasons}');

    for (final reason in _reasons) {
      expect(before.reasons, isNot(contains(reason)));
    }
    expect(isMapped, isTrue, reason: 'the system refused the test memory');
    expect(after.state, CheckState.detected);
    expect(after.reasons, contains('library_outside_loader'));
    expect(after.isThreat, isFalse, reason: 'the sign is weak by default');
  }, skip: !Platform.isAndroid);
}

const _reasons = ['library_count_mismatch', 'library_from_memory_file', 'library_outside_loader'];

const _length = 4096;
const _read = 0x1;
const _write = 0x2;
const _execute = 0x4;
const _private = 0x02;
const _anonymous = 0x20;

/// The first bytes of each library file.
const _libraryStart = [0x7F, 0x45, 0x4C, 0x46];

typedef _MapNative = Pointer<Void> Function(Pointer<Void>, Size, Int, Int, Int, Long);
typedef _Map = Pointer<Void> Function(Pointer<Void>, int, int, int, int, int);

bool _mapLibraryStart() {
  final system = DynamicLibrary.process();
  final map = system.lookupFunction<_MapNative, _Map>('mmap');
  final protect = system
      .lookupFunction<Int Function(Pointer<Void>, Size, Int), int Function(Pointer<Void>, int, int)>('mprotect');

  final memory = map(nullptr, _length, _read | _write, _private | _anonymous, -1, 0);
  // The system gives the address -1 for a failed mapping.
  if (memory.address == -1 || memory.address == 0xFFFFFFFF) return false;
  memory.cast<Uint8>().asTypedList(_libraryStart.length).setAll(0, _libraryStart);
  return protect(memory, _length, _read | _execute) == 0;
}

/// The size of the loader structure up to and including its 2 counters, on a 64-bit system.
const _sizeWithCounters = 48;
const _loadCounterOffset = 32;
const _unloadCounterOffset = 40;

int _liveCount = 0;
int _loadCount = -1;
int _unloadCount = -1;

int _countLibrary(Pointer<Uint8> info, int size, Pointer<Void> data) {
  _liveCount++;
  if (size >= _sizeWithCounters) {
    _loadCount = (info + _loadCounterOffset).cast<Uint64>().value;
    _unloadCount = (info + _unloadCounterOffset).cast<Uint64>().value;
  }
  return 0;
}

/// What the system loader says, read from Dart and not through the package.
String _loaderCounters() {
  if (sizeOf<IntPtr>() != 8) return 'not read on a 32-bit system';
  final iterate = DynamicLibrary.process().lookupFunction<
      Int Function(Pointer<NativeFunction<Int Function(Pointer<Uint8>, Size, Pointer<Void>)>>, Pointer<Void>),
      int Function(Pointer<NativeFunction<Int Function(Pointer<Uint8>, Size, Pointer<Void>)>>, Pointer<Void>)>(
    'dl_iterate_phdr',
  );
  _liveCount = 0;
  iterate(Pointer.fromFunction<Int Function(Pointer<Uint8>, Size, Pointer<Void>)>(_countLibrary, 0), nullptr);
  final expected = _loadCount < 0 ? 'no counters' : '${_loadCount - _unloadCount}';
  return 'in the list $_liveCount, loads $_loadCount, unloads $_unloadCount, expected in the list $expected';
}
