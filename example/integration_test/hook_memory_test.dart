import 'dart:ffi';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:runtime_guard/runtime_guard.dart';

/// Proof of the sign `unnamed_executable_memory` on an Android device.
///
/// The test makes the same kind of memory that the hook engine of LSPosed
/// makes: a memory file with an empty name, mapped as executable. It
/// installs no hook and runs no code from that memory.
///
/// Run: `flutter test integration_test/hook_memory_test.dart -d <device>`
void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('executable memory from a memory file with an empty name is a hook sign', (tester) async {
    final guard = RuntimeGuard.instance;
    final before = (await guard.start(
      const RuntimeGuardConfig(enforce: false, checks: {Threat.hooks: ThreatAction.report}),
    )).single;
    final isMapped = _mapUnnamedExecutableMemory();
    final after = (await guard.scan()).single;
    await guard.stop();
    // ignore: avoid_print
    print('HOOKS before: ${before.state.name} ${before.reasons}');
    // ignore: avoid_print
    print('HOOKS after (memory mapped: $isMapped): ${after.state.name} ${after.reasons}');

    expect(before.reasons, isNot(contains(_reason)));
    if (isMapped == null) {
      // ignore: avoid_print
      print('HOOKS skipped: this Android version has no call that makes a memory file.');
      return;
    }
    expect(isMapped, isTrue, reason: 'the system refused the test memory');
    expect(after.state, CheckState.detected);
    expect(after.reasons, contains(_reason));
  }, skip: !Platform.isAndroid);
}

const _reason = 'unnamed_executable_memory';

const _length = 4096;
const _read = 0x1;
const _write = 0x2;
const _execute = 0x4;
const _shared = 0x01;
const _private = 0x02;
const _anonymous = 0x20;

typedef _MapNative = Pointer<Void> Function(Pointer<Void>, Size, Int, Int, Int, Long);
typedef _Map = Pointer<Void> Function(Pointer<Void>, int, int, int, int, int);

/// Null when the device has no `memfd_create` (below Android 11).
bool? _mapUnnamedExecutableMemory() {
  final system = DynamicLibrary.process();
  if (!system.providesSymbol('memfd_create')) return null;
  final map = system.lookupFunction<_MapNative, _Map>('mmap');
  final createMemoryFile = system
      .lookupFunction<Int Function(Pointer<Void>, UnsignedInt), int Function(Pointer<Void>, int)>('memfd_create');
  final setLength = system.lookupFunction<Int Function(Int, Long), int Function(int, int)>('ftruncate');

  // New anonymous memory is all zero, so its start is an empty C text.
  final emptyName = map(nullptr, _length, _read | _write, _private | _anonymous, -1, 0);
  if (_isFailed(emptyName)) return false;
  final file = createMemoryFile(emptyName, 0);
  if (file < 0 || setLength(file, _length) != 0) return false;
  return !_isFailed(map(nullptr, _length, _read | _execute, _shared, file, 0));
}

/// The system gives the address -1 for a failed mapping.
bool _isFailed(Pointer<Void> memory) => memory.address == -1 || memory.address == 0xFFFFFFFF;
