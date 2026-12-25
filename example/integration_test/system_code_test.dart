import 'dart:ffi';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:runtime_guard/runtime_guard.dart';

/// Proof of the sign `system_code_changed` on an Android device.
///
/// A clean app must not have the sign. Then the test changes the last byte
/// of the code pages of a system library in its own process, as a hook
/// engine changes code there. The byte is behind the last instruction, so
/// nothing runs it. The test puts it back at the end.
///
/// Run: `flutter test integration_test/system_code_test.dart -d <device>`
void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('changed code of a system library is a weak hook sign', (tester) async {
    final guard = RuntimeGuard.instance;
    final before = (await guard.start(
      const RuntimeGuardConfig(enforce: false, checks: {Threat.hooks: ThreatAction.report}),
    )).single;
    // ignore: avoid_print
    print('CODE before: ${before.state.name} ${before.reasons}');
    expect(before.reasons.where((r) => r.startsWith('system_code_changed')), isEmpty);

    final last = _lastCodeByte('libc.so');
    // Android 10 can map this code with no read permission, so the first read is after this call.
    if (!_makeWritable(last)) {
      // ignore: avoid_print
      print('CODE skipped: this system does not let an app change its system code.');
      await guard.stop();
      return;
    }
    final old = last.value;
    last.value = old ^ 0xFF;
    final after = (await guard.scan()).single;
    last.value = old;
    final restored = (await guard.scan()).single;
    await guard.stop();
    // ignore: avoid_print
    print('CODE after: ${after.state.name} ${after.reasons}, restored: ${restored.state.name} ${restored.reasons}');

    expect(after.state, CheckState.detected);
    expect(after.reasons, contains('system_code_changed:libc.so'));
    expect(after.isThreat, isFalse, reason: 'the sign is weak by default');
    expect(restored.reasons.where((r) => r.startsWith('system_code_changed')), isEmpty);
  }, skip: !Platform.isAndroid);
}

const _pageSize = 16384;
const _readWriteExecute = 0x7;

Pointer<Uint8> _lastCodeByte(String library) {
  final code = RegExp(' [r-]-xp .*/${RegExp.escape(library)}\$');
  final line = File('/proc/self/maps').readAsLinesSync().lastWhere(code.hasMatch);
  return Pointer.fromAddress(int.parse(line.split(' ').first.split('-').last, radix: 16) - 1);
}

bool _makeWritable(Pointer<Uint8> address) {
  final protect = DynamicLibrary.process()
      .lookupFunction<Int Function(Pointer<Void>, Size, Int), int Function(Pointer<Void>, int, int)>('mprotect');
  // The start of the page: 16 KB also fits a system with 4 KB pages, when the code is that long.
  final page = Pointer<Void>.fromAddress((address.address + 1) - _pageSize);
  return protect(page, _pageSize, _readWriteExecute) == 0;
}
