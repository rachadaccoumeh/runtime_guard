import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:runtime_guard/runtime_guard.dart';

/// The calls that protect a window or a copied text, on a real system.
///
/// With `--dart-define=HOLD_SECONDS=20` each window protection stays on for
/// that time, so a person or a script can read the window from outside:
/// `adb shell dumpsys window windows` and `adb exec-out screencap -p`.
void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  const hold = Duration(seconds: int.fromEnvironment('HOLD_SECONDS'));
  final guard = RuntimeGuard.instance;

  Future<bool> turnOnAndOff(String name, Future<bool> Function(bool) protection) async {
    final isOn = await protection(true);
    // ignore: avoid_print
    print('PROTECTION $name: $isOn');
    await Future<void>.delayed(hold);
    await protection(false);
    // ignore: avoid_print
    print('PROTECTION $name: off');
    await Future<void>.delayed(hold);
    return isOn;
  }

  testWidgets('the window protections do not fail on this system', (tester) async {
    await tester.runAsync(() async {
      expect(await turnOnAndOff('capture', guard.setScreenCaptureBlocked), isTrue);
      // Each of these needs a newer Android version and answers false before it.
      await turnOnAndOff('overlay', guard.setOverlayWindowsBlocked);
      await turnOnAndOff('control', guard.setScreenControlBlocked);
    });
  }, skip: !Platform.isAndroid);

  testWidgets('a sensitive text is on the clipboard', (tester) async {
    // Android refuses each read while the window has no focus, for example under the notification shade.
    var canRead = false;
    for (var i = 0; i < 30 && !canRead; i++) {
      await Clipboard.setData(const ClipboardData(text: 'a normal text'));
      canRead = (await Clipboard.getData(Clipboard.kTextPlain))?.text == 'a normal text';
      if (!canRead) await Future<void>.delayed(const Duration(seconds: 1));
    }
    expect(canRead, isTrue, reason: 'the app must be in front');
    expect(await guard.copySensitive('a secret text'), isTrue);
    final copied = await Clipboard.getData(Clipboard.kTextPlain);
    expect(copied?.text, 'a secret text');
    await Clipboard.setData(const ClipboardData(text: ''));
  }, skip: !Platform.isAndroid);
}
