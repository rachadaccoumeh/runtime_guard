// A lab tool for the `close` action. A debug build on Android is always
// "debuggable", so this run must end the app process.
//
//   flutter test integration_test/close_action_test.dart -d <android device>
//
// Expected: the line "CLOSE REQUESTED", then the tool reports that it lost
// the connection, and the app process is gone on the device.

import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:runtime_guard/runtime_guard.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('the close action ends the app process', (tester) async {
    // ignore: avoid_print
    print('CLOSE REQUESTED');
    await tester.runAsync(() async {
      await RuntimeGuard.instance.start(
        const RuntimeGuardConfig(
          enforce: true,
          checks: {Threat.debug: ThreatAction.close},
        ),
      );
      await Future<void>.delayed(const Duration(seconds: 5));
    });
    fail('The app process is still alive after the close action.');
  });
}
