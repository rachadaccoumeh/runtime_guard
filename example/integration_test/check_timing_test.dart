import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:runtime_guard/runtime_guard.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('each check alone returns before the scan time limit', (tester) async {
    final guard = RuntimeGuard.instance;
    const liveOnly = {Threat.screenshot, Threat.screenRecording, Threat.ongoingCall};
    for (final threat in Threat.values.toSet().difference(liveOnly)) {
      final watch = Stopwatch()..start();
      final results = await guard.start(
        RuntimeGuardConfig(enforce: false, checks: {threat: ThreatAction.report}),
      );
      watch.stop();
      await guard.stop();
      final result = results.single;
      // The printed list is the timing report of this device.
      // ignore: avoid_print
      print('TIME ${watch.elapsedMilliseconds} ms ${threat.name}: ${result.state.name} ${result.reasons}');
      expect(result.reasons, isNot(contains('scan_timeout')));
    }
  });
}
