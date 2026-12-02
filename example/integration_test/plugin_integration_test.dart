import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:runtime_guard/runtime_guard.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('each selected check returns one result from the platform', (tester) async {
    final guard = RuntimeGuard.instance;
    final results = await guard.start(
      RuntimeGuardConfig(
        enforce: false,
        checks: {for (final threat in Threat.values) threat: ThreatAction.report},
      ),
    );
    await guard.stop();
    for (final result in results) {
      // The printed list is the device report of this run.
      // ignore: avoid_print
      print('RESULT ${result.threat.name}: ${result.state.name} ${result.reasons}');
    }

    // Screenshot, recording and call come from live listeners, not a scan.
    const liveOnly = {Threat.screenshot, Threat.screenRecording, Threat.ongoingCall};
    expect(
      results.map((result) => result.threat).toSet(),
      Threat.values.toSet().difference(liveOnly),
    );
  });
}
