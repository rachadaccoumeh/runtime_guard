// Starts, scans and stops the guard many times on a real device, also with
// scans at the same time and a stop in the middle of a scan. The native
// side must give complete results each time and must never throw.
//
//   flutter test integration_test/stress_test.dart -d <device>

import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:runtime_guard/runtime_guard.dart';

const _rounds = 15;

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('start, scan and stop many times give complete results', (
    tester,
  ) async {
    final guard = RuntimeGuard.instance;
    final config = RuntimeGuardConfig(
      enforce: false,
      checks: {for (final threat in Threat.values) threat: ThreatAction.report},
    );

    await tester.runAsync(() async {
      final watch = Stopwatch()..start();
      int? expected;
      for (var round = 0; round < _rounds; round++) {
        final first = await guard.start(config);
        expected ??= first.length;
        expect(first, isNotEmpty);
        expect(first.length, expected, reason: 'first scan of round $round');

        final together = await Future.wait([
          guard.scan(),
          guard.scan(),
          guard.scan(),
        ]);
        for (final results in together) {
          expect(
            results.length,
            expected,
            reason: 'scans at the same time, round $round',
          );
        }

        // A stop in the middle of a scan must end with no error.
        final running = guard.scan();
        await guard.stop();
        await running;
        expect(guard.isStarted, isFalse);
      }
      // ignore: avoid_print
      print(
        'STRESS $_rounds rounds, $expected results each, ${watch.elapsedMilliseconds} ms',
      );
    });
  });
}
