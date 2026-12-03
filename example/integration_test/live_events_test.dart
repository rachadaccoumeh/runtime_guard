// A lab tool. It listens for live results for a fixed time, while a tester
// triggers real events on the device (screenshot, recording, call, proxy,
// clock). It prints one line for each result, then checks the block screen.
//
//   flutter test integration_test/live_events_test.dart -d <device>

import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:runtime_guard/runtime_guard.dart';

// To give a person more time: --dart-define=LISTEN_SECONDS=300
const _listenTime = Duration(
  seconds: int.fromEnvironment('LISTEN_SECONDS', defaultValue: 60),
);
const _scanInterval = Duration(seconds: 4);

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('live results arrive while events happen on the device', (
    tester,
  ) async {
    final guard = RuntimeGuard.instance;
    final subscription = guard.results.listen((result) {
      // ignore: avoid_print
      print(
        'LIVE ${result.threat.name}: ${result.state.name} ${result.reasons}',
      );
    });

    await tester.runAsync(() async {
      await guard.start(
        RuntimeGuardConfig(
          enforce: false,
          rescanInterval: _scanInterval,
          checks: {
            for (final threat in Threat.values) threat: ThreatAction.report,
          },
        ),
      );
      await guard.setTrustedTime(DateTime.now());
      // ignore: avoid_print
      print('LIVE READY');
      await Future<void>.delayed(_listenTime);
      await guard.stop();
    });
    await subscription.cancel();
  });

  testWidgets('the block screen covers the app on the device', (tester) async {
    final guard = RuntimeGuard.instance;
    await tester.pumpWidget(
      Directionality(
        textDirection: TextDirection.ltr,
        child: RuntimeGuardScope(child: const Text('app content')),
      ),
    );
    expect(find.text('app content'), findsOneWidget);

    // A debug build is always "debuggable" on Android. On iOS the
    // simulator check gives the same fixed result on a simulator.
    await tester.runAsync(
      () => guard.start(
        const RuntimeGuardConfig(
          enforce: true,
          checks: {
            Threat.debug: ThreatAction.blockScreen,
            Threat.simulator: ThreatAction.blockScreen,
          },
        ),
      ),
    );
    await tester.pump();

    // ignore: avoid_print
    print(
      'BLOCKING ${guard.blockingThreats.value.map((r) => r.threat.name).toList()}',
    );
    expect(guard.blockingThreats.value, isNotEmpty);
    expect(find.byType(RuntimeGuardBlockScreen), findsOneWidget);
    expect(find.text('app content'), findsNothing);

    await tester.runAsync(guard.stop);
    await tester.pump();
    expect(find.text('app content'), findsOneWidget);
  });
}
