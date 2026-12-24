import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:runtime_guard/runtime_guard.dart';
import 'package:runtime_guard/testing.dart';

void main() {
  testWidgets('the block screen tells the user what to do', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: RuntimeGuardBlockScreen(
          threats: [
            ThreatResult(
              threat: Threat.systemVPN,
              state: CheckState.detected,
              reasons: ['vpn_transport'],
              isThreat: true,
              action: ThreatAction.blockScreen,
            ),
          ],
        ),
      ),
    );

    expect(find.text('This app cannot continue'), findsOneWidget);
    expect(find.text('Please turn off your VPN to continue.'), findsOneWidget);
  });

  testWidgets('a VPN covers the app until the user turns it off', (tester) async {
    final guard = FakeRuntimeGuard()..setResult(Threat.systemVPN, CheckState.detected);
    await guard.start(const RuntimeGuardConfig(
      checks: {Threat.systemVPN: ThreatAction.blockScreen},
      enforce: true,
    ));
    await tester.pumpWidget(
      MaterialApp(
        builder: (context, child) => RuntimeGuardScope(guard: guard, child: child!),
        home: const Text('Account'),
      ),
    );
    expect(find.text('Account'), findsNothing);

    guard.setResult(Threat.systemVPN, CheckState.clean);
    await tester.tap(find.text('Check again'));
    await tester.pumpAndSettle();

    expect(find.text('Account'), findsOneWidget);
    await guard.stop();
  });
}
