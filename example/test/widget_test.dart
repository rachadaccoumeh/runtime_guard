import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:runtime_guard/runtime_guard.dart';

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
}
