import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/runtime_guard.dart';

import 'fake_host.dart';

void main() {
  late FakeHost host;
  late RuntimeGuard guard;

  setUp(() {
    host = FakeHost();
    guard = RuntimeGuard.withHost(host);
  });

  Widget app({RuntimeGuardBlockBuilder? blockBuilder}) => Directionality(
        textDirection: TextDirection.ltr,
        child: RuntimeGuardScope(
          guard: guard,
          blockBuilder: blockBuilder,
          child: const Text('app content'),
        ),
      );

  Future<void> startBlocked(WidgetTester tester) async {
    host.states[Threat.systemVPN] = CheckState.detected;
    await tester.runAsync(
      () => guard.start(
        const RuntimeGuardConfig(
          enforce: true,
          checks: {Threat.systemVPN: ThreatAction.blockScreen},
        ),
      ),
    );
    await tester.pump();
  }

  testWidgets('shows the app when nothing blocks', (tester) async {
    await tester.pumpWidget(app());

    expect(find.text('app content'), findsOneWidget);
    expect(find.byType(RuntimeGuardBlockScreen), findsNothing);
  });

  testWidgets('covers the app while a threat blocks, then shows it again', (tester) async {
    await tester.pumpWidget(app());
    await startBlocked(tester);

    expect(find.byType(RuntimeGuardBlockScreen), findsOneWidget);
    expect(find.text('Please turn off your VPN to continue.'), findsOneWidget);
    expect(find.text('app content'), findsNothing);

    host.states[Threat.systemVPN] = CheckState.clean;
    await tester.tap(find.text('Check again'));
    await tester.pumpAndSettle();

    expect(find.byType(RuntimeGuardBlockScreen), findsNothing);
    expect(find.text('app content'), findsOneWidget);
    await tester.runAsync(guard.stop);
  });

  testWidgets('uses the block screen of the app when one is given', (tester) async {
    await tester.pumpWidget(
      app(blockBuilder: (context, threats) => Text('custom ${threats.single.threat.name}')),
    );
    await startBlocked(tester);

    expect(find.text('custom systemVPN'), findsOneWidget);
    expect(find.byType(RuntimeGuardBlockScreen), findsNothing);
    await tester.runAsync(guard.stop);
  });
}
