import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/runtime_guard.dart';

void main() {
  var timeouts = 0;

  Widget app() => Directionality(
        textDirection: TextDirection.ltr,
        child: RuntimeGuardIdleTimeout(
          timeout: const Duration(minutes: 5),
          onTimeout: () => timeouts++,
          child: const SizedBox.expand(child: Text('app content')),
        ),
      );

  setUp(() => timeouts = 0);
  tearDown(() => RuntimeGuardIdleTimeout.debugNow = DateTime.now);

  testWidgets('calls the app one time when the user does nothing', (tester) async {
    await tester.pumpWidget(app());

    await tester.pump(const Duration(minutes: 4));
    expect(timeouts, 0);

    await tester.pump(const Duration(minutes: 1));
    await tester.pump(const Duration(minutes: 10));
    expect(timeouts, 1);
  });

  testWidgets('a touch and a reset start the time again', (tester) async {
    await tester.pumpWidget(app());

    await tester.pump(const Duration(minutes: 4));
    await tester.tap(find.text('app content'));
    await tester.pump(const Duration(minutes: 4));
    RuntimeGuardIdleTimeout.reset(tester.element(find.text('app content')));
    await tester.pump(const Duration(minutes: 4));
    expect(timeouts, 0);

    await tester.pump(const Duration(minutes: 1));
    expect(timeouts, 1);
  });

  testWidgets('the time in the background counts', (tester) async {
    var now = DateTime(2026);
    RuntimeGuardIdleTimeout.debugNow = () => now;
    await tester.pumpWidget(app());

    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
    now = now.add(const Duration(minutes: 2));
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    expect(timeouts, 0);

    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
    now = now.add(const Duration(minutes: 3));
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    expect(timeouts, 1);
  });
}
