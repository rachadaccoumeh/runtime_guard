import 'package:flutter/gestures.dart';
import 'package:flutter/semantics.dart';
import 'package:flutter/services.dart';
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

  final actions = <String, Future<void> Function(WidgetTester)>{
    'a key': (tester) => tester.sendKeyEvent(LogicalKeyboardKey.keyA),
    'the mouse wheel': (tester) => tester.sendEventToBinding(
          const PointerScrollEvent(position: Offset(100, 100), scrollDelta: Offset(0, 20)),
        ),
    'a trackpad scroll': (tester) => tester.trackpadFling(
          find.byType(RuntimeGuardIdleTimeout),
          const Offset(0, 50),
          500,
        ),
    'a mouse movement': (tester) async {
      final mouse = await tester.createGesture(kind: PointerDeviceKind.mouse);
      await mouse.addPointer(location: const Offset(100, 100));
      await mouse.moveTo(const Offset(120, 100));
      await mouse.removePointer();
    },
  };
  for (final MapEntry(key: name, value: act) in actions.entries) {
    testWidgets('$name starts the time again', (tester) async {
      await tester.pumpWidget(app());

      await tester.pump(const Duration(minutes: 4));
      await act(tester);
      await tester.pump(const Duration(minutes: 4));
      expect(timeouts, 0);

      await tester.pump(const Duration(minutes: 1));
      expect(timeouts, 1);
    });
  }

  testWidgets('a mouse that does not move is not an action', (tester) async {
    await tester.pumpWidget(app());

    await tester.pump(const Duration(minutes: 4));
    await tester.sendEventToBinding(
      const PointerHoverEvent(kind: PointerDeviceKind.mouse, position: Offset(100, 100)),
    );
    await tester.pump(const Duration(minutes: 1));
    expect(timeouts, 1);
  });

  testWidgets('the first action after a sleep calls the timeout, the next one starts the time', (tester) async {
    var now = DateTime(2026);
    RuntimeGuardIdleTimeout.debugNow = () => now;

    final wakeUps = <Future<void> Function()>[
      () => tester.tap(find.text('app content')),
      () => tester.sendKeyEvent(LogicalKeyboardKey.keyA),
      () async => RuntimeGuardIdleTimeout.reset(tester.element(find.text('app content'))),
    ];
    for (final wakeUp in wakeUps) {
      timeouts = 0;
      await tester.pumpWidget(app());
      // A computer sleeps: the clock goes on, the timer does not, and the
      // app gets no lifecycle event.
      now = now.add(const Duration(hours: 1));
      await wakeUp();
      expect(timeouts, 1);

      await tester.tap(find.text('app content'));
      await tester.pump(const Duration(minutes: 4));
      expect(timeouts, 1);
      await tester.pump(const Duration(minutes: 1));
      expect(timeouts, 2);
      await tester.pumpWidget(const SizedBox());
    }
  });

  testWidgets('no key counts after the widget is gone', (tester) async {
    await tester.pumpWidget(app());
    await tester.pumpWidget(const SizedBox());

    // A timer that starts here fails the test.
    await tester.sendKeyEvent(LogicalKeyboardKey.keyA);
    expect(timeouts, 0);
  });

  testWidgets('an action with a screen reader starts the time again, a focus change does not', (tester) async {
    final semantics = tester.ensureSemantics();
    var taps = 0;
    await tester.pumpWidget(
      Directionality(
        textDirection: TextDirection.ltr,
        child: RuntimeGuardIdleTimeout(
          timeout: const Duration(minutes: 5),
          onTimeout: () => timeouts++,
          child: Semantics(
            label: 'pay',
            onTap: () => taps++,
            onDidGainAccessibilityFocus: () {},
            child: const SizedBox.expand(),
          ),
        ),
      ),
    );
    void perform(SemanticsAction action) => tester.platformDispatcher.onSemanticsActionEvent!(
          SemanticsActionEvent(
            type: action,
            viewId: tester.view.viewId,
            nodeId: tester.getSemantics(find.bySemanticsLabel('pay')).id,
          ),
        );

    await tester.pump(const Duration(minutes: 4));
    perform(SemanticsAction.tap);
    await tester.pump(const Duration(minutes: 4));
    expect((taps, timeouts), (1, 0));

    perform(SemanticsAction.didGainAccessibilityFocus);
    await tester.pump(const Duration(minutes: 1));
    expect(timeouts, 1);
    semantics.dispose();
  });
}
