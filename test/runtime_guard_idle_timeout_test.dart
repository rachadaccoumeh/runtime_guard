import 'dart:async';

import 'package:flutter/foundation.dart';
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

  testWidgets('an action with a screen reader starts the time again', (tester) async {
    void act(SemanticsAction action) => tester.binding.platformDispatcher.onSemanticsActionEvent!(
          SemanticsActionEvent(type: action, viewId: tester.view.viewId, nodeId: 0),
        );
    await tester.pumpWidget(app());
    for (final action in [SemanticsAction.tap, SemanticsAction.didGainAccessibilityFocus]) {
      await tester.pump(const Duration(minutes: 4));
      act(action);
    }
    await tester.pump(const Duration(minutes: 4));
    expect(timeouts, 0);
    act(SemanticsAction.didLoseAccessibilityFocus);
    await tester.pump(const Duration(minutes: 1));
    expect(timeouts, 1);
    await tester.pumpWidget(const SizedBox());
    act(SemanticsAction.tap);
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

  for (final kind in [PointerDeviceKind.mouse, PointerDeviceKind.touch]) {
    testWidgets('a long movement with a pressed ${kind.name} is an action, and its end too', (tester) async {
      await tester.pumpWidget(app());
      final gesture = await tester.startGesture(const Offset(100, 100), kind: kind);
      for (var minute = 1; minute < 8; minute++) {
        await tester.pump(const Duration(minutes: 1));
        await gesture.moveBy(const Offset(5, 0));
      }
      await tester.pump(const Duration(minutes: 4));
      await gesture.up();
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

  testWidgets('the end of the touch that called the timeout starts no new time', (tester) async {
    var now = DateTime(2026);
    RuntimeGuardIdleTimeout.debugNow = () => now;
    await tester.pumpWidget(app());
    now = now.add(const Duration(hours: 8));
    final touch = await tester.startGesture(const Offset(100, 100));
    expect(timeouts, 1);
    await touch.moveBy(const Offset(5, 0));
    await touch.up();
    await tester.pump(const Duration(minutes: 15));
    expect(timeouts, 1);
  });

  testWidgets('a computer that wakes up calls the timeout with no action of the user', (tester) async {
    var now = DateTime(2026);
    RuntimeGuardIdleTimeout.debugNow = () => now;
    await tester.pumpWidget(app());

    now = now.add(const Duration(hours: 8));
    await tester.pump(const Duration(seconds: 15));
    expect(timeouts, 1);
    await tester.pump(const Duration(minutes: 10));
    expect(timeouts, 1);
  });

  testWidgets('a clock that goes back does not change the time', (tester) async {
    var now = DateTime(2026);
    RuntimeGuardIdleTimeout.debugNow = () => now;
    await tester.pumpWidget(app());

    now = now.subtract(const Duration(hours: 1));
    await tester.pump(const Duration(minutes: 5) - const Duration(milliseconds: 1));
    expect(timeouts, 0);
    await tester.pump(const Duration(milliseconds: 1));
    expect(timeouts, 1);
  });

  testWidgets('no key counts after the widget is gone', (tester) async {
    await tester.pumpWidget(app());
    await tester.pumpWidget(const SizedBox());

    // A timer that starts here fails the test.
    await tester.sendKeyEvent(LogicalKeyboardKey.keyA);
    expect(timeouts, 0);
  });

  group('lockWithSystem', () {
    bool? isLocked;
    var reads = 0;
    const step = Duration(seconds: 2);

    setUp(() {
      isLocked = false;
      reads = 0;
      final real = RuntimeGuardIdleTimeout.debugIsLocked;
      RuntimeGuardIdleTimeout.debugIsLocked = () async {
        reads++;
        return isLocked;
      };
      addTearDown(() => RuntimeGuardIdleTimeout.debugIsLocked = real);
    });

    Widget lockingApp({bool lockWithSystem = true}) => RuntimeGuardIdleTimeout(
          timeout: const Duration(minutes: 5),
          lockWithSystem: lockWithSystem,
          onTimeout: () => timeouts++,
          child: const SizedBox.expand(),
        );

    const windows = TargetPlatformVariant({TargetPlatform.windows});

    testWidgets('calls the app one time when the user locks the computer', variant: windows, (tester) async {
      await tester.pumpWidget(lockingApp());
      await tester.pump(step);
      expect((reads, timeouts), (1, 0));

      isLocked = true;
      await tester.pump(step);
      await tester.pump(step);
      expect(timeouts, 1);

      isLocked = false;
      await tester.pump(step);
      await tester.sendKeyEvent(LogicalKeyboardKey.keyA);
      isLocked = true;
      await tester.pump(step);
      expect(timeouts, 2);
    }, skip: kIsWeb);

    testWidgets('a failed read calls nothing and forgets nothing', variant: windows, (tester) async {
      await tester.pumpWidget(lockingApp());
      for (final (answer, expected) in [(null, 0), (true, 1), (null, 1), (true, 1), (false, 1)]) {
        isLocked = answer;
        await tester.pump(step);
        expect(timeouts, expected);
      }
    }, skip: kIsWeb);

    testWidgets('a lock after the timeout calls nothing, because the app is locked already', variant: windows,
        (tester) async {
      await tester.pumpWidget(lockingApp());
      await tester.pump(const Duration(minutes: 5));
      isLocked = true;
      await tester.pump(step);
      expect(timeouts, 1);
    }, skip: kIsWeb);

    testWidgets('stops when the option or the widget goes away', variant: windows, (tester) async {
      await tester.pumpWidget(lockingApp());
      await tester.pumpWidget(lockingApp(lockWithSystem: false));
      await tester.pump(step);
      expect(reads, 0);
      await tester.pumpWidget(lockingApp());
      await tester.pump(step);
      expect(reads, 1);
      await tester.pumpWidget(const SizedBox());
      await tester.pump(step);
      expect(reads, 1);
    }, skip: kIsWeb);

    testWidgets('an answer after the end of the widget calls nothing', variant: windows, (tester) async {
      final answer = Completer<bool?>();
      RuntimeGuardIdleTimeout.debugIsLocked = () => answer.future;
      await tester.pumpWidget(lockingApp());
      await tester.pump(step);
      await tester.pumpWidget(const SizedBox());
      answer.complete(true);
      await tester.pump();
      expect(timeouts, 0);
    }, skip: kIsWeb);

    testWidgets(
      'asks nothing on each other system',
      variant: TargetPlatformVariant({...TargetPlatform.values}..remove(TargetPlatform.windows)),
      (tester) async {
        await tester.pumpWidget(lockingApp());
        await tester.pump(step);
        expect(reads, 0);
      },
    );

    testWidgets('asks nothing in a browser on Windows', variant: windows, (tester) async {
      await tester.pumpWidget(lockingApp());
      await tester.pump(step);
      expect(reads, 0);
    }, skip: !kIsWeb);
  });
}
