import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/runtime_guard.dart';

void main() {
  final calls = <bool>[];
  late FocusNode first;
  late FocusNode second;
  late FocusNode open;

  setUp(() {
    calls.clear();
    final real = RuntimeGuardProtectedKeyboard.debugProtect;
    RuntimeGuardProtectedKeyboard.debugProtect = (isOn) async {
      calls.add(isOn);
      return true;
    };
    addTearDown(() => RuntimeGuardProtectedKeyboard.debugProtect = real);
    for (final node in [first = FocusNode(), second = FocusNode(), open = FocusNode()]) {
      addTearDown(node.dispose);
    }
  });

  Widget field(FocusNode node) => Focus(focusNode: node, child: const SizedBox());

  Widget app({bool hasFirst = true, bool hasSecond = true}) => Directionality(
        textDirection: TextDirection.ltr,
        child: Column(
          children: [
            if (hasFirst) RuntimeGuardProtectedKeyboard(key: const Key('1'), child: field(first)),
            if (hasSecond) RuntimeGuardProtectedKeyboard(key: const Key('2'), child: field(second)),
            field(open),
          ],
        ),
      );

  Future<void> focus(WidgetTester tester, FocusNode node) async {
    node.requestFocus();
    await tester.pump();
  }

  testWidgets('is on only while a field in it has the focus', (tester) async {
    await tester.pumpWidget(app());
    expect(calls, isEmpty);
    await focus(tester, first);
    expect(calls, [true]);
    await focus(tester, second);
    expect(calls.last, isTrue);
    await focus(tester, open);
    expect(calls.last, isFalse);
  });

  testWidgets('each start has one end, because macOS counts the calls', (tester) async {
    await tester.pumpWidget(app());
    for (final node in [first, second, open, second, first, open]) {
      await focus(tester, node);
    }
    for (var i = 0; i < calls.length; i++) {
      expect(calls[i], i.isEven);
    }
    expect(calls.last, isFalse);
  });

  testWidgets('starts when a field that has the focus moves into it, and ends when it moves out', (tester) async {
    final key = GlobalKey();
    Widget app({required bool isSecret}) {
      final child = KeyedSubtree(key: key, child: field(first));
      return isSecret ? RuntimeGuardProtectedKeyboard(child: child) : SizedBox(child: child);
    }

    await tester.pumpWidget(app(isSecret: false));
    await focus(tester, first);
    expect(calls, isEmpty);
    await tester.pumpWidget(app(isSecret: true));
    expect((first.hasFocus, calls.join()), (true, 'true'));
    await tester.pumpWidget(app(isSecret: false));
    await tester.pump();
    expect((first.hasFocus, calls.join(' ')), (true, 'true false'));
  });

  testWidgets('ends when the field goes away with the focus', (tester) async {
    await tester.pumpWidget(app());
    await focus(tester, first);
    await tester.pumpWidget(app(hasFirst: false));
    expect(calls, [true, false]);
  });

  testWidgets('ends while the app is not active, so text tools of other apps work', (tester) async {
    await tester.pumpWidget(app());
    await focus(tester, first);
    for (final state in [AppLifecycleState.inactive, AppLifecycleState.hidden, AppLifecycleState.inactive]) {
      tester.binding.handleAppLifecycleStateChanged(state);
      expect(calls, [true, false], reason: '$state');
    }
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    // Flutter gives the focus back in the next frame.
    await tester.pump();
    expect(calls, [true, false, true]);
    await focus(tester, open);
    expect(calls, [true, false, true, false]);
  });

  testWidgets('does nothing in a test of an app', (tester) async {
    expect(await RuntimeGuard.instance.setKeyboardProtected(true), isFalse);
  });
}
