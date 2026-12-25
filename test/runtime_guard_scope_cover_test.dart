import 'package:flutter/foundation.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/runtime_guard.dart';
import 'package:runtime_guard/testing.dart';

void main() {
  const desktops = TargetPlatformVariant({TargetPlatform.windows, TargetPlatform.macOS, TargetPlatform.linux});
  late FakeRuntimeGuard guard;
  setUp(() => guard = FakeRuntimeGuard());

  Widget app({bool coverWhenInactive = true, FocusNode? focusNode}) => Directionality(
        textDirection: TextDirection.ltr,
        child: RuntimeGuardScope(
          guard: guard,
          coverWhenInactive: coverWhenInactive,
          child: Focus(focusNode: focusNode, child: const Text('app content')),
        ),
      );

  /// The cover is opaque, so what it hides gets no touch.
  final visible = find.text('app content').hitTestable();

  Future<void> change(WidgetTester tester, AppLifecycleState state) async {
    tester.binding.handleAppLifecycleStateChanged(state);
    await tester.pump();
  }

  testWidgets('covers the app while its window is not active', variant: desktops, (tester) async {
    await tester.pumpWidget(app());
    expect(visible, findsOneWidget);
    for (final state in [AppLifecycleState.inactive, AppLifecycleState.hidden]) {
      await change(tester, state);
      expect(visible, findsNothing);
      // It is still there, so a scroll position or a playing video stays.
      expect(find.text('app content'), findsOneWidget);
      await change(tester, AppLifecycleState.resumed);
      expect(visible, findsOneWidget);
    }
  });

  testWidgets('the cover is opaque and has no text', variant: desktops, (tester) async {
    await tester.pumpWidget(app());
    final before = tester.widgetList(find.byType(Text)).length;
    await change(tester, AppLifecycleState.inactive);
    expect(tester.widgetList(find.byType(Text)), hasLength(before));
    final cover = tester.widget<ColoredBox>(find.byType(ColoredBox));
    expect(cover.color.a, 1);
    expect(tester.getSize(find.byType(ColoredBox)), tester.getSize(find.byType(RuntimeGuardScope)));
    await change(tester, AppLifecycleState.resumed);
  });

  testWidgets('the page keeps its focus and is not locked', variant: desktops, (tester) async {
    final node = FocusNode();
    addTearDown(node.dispose);
    await tester.pumpWidget(app(focusNode: node));
    node.requestFocus();
    await tester.pump();
    await change(tester, AppLifecycleState.inactive);
    await change(tester, AppLifecycleState.resumed);
    expect(node.hasPrimaryFocus, isTrue);
  });

  testWidgets('an app that starts behind another window starts with the cover', variant: desktops, (tester) async {
    await change(tester, AppLifecycleState.inactive);
    await tester.pumpWidget(app());
    expect(visible, findsNothing);
    await change(tester, AppLifecycleState.resumed);
    expect(visible, findsOneWidget);
  });

  testWidgets('is off by default', variant: desktops, (tester) async {
    await tester.pumpWidget(Directionality(
      textDirection: TextDirection.ltr,
      child: RuntimeGuardScope(guard: guard, child: const Text('app content')),
    ));
    await change(tester, AppLifecycleState.inactive);
    expect(visible, findsOneWidget);
    await change(tester, AppLifecycleState.resumed);
  });

  testWidgets('the block screen stays readable', variant: desktops, (tester) async {
    guard.setResult(Threat.systemVPN, CheckState.detected);
    await tester.pumpWidget(app());
    await tester.runAsync(
      () => guard.start(
        const RuntimeGuardConfig(enforce: true, checks: {Threat.systemVPN: ThreatAction.blockScreen}),
      ),
    );
    await change(tester, AppLifecycleState.inactive);
    expect(find.text('Check again').hitTestable(), findsOneWidget);
    await change(tester, AppLifecycleState.resumed);
    await tester.runAsync(guard.stop);
  });

  testWidgets(
    'does nothing on a phone, but a browser on a phone has it',
    variant: const TargetPlatformVariant({TargetPlatform.android, TargetPlatform.iOS}),
    (tester) async {
      await tester.pumpWidget(app());
      await change(tester, AppLifecycleState.inactive);
      expect(visible, kIsWeb ? findsNothing : findsOneWidget);
      await change(tester, AppLifecycleState.resumed);
    },
  );
}
