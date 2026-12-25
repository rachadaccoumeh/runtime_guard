import 'package:flutter/foundation.dart';
import 'package:flutter/semantics.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/runtime_guard.dart';
import 'package:runtime_guard/src/messages.g.dart' show CheckResultMessage;
import 'package:runtime_guard/testing.dart';

void main() {
  late FakeRuntimeGuard guard;

  setUp(() => guard = FakeRuntimeGuard());

  Widget app({RuntimeGuardBlockBuilder? blockBuilder}) => Directionality(
        textDirection: TextDirection.ltr,
        child: RuntimeGuardScope(
          guard: guard,
          blockBuilder: blockBuilder,
          child: const Text('app content'),
        ),
      );

  Future<void> startBlocked(WidgetTester tester) async {
    guard.setResult(Threat.systemVPN, CheckState.detected);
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

    guard.setResult(Threat.systemVPN, CheckState.clean);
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

  // The scope sits above the Navigator, as in the README.
  Widget pages(Widget page, {RuntimeGuardBlockBuilder? blockBuilder}) => WidgetsApp(
        color: const Color(0xFF000000),
        builder: (context, child) =>
            RuntimeGuardScope(guard: guard, blockBuilder: blockBuilder, child: child!),
        pageRouteBuilder: <T>(settings, builder) =>
            PageRouteBuilder<T>(settings: settings, pageBuilder: (context, _, _) => builder(context)),
        home: page,
      );

  testWidgets('a menu shortcut of the covered page does not run', (tester) async {
    var saves = 0;
    final page = GlobalKey();
    await tester.pumpWidget(pages(Focus(key: page, autofocus: true, child: const Text('page'))));
    await tester.pump();
    final entry = ShortcutRegistry.of(page.currentContext!).addAll({
      const SingleActivator(LogicalKeyboardKey.keyS, control: true): VoidCallbackIntent(() => saves++),
    });
    addTearDown(entry.dispose);
    // The registry tells it after the next frame.
    tester.binding.scheduleFrame();
    await tester.pump();
    Future<void> save() async {
      await tester.sendKeyDownEvent(LogicalKeyboardKey.controlLeft);
      await tester.sendKeyEvent(LogicalKeyboardKey.keyS);
      await tester.sendKeyUpEvent(LogicalKeyboardKey.controlLeft);
    }

    await save();
    expect(saves, 1);
    await startBlocked(tester);
    await tester.pump();
    await save();
    expect(saves, 1);

    guard.setResult(Threat.systemVPN, CheckState.clean);
    await tester.tap(find.text('Check again'));
    await tester.pumpAndSettle();
    await save();
    expect(saves, 2);
    await tester.runAsync(guard.stop);
  });

  testWidgets('the covered app loses the focus and gets no key', (tester) async {
    final field = FocusNode();
    final text = TextEditingController();
    addTearDown(field.dispose);
    addTearDown(text.dispose);
    var keys = 0;
    await tester.pumpWidget(pages(
      Focus(
        canRequestFocus: false,
        onKeyEvent: (_, _) {
          keys++;
          return KeyEventResult.ignored;
        },
        child: EditableText(
          controller: text,
          focusNode: field,
          autofocus: true,
          style: const TextStyle(),
          cursorColor: const Color(0xFF000000),
          backgroundCursorColor: const Color(0xFF000000),
        ),
      ),
    ));
    await tester.pump();
    expect(field.hasFocus, isTrue);
    expect(tester.testTextInput.hasAnyClients, isTrue);

    await startBlocked(tester);
    await tester.pump();
    expect(field.hasFocus, isFalse);
    expect(tester.testTextInput.hasAnyClients, isFalse);

    field.requestFocus();
    await tester.pump();
    await tester.sendKeyEvent(LogicalKeyboardKey.keyA);
    await tester.sendKeyEvent(LogicalKeyboardKey.enter);
    expect(field.hasFocus, isFalse);
    expect(keys, 0);

    // The button took the focus from the field.
    guard.setResult(Threat.systemVPN, CheckState.clean);
    await tester.pumpAndSettle();
    await tester.sendKeyEvent(LogicalKeyboardKey.enter);
    await tester.pumpAndSettle();
    expect(find.byType(RuntimeGuardBlockScreen), findsNothing);
    await tester.runAsync(guard.stop);
  });

  for (final (name, blockBuilder) in <(String, RuntimeGuardBlockBuilder?)>[
    ('default', null),
    ('custom', (_, _) => const Text('custom')),
  ]) {
    testWidgets('the focus goes back to the app after the $name block screen', (tester) async {
      final field = FocusNode();
      addTearDown(field.dispose);
      await tester.pumpWidget(pages(
        Focus(focusNode: field, autofocus: true, child: const SizedBox()),
        blockBuilder: blockBuilder,
      ));
      await tester.pump();
      await startBlocked(tester);
      await tester.pump();
      expect(field.hasFocus, isFalse);

      await tester.runAsync(guard.stop);
      await tester.pumpAndSettle();
      expect(field.hasPrimaryFocus, isTrue);
    });

    testWidgets('Tab works in an app that started under the $name block screen', (tester) async {
      final field = FocusNode();
      addTearDown(field.dispose);
      await startBlocked(tester);
      await tester.pumpWidget(pages(
        Focus(focusNode: field, child: const SizedBox()),
        blockBuilder: blockBuilder,
      ));
      await tester.pump();

      await tester.runAsync(guard.stop);
      await tester.pumpAndSettle();
      await tester.sendKeyEvent(LogicalKeyboardKey.tab);
      await tester.pump();
      expect(field.hasPrimaryFocus, isTrue);
    });
  }

  testWidgets('the app does not take the focus from a widget outside the scope', (tester) async {
    final outside = FocusNode();
    addTearDown(outside.dispose);
    await tester.pumpWidget(Column(children: [
      Focus(focusNode: outside, child: const SizedBox()),
      Expanded(child: pages(const SizedBox())),
    ]));
    await startBlocked(tester);
    outside.requestFocus();
    await tester.pump();

    await tester.runAsync(guard.stop);
    await tester.pumpAndSettle();
    expect(outside.hasPrimaryFocus, isTrue);
  });

  testWidgets('the animations of the covered app stop, then go on', (tester) async {
    var value = 0.0;
    await tester.pumpWidget(pages(
      TweenAnimationBuilder<double>(
        tween: Tween(begin: 0, end: 1),
        duration: const Duration(seconds: 10),
        builder: (context, v, _) {
          value = v;
          return const SizedBox();
        },
      ),
    ));
    await tester.pump(const Duration(seconds: 2));
    expect(value, greaterThan(0));

    await startBlocked(tester);
    final covered = value;
    await tester.pump(const Duration(seconds: 2));
    expect(value, covered);

    await tester.runAsync(guard.stop);
    await tester.pump();
    await tester.pumpAndSettle();
    expect(value, 1);
  });

  for (final key in [LogicalKeyboardKey.enter, LogicalKeyboardKey.space, LogicalKeyboardKey.select]) {
    testWidgets('the key ${key.keyLabel} runs the checks again', (tester) async {
      // No WidgetsApp above, so no default shortcuts.
      await tester.pumpWidget(app());
      await startBlocked(tester);
      await tester.pump();

      guard.setResult(Threat.systemVPN, CheckState.clean);
      await tester.sendKeyEvent(key);
      await tester.pumpAndSettle();

      expect(find.byType(RuntimeGuardBlockScreen), findsNothing);
      await tester.runAsync(guard.stop);
    });
  }

  testWidgets('a screen reader announces the block screen and finds the button', (tester) async {
    final semantics = tester.ensureSemantics();
    await tester.pumpWidget(app());
    await startBlocked(tester);
    await tester.pump();

    // A new node that scopes a route makes the system read the name of the route.
    final title = tester.getSemantics(find.text('This app cannot continue'));
    expect(title.flagsCollection.namesRoute, isTrue);
    expect(title.flagsCollection.isHeader, isTrue);
    var scopesRoute = false;
    for (SemanticsNode? node = title; node != null; node = node.parent) {
      scopesRoute = scopesRoute || node.flagsCollection.scopesRoute;
    }
    expect(scopesRoute, isTrue);

    final button = tester.getSemantics(find.text('Check again'));
    expect(button.label, 'Check again');
    expect(button.flagsCollection.isButton, isTrue);
    expect(button.getSemanticsData().hasAction(SemanticsAction.tap), isTrue);

    await tester.runAsync(guard.stop);
    semantics.dispose();
  });

  testWidgets('"Check again" removes the block of a screenshot', (tester) async {
    await tester.pumpWidget(app());
    await tester.runAsync(
      () => guard.start(
        const RuntimeGuardConfig(enforce: true, checks: {Threat.screenshot: ThreatAction.blockScreen}),
      ),
    );
    guard.debugHandleNativeResult(
      CheckResultMessage(threat: Threat.screenshot, state: CheckState.detected, reasons: ['screenshot_taken']),
    );
    await tester.pump();
    expect(find.byType(RuntimeGuardBlockScreen), findsOneWidget);

    await tester.tap(find.text('Check again'));
    await tester.pumpAndSettle();
    expect(find.text('app content'), findsOneWidget);
    await tester.runAsync(guard.stop);
  });

  test('the text of an unknown result does not say that a threat was found', () {
    const messages = RuntimeGuardMessages();
    ThreatResult result(CheckState state) => ThreatResult(
          threat: Threat.privilegedAccess,
          state: state,
          reasons: const [],
          action: ThreatAction.blockScreen,
          isThreat: true,
        );
    expect(messages.describeResult(result(CheckState.unknown)), messages.couldNotCheck);
    expect(messages.describeResult(result(CheckState.detected)), messages.describe(Threat.privilegedAccess));
  });

  test('the sample of the README names the app to remove', () {
    ThreatResult result(Threat threat) => ThreatResult(
          threat: threat,
          state: CheckState.detected,
          reasons: const ['blocked_app:com.example.bad'],
          action: ThreatAction.blockScreen,
          isThreat: true,
        );
    const messages = _NamedMessages({'com.example.bad': 'Bad'});
    expect(messages.describeResult(result(Threat.malware)), contains('"Bad"'));
    expect(messages.describeResult(result(Threat.hooks)), messages.describe(Threat.hooks));
    expect(const _NamedMessages({}).describeResult(result(Threat.malware)), messages.describe(Threat.malware));
  });

  test('the texts fit each device and store, and give no order to stop an assistive tool', () {
    const messages = RuntimeGuardMessages();
    for (final threat in Threat.values) {
      expect(messages.describe(threat), isNot(matches(RegExp('phone|tablet|official store'))));
    }
    expect(messages.describe(Threat.riskyAccessibilityService), isNot(contains('turn')));
  });

  test('the texts of a desktop and of a browser are not the ones of a phone', () {
    const messages = RuntimeGuardMessages();
    String textOn(TargetPlatform platform, Threat threat) {
      debugDefaultTargetPlatformOverride = platform;
      try {
        return messages.describe(threat);
      } finally {
        debugDefaultTargetPlatformOverride = null;
      }
    }

    for (final platform in TargetPlatform.values) {
      // A phone browser gives the name of a phone.
      final isPhone = !kIsWeb && (platform == TargetPlatform.android || platform == TargetPlatform.iOS);
      String text(Threat threat) => textOn(platform, threat);
      expect(text(Threat.privilegedAccess), contains(isPhone ? 'rooted' : 'administrator'));
      expect(text(Threat.simulator), contains(isPhone ? 'emulator' : 'virtual machine'));
      expect(text(Threat.deviceBinding), contains(isPhone ? 'install the app again' : 'sign in again'));
      expect(text(Threat.appIntegrity), contains(kIsWeb ? 'translated' : 'changed'));
      expect(text(Threat.automation), contains(kIsWeb ? 'normal browser' : 'this device'));
      expect(text(Threat.debug), contains(kIsWeb ? 'not ready' : 'developer tool'));
      // On a desktop it is a program of the own list, and not a harmful one.
      expect(text(Threat.malware), contains(isPhone ? 'not safe' : 'close it'));
      if (isPhone) continue;
      // A computer has no Developer options and no USB debugging.
      for (final threat in Threat.values.toSet().difference({Threat.devMode, Threat.adbEnabled})) {
        expect(text(threat), isNot(matches(RegExp('mobile|fingerprint|rooted|in Settings'))), reason: threat.name);
      }
    }
  });
}

/// The sample of the README.
class _NamedMessages extends RuntimeGuardMessages {
  const _NamedMessages(this.appNames);
  final Map<String, String> appNames;

  @override
  String describeResult(ThreatResult result) {
    final app = result.reasons.map((reason) => appNames[reason.split(':').last]).nonNulls.firstOrNull;
    if (result.threat != Threat.malware || app == null) return super.describeResult(result);
    return 'The app "$app" is not safe. Please remove it to continue.';
  }
}
