import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/runtime_guard.dart';
import 'package:runtime_guard/testing.dart';

void main() {
  late FakeRuntimeGuard guard;
  late GlobalKey<NavigatorState> navigator;

  /// How many times the app asked the system to leave it.
  late int leaves;

  /// The last answer of the app to the question of Android: do you handle back?
  bool? appHandlesBack;

  setUp(() {
    guard = FakeRuntimeGuard();
    navigator = GlobalKey<NavigatorState>();
    leaves = 0;
    appHandlesBack = null;
    final binding = TestWidgetsFlutterBinding.ensureInitialized();
    // Without a state, Flutter does not tell Android who handles back.
    binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    binding.defaultBinaryMessenger.setMockMethodCallHandler(SystemChannels.platform, (call) async {
      if (call.method == 'SystemNavigator.pop') leaves++;
      if (call.method == 'SystemNavigator.setFrameworkHandlesBack') appHandlesBack = call.arguments as bool;
      return null;
    });
    addTearDown(() => binding.defaultBinaryMessenger.setMockMethodCallHandler(SystemChannels.platform, null));
  });

  Future<void> send(WidgetTester tester, MethodChannel channel, String method, [Object? arguments]) async {
    await tester.binding.defaultBinaryMessenger.handlePlatformMessage(
      channel.name,
      channel.codec.encodeMethodCall(MethodCall(method, arguments)),
      (_) {},
    );
    await tester.pump();
  }

  /// The back button, or a back gesture with no preview.
  Future<void> back(WidgetTester tester) async {
    await send(tester, SystemChannels.navigation, 'popRoute');
    await tester.pumpAndSettle();
  }

  Future<void> block(WidgetTester tester) async {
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

  Future<void> unblock(WidgetTester tester) async {
    await tester.runAsync(guard.stop);
    await tester.pumpAndSettle();
  }

  Future<void> openSecondPage(WidgetTester tester, {Widget page = const Text('second')}) async {
    navigator.currentState!.push(_route(page)).ignore();
    await tester.pumpAndSettle();
  }

  Widget scope(Widget child, {RuntimeGuardBlockBuilder? blockBuilder}) =>
      RuntimeGuardScope(guard: guard, blockBuilder: blockBuilder, child: child);

  Widget inBuilder({RuntimeGuardBlockBuilder? blockBuilder}) => WidgetsApp(
        color: _color,
        pageRouteBuilder: _pageRoute,
        navigatorKey: navigator,
        builder: (_, child) => scope(child!, blockBuilder: blockBuilder),
        home: const Text('first'),
      );

  Widget aloneApp() => WidgetsApp(
        color: _color,
        pageRouteBuilder: _pageRoute,
        navigatorKey: navigator,
        home: const Text('first'),
      );

  final apps = <String, Widget Function()>{
    'Navigator, scope in the builder': inBuilder,
    'Navigator, scope in the builder, custom screen': () =>
        inBuilder(blockBuilder: (_, __) => const Text('custom')),
    'Navigator, scope around the app': () => scope(aloneApp()),
    'Router, scope in the builder': () => WidgetsApp.router(
          color: _color,
          routerDelegate: _Pages(navigator),
          builder: (_, child) => scope(child!),
        ),
    'Router, scope around the app': () => scope(WidgetsApp.router(color: _color, routerDelegate: _Pages(navigator))),
  };

  Finder page(String text) => find.text(text, skipOffstage: false);

  for (final MapEntry(key: name, value: app) in apps.entries) {
    for (final startFirst in [true, false]) {
      testWidgets('back leaves the covered app and pops no page: $name, start() ${startFirst ? 'before' : 'after'} runApp',
          (tester) async {
        if (startFirst) await block(tester);
        await tester.pumpWidget(app());
        await openSecondPage(tester);
        if (!startFirst) await block(tester);

        await back(tester);
        expect(page('second'), findsOneWidget);
        expect(leaves, 1);

        await unblock(tester);
        await back(tester);
        expect(page('second'), findsNothing);
        expect(find.text('first'), findsOneWidget);
        expect(leaves, 1);

        await back(tester);
        expect(leaves, 2);
      });
    }
  }

  testWidgets('back under the block screen does not call the PopScope of the app', (tester) async {
    final calls = <bool>[];
    await tester.pumpWidget(inBuilder());
    await openSecondPage(
      tester,
      page: PopScope<void>(
        canPop: false,
        onPopInvokedWithResult: (didPop, _) => calls.add(didPop),
        child: const Text('second'),
      ),
    );
    await block(tester);

    await back(tester);
    expect(calls, isEmpty);
    expect(leaves, 1);

    await unblock(tester);
    await back(tester);
    expect(calls, [false]);
    expect(leaves, 1);
  });

  group('Android', () {
    final android = TargetPlatformVariant.only(TargetPlatform.android);

    testWidgets('the system handles back under the block screen, then the app again', (tester) async {
      await tester.pumpWidget(inBuilder());
      await tester.pumpAndSettle();
      expect(appHandlesBack, isFalse);
      await openSecondPage(tester);
      expect(appHandlesBack, isTrue);

      await block(tester);
      await tester.pump();
      expect(appHandlesBack, isFalse);

      // The covered app opens a page by itself.
      navigator.currentState!.push(_route(const Text('third'))).ignore();
      await tester.pump();
      await tester.pump();
      expect(appHandlesBack, isFalse);

      await unblock(tester);
      expect(appHandlesBack, isTrue);
    }, variant: android);

    testWidgets('an app on its first page does not take back after the block', (tester) async {
      await tester.pumpWidget(inBuilder());
      await block(tester);

      await unblock(tester);
      expect(appHandlesBack, isFalse);
    }, variant: android);

    testWidgets('the system handles back when the app starts under the block screen', (tester) async {
      await block(tester);
      await tester.pumpWidget(inBuilder());
      expect(appHandlesBack, isFalse);
    }, variant: android);

    testWidgets('an app that told Android only once still gets back after the block', (tester) async {
      await SystemNavigator.setFrameworkHandlesBack(true);
      await tester.pumpWidget(WidgetsApp(
        color: _color,
        pageRouteBuilder: _pageRoute,
        onNavigationNotification: (_) => true,
        builder: (_, child) => scope(child!),
        home: const Text('first'),
      ));
      await block(tester);
      expect(appHandlesBack, isFalse);

      await unblock(tester);
      expect(appHandlesBack, isTrue);
    }, variant: android);

    testWidgets('an app with its own answer to Android gives it again after the block', (tester) async {
      await tester.pumpWidget(WidgetsApp(
        color: _color,
        pageRouteBuilder: _pageRoute,
        onNavigationNotification: (_) {
          SystemNavigator.setFrameworkHandlesBack(true);
          return true;
        },
        builder: (_, child) => scope(child!),
        home: const Text('first'),
      ));
      await tester.pumpAndSettle();
      expect(appHandlesBack, isTrue);

      await block(tester);
      await tester.pump();
      expect(appHandlesBack, isFalse);

      await unblock(tester);
      expect(appHandlesBack, isTrue);
    }, variant: android);

    testWidgets('with a scope around the app, the system handles back only during the block', (tester) async {
      await tester.pumpWidget(scope(aloneApp()));
      await openSecondPage(tester);
      await block(tester);
      await tester.pump();
      expect(appHandlesBack, isFalse);

      await unblock(tester);
      expect(appHandlesBack, isTrue);
      await back(tester);
      expect(page('second'), findsNothing);
    }, variant: android);
  }, skip: kIsWeb);
}

const _color = Color(0xFF000000);

PageRoute<T> _pageRoute<T>(RouteSettings settings, WidgetBuilder builder) =>
    PageRouteBuilder<T>(settings: settings, pageBuilder: (context, _, __) => builder(context));

Route<void> _route(Widget page) => PageRouteBuilder<void>(pageBuilder: (_, __, ___) => page);

/// A router with one page. The tests push the second one.
class _Pages extends RouterDelegate<Object> with ChangeNotifier, PopNavigatorRouterDelegateMixin<Object> {
  _Pages(this.navigatorKey);

  @override
  final GlobalKey<NavigatorState> navigatorKey;

  @override
  Widget build(BuildContext context) => Navigator(
        key: navigatorKey,
        onGenerateRoute: (_) => _route(const Text('first')),
      );

  @override
  Future<void> setNewRoutePath(Object configuration) async {}
}
