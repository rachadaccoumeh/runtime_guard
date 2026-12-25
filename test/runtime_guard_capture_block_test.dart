import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/runtime_guard.dart';
import 'package:runtime_guard/src/fake_host.dart';

void main() {
  late FakeHost host;
  late RuntimeGuard guard;
  final results = <bool>[];

  setUp(() {
    host = FakeHost();
    guard = RuntimeGuard.withHost(host);
    results.clear();
  });

  Widget secret(String text) =>
      RuntimeGuardCaptureBlock(guard: guard, onResult: results.add, child: Text(text));

  testWidgets('two pages and a dialog: the block ends only after the last one', (tester) async {
    final navigator = GlobalKey<NavigatorState>();
    await tester.pumpWidget(_app(home: const Text('home'), navigatorKey: navigator));
    expect(host.captureBlocks, isEmpty);

    navigator.currentState!.push(_route(secret('one')));
    await tester.pumpAndSettle();
    navigator.currentState!.pushReplacement(_route(secret('two')));
    await tester.pumpAndSettle();
    showGeneralDialog<void>(context: navigator.currentContext!, pageBuilder: (_, _, _) => secret('dialog'));
    await tester.pumpAndSettle();
    navigator.currentState!.pop();
    await tester.pumpAndSettle();

    expect(host.captureBlocks, isNotEmpty);
    expect(host.captureBlocks, everyElement(isTrue));

    navigator.currentState!.pop();
    await tester.pumpAndSettle();
    expect(find.text('home'), findsOneWidget);
    expect(host.captureBlocks.last, isFalse);
    expect(host.captureBlocks.where((blocked) => !blocked), hasLength(1));
    expect(results, [true, true, true]);
  });

  testWidgets('the block of the app for all pages stays after a secret page', (tester) async {
    await guard.setScreenCaptureBlocked(true);
    await tester.pumpWidget(_app(home: secret('one')));
    await tester.pumpWidget(_app(home: const Text('home')));
    expect(host.captureBlocks.last, isTrue);

    await tester.pumpWidget(_app(home: secret('one')));
    await guard.setScreenCaptureBlocked(false);
    expect(host.captureBlocks.last, isTrue, reason: 'the secret page is still open');
    await tester.pumpWidget(_app(home: const Text('home')));
    expect(host.captureBlocks.last, isFalse);
  });

  testWidgets('tells the app that nothing is blocked, and asks again', (tester) async {
    host.protects = false;
    await tester.pumpWidget(_app(home: secret('one')));
    await tester.pump();
    expect(results, [false]);

    // The window of a Windows app comes after the first frame.
    host.protects = true;
    await tester.pump(const Duration(seconds: 1));
    expect(results, [false, true]);

    host.protects = false;
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await tester.pump();
    expect(results, [false, true, false]);
  });
}

Route<void> _route(Widget page) => PageRouteBuilder<void>(pageBuilder: (_, _, _) => page);

Widget _app({required Widget home, GlobalKey<NavigatorState>? navigatorKey}) => WidgetsApp(
      color: const Color(0xFF000000),
      navigatorKey: navigatorKey,
      pageRouteBuilder: <T>(settings, builder) =>
          PageRouteBuilder<T>(settings: settings, pageBuilder: (context, _, _) => builder(context)),
      home: home,
    );
