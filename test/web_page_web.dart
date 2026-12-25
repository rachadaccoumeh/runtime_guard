import 'dart:js_interop';

import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/runtime_guard.dart';
import 'package:runtime_guard/src/page_storage_web.dart';

@JS('eval')
external JSAny? _run(String code);

/// Replaces the property [name] of [owner] by one that throws, for one test.
void _breaks(String owner, String name) {
  _run("(() => { const owner = $owner, before = Object.getOwnPropertyDescriptor(owner, '$name');"
      "window.undoBreak = () => before ? Object.defineProperty(owner, '$name', before) : delete owner['$name'];"
      "Object.defineProperty(owner, '$name', "
      "{configurable: true, get() { throw new DOMException('off', 'SecurityError'); }}); })()");
  addTearDown(() => _run('window.undoBreak()'));
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUp(() => _run('localStorage.clear()'));

  group('setPrintHidden', () {
    int rules() => (_run('[...document.adoptedStyleSheets].reduce((sum, s) => sum + s.cssRules.length, 0)')! as JSNumber)
        .toDartInt;

    test('adds one rule for print and keeps the other sheets', () async {
      _run('document.adoptedStyleSheets = [new CSSStyleSheet()]');
      addTearDown(() => _run('document.adoptedStyleSheets = []'));
      final guard = RuntimeGuard.instance;
      expect(await guard.setPrintHidden(true), isTrue);
      expect(await guard.setPrintHidden(true), isTrue);
      expect(rules(), 1);
      expect(_run('document.adoptedStyleSheets.length')!.dartify(), 2);
      expect(await guard.setPrintHidden(false), isTrue);
      expect(rules(), 0);

      // Another script of the page can remove the sheet.
      _run('document.adoptedStyleSheets = []');
      expect(await guard.setPrintHidden(true), isTrue);
      expect(rules(), 1);
      expect(await guard.setPrintHidden(false), isTrue);
    });

    test('gives false in a browser with no such sheets', () async {
      _breaks('document', 'adoptedStyleSheets');
      expect(await RuntimeGuard.instance.setPrintHidden(true), isFalse);
    });
  });

  group('acrossTabs', () {
    const minute = Duration(minutes: 1);
    late DateTime now;
    var timeouts = 0;

    setUp(() {
      now = DateTime(2026);
      timeouts = 0;
      RuntimeGuardIdleTimeout.debugNow = () => now;
    });
    tearDown(() => RuntimeGuardIdleTimeout.debugNow = DateTime.now);

    Future<void> open(WidgetTester tester, {bool acrossTabs = true}) => tester.pumpWidget(Directionality(
          textDirection: TextDirection.ltr,
          child: RuntimeGuardIdleTimeout(
            timeout: minute * 5,
            onTimeout: () => timeouts++,
            acrossTabs: acrossTabs,
            child: const SizedBox.expand(child: Text('app content')),
          ),
        ));

    Future<void> wait(WidgetTester tester, Duration time) {
      now = now.add(time);
      return tester.pump(time);
    }

    void otherTab(DateTime time) => writePageValue('active', '${time.millisecondsSinceEpoch}');

    testWidgets('an action in another tab gives the time that is left', (tester) async {
      await open(tester);
      await wait(tester, minute * 3);
      otherTab(now);
      await wait(tester, minute * 2);
      expect(timeouts, 0);
      await wait(tester, minute * 2);
      expect(timeouts, 0);
      await wait(tester, minute);
      expect(timeouts, 1);
    });

    testWidgets('the first action after a long time in another tab does not end the session', (tester) async {
      await open(tester);
      // The browser stopped the timer of this tab.
      now = now.add(minute * 10);
      otherTab(now.subtract(minute));
      await tester.tap(find.text('app content'));
      expect(timeouts, 0);
      await tester.pumpWidget(const SizedBox());
    });

    testWidgets('an old value, a time in the future and a text that is no time give no more time', (tester) async {
      for (final value in ['1', '${DateTime(2027).millisecondsSinceEpoch}', '9' * 30, 'Infinity', 'a']) {
        timeouts = 0;
        await open(tester);
        writePageValue('active', value);
        await wait(tester, minute * 5);
        expect(timeouts, 1, reason: value);
        await tester.pumpWidget(const SizedBox());
      }
    });

    testWidgets('a tab saves its action at most one time in 5 seconds', (tester) async {
      await open(tester);
      expect(readPageValue('active'), isNull);
      final first = now;
      await tester.tap(find.text('app content'));
      now = now.add(const Duration(seconds: 4));
      await tester.tap(find.text('app content'));
      expect(readPageValue('active'), '${first.millisecondsSinceEpoch}');
      now = now.add(const Duration(seconds: 1));
      await tester.tap(find.text('app content'));
      expect(readPageValue('active'), '${now.millisecondsSinceEpoch}');
      await tester.pumpWidget(const SizedBox());
    });

    testWidgets('each tab counts alone with no storage or with the option off', (tester) async {
      await open(tester, acrossTabs: false);
      await tester.tap(find.text('app content'));
      expect(readPageValue('active'), isNull);
      otherTab(now.add(minute));
      await wait(tester, minute * 5);
      expect(timeouts, 1);
      await tester.pumpWidget(const SizedBox());

      _breaks('window', 'localStorage');
      await open(tester);
      await tester.tap(find.text('app content'));
      await wait(tester, minute * 5);
      expect(timeouts, 2);
    });
  });
}
