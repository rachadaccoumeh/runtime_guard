import 'dart:js_interop';

import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/runtime_guard.dart';
import 'package:runtime_guard/src/page_storage_web.dart';
import 'package:runtime_guard/src/system_checks_web.dart';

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

Future<ThreatResult> _check(Threat threat, WebGuardConfig web) => RuntimeGuard.instance
    .checkOnce(threat, RuntimeGuardConfig(checks: const {}, enforce: true, strictThreats: {threat}, web: web));

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final own = Uri.base.origin;
  setUp(() => _run('localStorage.clear()'));

  group('the checks', () {
    test('compare the address and the frame of the page', () async {
      const threat = Threat.appIntegrity;
      // The page of the test itself can be in a frame of the same address.
      final good = await _check(threat, WebGuardConfig(checks: {threat}, allowedOrigins: [own], allowedFrameOrigins: []));
      expect((good.state, '${good.reasons}'), (CheckState.clean, '[]'));

      final bad = await _check(threat, WebGuardConfig(checks: {threat}, allowedOrigins: ['https://shop.example']));
      expect((bad.state, bad.isThreat), (CheckState.detected, false));
      expect(bad.reasons, ['web_other_address:$own']);

      final none = await _check(threat, const WebGuardConfig(checks: {threat}));
      expect(none.reasons, ['web_not_configured']);
    });

    test('a browser that refuses a read gives unknown', () async {
      _breaks('navigator', 'webdriver');
      _breaksUserAgent();
      final result = await _check(Threat.automation, const WebGuardConfig(checks: {Threat.automation}));
      expect((result.state, '${result.reasons}'), (CheckState.unknown, '[web_automation_not_readable]'));
    });

    test('see that this is no release build', () async {
      const web = WebGuardConfig(checks: {Threat.debug, Threat.obfuscationIssues, Threat.hooks});
      expect((await _check(Threat.debug, web)).reasons, ['web_debug_build', '~platform_not_supported']);
      expect((await _check(Threat.obfuscationIssues, web)).reasons, ['web_names_readable', '~platform_not_supported']);
      expect((await _check(Threat.hooks, web)).reasons, ['platform_not_supported']);
    });

    test('permit the close action only with a close address', () async {
      expect(WebChecks(const WebGuardConfig()).closesApp, isFalse);
      expect(WebChecks(const WebGuardConfig(closeAddress: 'https://a.example')).closesApp, isTrue);
      // It does nothing: a page that opens itself would do it without end.
      final before = Uri.base;
      await WebChecks(WebGuardConfig(closeAddress: '$own/')).closeApp();
      await pumpEventQueue();
      expect(Uri.base, before);
    });
  });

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

  group('systemFacts', () {
    Future<Object?> read(SystemFact fact) async => (await RuntimeGuard.instance.systemFacts({fact}))[fact];

    test('reads only the wanted facts', () async {
      expect(await RuntimeGuard.instance.systemFacts({}), isEmpty);
      expect((await RuntimeGuard.instance.systemFacts({SystemFact.timeZone})).keys, [SystemFact.timeZone]);
    });

    test('gives each fact with its type', () async {
      final facts = await RuntimeGuard.instance.systemFacts(SystemFact.values.toSet());
      // The next ones are for a desktop, so they have no key.
      expect(facts.keys, SystemFact.values.take(11));
      expect(facts.keys.last, SystemFact.trustedTypesRequired);
      expect(facts[SystemFact.secureContext], isTrue);
      expect(facts[SystemFact.crossOriginIsolated], isA<bool>());
      expect(facts[SystemFact.installedAsApp], isFalse);
      expect(facts[SystemFact.storagePersistent], isA<bool>());
      expect(facts[SystemFact.passkeyDevice], isA<bool?>());
      expect(facts[SystemFact.timeZone], isNotEmpty);
      expect(facts[SystemFact.serviceWorker], '');
      expect(facts[SystemFact.contactedHosts], contains(own));
      // The page of the test has no policy.
      for (final fact in [SystemFact.inlineScriptBlocked, SystemFact.evalBlocked, SystemFact.trustedTypesRequired]) {
        expect(facts[fact], isFalse, reason: fact.name);
      }
    });

    test('a default policy that accepts each text hides if the page requires Trusted Types', () async {
      _run("window.typesBefore = Object.getOwnPropertyDescriptor(window, 'trustedTypes');"
          "Object.defineProperty(window, 'trustedTypes', {configurable: true, value: {defaultPolicy: {}}})");
      addTearDown(() => _run("if (window.typesBefore) {"
          "Object.defineProperty(window, 'trustedTypes', window.typesBefore); } else { delete window.trustedTypes; }"));
      expect(await read(SystemFact.trustedTypesRequired), isNull);
    });

    test('contactedHosts has web servers only, one time each and with no path', () async {
      _run("window.entriesBefore = performance.getEntriesByType;"
          "performance.getEntriesByType = () => ['https://a.example/private/1?x=2', 'https://a.example/b', "
          "'http://b.example:8080/', 'data:text/plain,a', 'blob:https://a.example/1', 'not an address']"
          ".map((name) => ({name}))");
      addTearDown(() => _run('performance.getEntriesByType = window.entriesBefore'));
      expect(await read(SystemFact.contactedHosts), ['https://a.example', 'http://b.example:8080']);
    });

    test('a test script that Trusted Types refuse says nothing about a script in the page', () async {
      _run("window.textBefore = Object.getOwnPropertyDescriptor(HTMLScriptElement.prototype, 'textContent');"
          "Object.defineProperty(HTMLScriptElement.prototype, 'textContent', "
          "{configurable: true, set() { throw new TypeError('This document requires TrustedScript'); }})");
      addTearDown(() => _run("if (window.textBefore) {"
          "Object.defineProperty(HTMLScriptElement.prototype, 'textContent', window.textBefore); }"
          "else { delete HTMLScriptElement.prototype.textContent; }"));
      expect(await read(SystemFact.inlineScriptBlocked), isNull);
    });

    test('a read that throws gives null and never false', () async {
      for (final (owner, name, fact) in [
        ('navigator', 'storage', SystemFact.storagePersistent),
        ('navigator', 'serviceWorker', SystemFact.serviceWorker),
        ('window', 'matchMedia', SystemFact.installedAsApp),
        ('window', 'PublicKeyCredential', SystemFact.passkeyDevice),
        ('window', 'Intl', SystemFact.timeZone),
        ('performance', 'getEntriesByType', SystemFact.contactedHosts),
      ]) {
        _run("window.brokenBefore = Object.getOwnPropertyDescriptor($owner, '$name');"
            "Object.defineProperty($owner, '$name', "
            "{configurable: true, get() { throw new DOMException('off', 'SecurityError'); }})");
        final facts = await RuntimeGuard.instance.systemFacts({fact});
        _run("if (window.brokenBefore) { Object.defineProperty($owner, '$name', window.brokenBefore); }"
            "else { delete $owner['$name']; }");
        expect(facts, {fact: null});
      }
    });

    test('a browser that does not answer gives null after 2 seconds', () async {
      _run("Object.defineProperty(navigator, 'storage', "
          "{configurable: true, value: {persisted: () => new Promise(() => {})}})");
      addTearDown(() => _run('delete navigator.storage'));
      final watch = Stopwatch()..start();
      expect(await read(SystemFact.storagePersistent), isNull);
      expect(watch.elapsed, greaterThan(const Duration(milliseconds: 1900)));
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

    /// The user works in another tab since [start], with the last action at [last].
    void otherTab(DateTime last, {DateTime? start}) =>
        writePageValue('active', '${(start ?? last).millisecondsSinceEpoch},${last.millisecondsSinceEpoch}');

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

    testWidgets('after a sleep, an action in another tab keeps this tab open until the clock ends its time too',
        (tester) async {
      await open(tester);
      final start = now;
      now = now.add(const Duration(hours: 1));
      otherTab(now, start: start);
      await tester.pump(const Duration(seconds: 15));
      expect(timeouts, 0);
      now = now.add(minute * 5);
      await tester.pump(const Duration(seconds: 15));
      expect(timeouts, 1);
    });

    testWidgets('the first action after a long time in another tab does not end the session', (tester) async {
      await open(tester);
      // The browser stopped the timer of this tab.
      final start = now.add(minute * 4);
      now = now.add(minute * 10);
      otherTab(now.subtract(minute), start: start);
      await tester.tap(find.text('app content'));
      expect(timeouts, 0);
      await tester.pumpWidget(const SizedBox());
    });

    testWidgets('an action after the timeout in another tab does not keep this tab open', (tester) async {
      final ended = <String>[];
      await tester.pumpWidget(Directionality(
        textDirection: TextDirection.ltr,
        child: Column(children: [
          for (final tab in ['first', 'second'])
            RuntimeGuardIdleTimeout(
              timeout: minute * 5,
              onTimeout: () => ended.add(tab),
              acrossTabs: true,
              child: Text(tab),
            ),
        ]),
      ));
      await tester.tap(find.text('first'));
      // The computer sleeps, or the browser stops the timers of both tabs.
      now = now.add(minute * 10);
      await tester.tap(find.text('second'));
      expect(ended, ['second']);
      // A touch on the lock screen of the second tab.
      await tester.tap(find.text('second'));
      await tester.tap(find.text('first'));
      expect(ended, ['second', 'first']);
      await tester.pumpWidget(const SizedBox());
    });

    testWidgets('an old value, a time in the future and a text that is no time give no more time', (tester) async {
      final future = DateTime(2027).millisecondsSinceEpoch;
      for (final value in ['1,1', '1,$future', '1,${'9' * 30}', '1,Infinity', 'a', '1', '1,2,3', '$future,1', ',']) {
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
      expect(readPageValue('active'), '${first.millisecondsSinceEpoch},${first.millisecondsSinceEpoch}');
      now = now.add(const Duration(seconds: 1));
      await tester.tap(find.text('app content'));
      expect(readPageValue('active'), '${first.millisecondsSinceEpoch},${now.millisecondsSinceEpoch}');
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

/// The two reads of [Threat.automation] fail in one test, so each needs its own undo.
void _breaksUserAgent() {
  _run("Object.defineProperty(navigator, 'userAgent', "
      "{configurable: true, get() { throw new DOMException('off', 'SecurityError'); }})");
  addTearDown(() => _run('delete navigator.userAgent'));
}
