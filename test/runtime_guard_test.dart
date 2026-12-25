import 'dart:async';
import 'dart:convert';

import 'package:flutter/foundation.dart' show TargetPlatform, debugDefaultTargetPlatformOverride, kIsWeb;
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/runtime_guard.dart';
import 'package:runtime_guard/src/fake_host.dart';
import 'package:runtime_guard/src/messages.g.dart'
    show CheckResultMessage, DeviceIdMessage, InstallSourceMessage, InstalledAppMessage, RuntimeGuardFlutterApi;

import 'raw_host.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  late FakeHost host;
  late RuntimeGuard guard;

  setUp(() {
    host = FakeHost();
    guard = RuntimeGuard.withHost(host);
  });

  tearDown(() => guard.stop());

  RuntimeGuardConfig config(
    Map<Threat, ThreatAction> checks, {
    bool enforce = true,
    Set<Threat> unknownIsThreat = const {},
  }) =>
      RuntimeGuardConfig(checks: checks, enforce: enforce, unknownIsThreat: unknownIsThreat);

  group('check selection', () {
    test('no check runs when the app selects none', () async {
      final results = await guard.start(config({}));

      expect(results, isEmpty);
      expect(host.scans, isEmpty);
      expect(host.monitored, isEmpty);
    });

    test('only the selected checks run', () async {
      await guard.start(config({Threat.debug: ThreatAction.report, Threat.hooks: ThreatAction.report}));

      expect(host.scannedThreats, unorderedEquals([Threat.debug, Threat.hooks]));
    });

    test('event threats go to the live listeners and not to the scan', () async {
      await guard.start(config({
        Threat.screenshot: ThreatAction.report,
        Threat.ongoingCall: ThreatAction.report,
        Threat.debug: ThreatAction.report,
      }));

      expect(host.scannedThreats, [Threat.debug]);
      expect(host.monitored, unorderedEquals([Threat.screenshot, Threat.ongoingCall]));
    });

    test('a result for a check that is not selected is ignored', () async {
      await guard.start(config({Threat.debug: ThreatAction.report}));

      final result = guard.debugHandleNativeResult(
        CheckResultMessage(threat: Threat.hooks, state: CheckState.detected, reasons: []),
      );

      expect(result, isNull);
      expect(guard.latestResults.keys, [Threat.debug]);
    });

    test('scan before start is an error', () {
      expect(guard.scan, throwsStateError);
    });
  });

  group('actions', () {
    test('report never blocks and never closes', () async {
      host.states[Threat.privilegedAccess] = CheckState.detected;

      final results = await guard.start(config({Threat.privilegedAccess: ThreatAction.report}));

      expect(results.single.isThreat, isTrue);
      expect(guard.blockingThreats.value, isEmpty);
      expect(host.closeCalls, 0);
    });

    test('blockScreen blocks while the threat is present', () async {
      host.states[Threat.systemVPN] = CheckState.detected;
      await guard.start(config({Threat.systemVPN: ThreatAction.blockScreen}));
      expect(guard.blockingThreats.value.single.threat, Threat.systemVPN);

      host.states[Threat.systemVPN] = CheckState.unknown;
      await guard.scan();
      expect(guard.blockingThreats.value, hasLength(1), reason: 'unknown does not say that the threat went away');

      host.states[Threat.systemVPN] = CheckState.clean;
      await guard.scan();
      expect(guard.blockingThreats.value, isEmpty);
    });

    test('close ends the app', () async {
      host.states[Threat.hooks] = CheckState.detected;

      await guard.start(config({Threat.hooks: ThreatAction.close}));

      expect(host.closeCalls, 1);
      expect(guard.blockingThreats.value.single.threat, Threat.hooks);
    });

    test('close waits for beforeClose, which gets the result', () async {
      host.states[Threat.hooks] = CheckState.detected;
      host.states[Threat.debug] = CheckState.detected;
      final hookDone = Completer<void>();
      final seen = <ThreatResult>[];

      await guard.start(RuntimeGuardConfig(
        checks: const {Threat.hooks: ThreatAction.close, Threat.debug: ThreatAction.close},
        enforce: true,
        beforeClose: (result) {
          seen.add(result);
          return hookDone.future;
        },
      ));
      expect(seen.single.threat, Threat.hooks, reason: 'the hook never runs two times in parallel');
      expect(host.closeCalls, 0);

      hookDone.complete();
      await pumpEventQueue();
      expect(host.closeCalls, greaterThan(0));
    });

    test('close goes on when beforeClose fails', () async {
      host.states[Threat.hooks] = CheckState.detected;

      await guard.start(RuntimeGuardConfig(
        checks: const {Threat.hooks: ThreatAction.close},
        enforce: true,
        beforeClose: (_) => Future.error(StateError('no network')),
      ));
      await pumpEventQueue();

      expect(host.closeCalls, 1);
    });

    test('when the app cannot close, beforeClose runs one time until the threat went away', () async {
      final seen = <Threat>[];
      Future<void> scan(CheckState state) async {
        host.states[Threat.hooks] = state;
        await guard.scan();
        await pumpEventQueue();
      }

      host.states[Threat.hooks] = CheckState.detected;
      await guard.start(RuntimeGuardConfig(
        checks: const {Threat.hooks: ThreatAction.close, Threat.debug: ThreatAction.close},
        enforce: true,
        beforeClose: (result) async => seen.add(result.threat),
      ));
      await pumpEventQueue();
      await scan(CheckState.detected);
      expect(seen, [Threat.hooks]);
      expect(host.closeCalls, 2, reason: 'each scan tries to close again');

      await scan(CheckState.unknown);
      await scan(CheckState.detected);
      expect(seen, [Threat.hooks], reason: 'unknown does not say that the threat went away');

      host.states[Threat.debug] = CheckState.detected;
      await scan(CheckState.detected);
      expect(seen, [Threat.hooks, Threat.debug], reason: 'an other threat is new');

      await scan(CheckState.clean);
      await scan(CheckState.detected);
      expect(seen, [Threat.hooks, Threat.debug, Threat.hooks]);
    });

    test('threats that came while beforeClose ran get their own call after it, one time', () async {
      const checks = [Threat.hooks, Threat.debug, Threat.privilegedAccess, Threat.simulator];
      for (final threat in checks) {
        host.states[threat] = CheckState.detected;
      }
      final hooks = {for (final threat in checks) threat: Completer<void>()};
      final seen = <Threat>[];
      await guard.start(RuntimeGuardConfig(
        checks: {for (final threat in checks) threat: ThreatAction.close},
        enforce: true,
        beforeClose: (result) {
          seen.add(result.threat);
          return hooks[result.threat]!.future;
        },
      ));
      host.states[Threat.privilegedAccess] = CheckState.clean;
      await guard.scan();
      guard.dismiss(Threat.simulator);
      expect(seen, [Threat.hooks]);

      hooks[Threat.hooks]!.complete();
      await pumpEventQueue();
      expect(seen, [Threat.hooks, Threat.debug], reason: 'the other two went away');
      expect(host.closeCalls, 1);

      hooks[Threat.debug]!.complete();
      await pumpEventQueue();
      expect(host.closeCalls, 2);

      host.states[Threat.simulator] = CheckState.clean;
      await guard.scan();
      await pumpEventQueue();
      expect(seen, [Threat.hooks, Threat.debug]);
    });

    test('stop() while beforeClose runs drops the threats that wait for their call', () async {
      host.states[Threat.hooks] = CheckState.detected;
      host.states[Threat.debug] = CheckState.detected;
      final hookDone = Completer<void>();
      var calls = 0;
      await guard.start(RuntimeGuardConfig(
        checks: const {Threat.hooks: ThreatAction.close, Threat.debug: ThreatAction.close},
        enforce: true,
        beforeClose: (_) {
          calls++;
          return hookDone.future;
        },
      ));
      await guard.stop();
      hookDone.complete();
      await pumpEventQueue();
      expect(calls, 1);
    });

    test('beforeClose runs again after dismiss() and after a new start', () async {
      host.states[Threat.hooks] = CheckState.detected;
      var calls = 0;
      final config = RuntimeGuardConfig(
        checks: const {Threat.hooks: ThreatAction.close},
        enforce: true,
        beforeClose: (_) async => calls++,
      );
      await guard.start(config);
      await pumpEventQueue();
      expect(calls, 1);

      guard.dismiss(Threat.hooks);
      await guard.scan();
      await pumpEventQueue();
      expect(calls, 2);

      await guard.start(config);
      await pumpEventQueue();
      expect(calls, 3);
    });

    test('a new start while beforeClose of the old one runs still gets its call', () async {
      host.states[Threat.hooks] = CheckState.detected;
      final oldHook = Completer<void>();
      var calls = 0;
      RuntimeGuardConfig config(Future<void> Function(ThreatResult) beforeClose) => RuntimeGuardConfig(
            checks: const {Threat.hooks: ThreatAction.close},
            enforce: true,
            beforeClose: beforeClose,
          );
      await guard.start(config((_) => oldHook.future));
      await guard.start(config((_) async => calls++));
      oldHook.complete();
      await pumpEventQueue();

      for (var i = 0; i < 2; i++) {
        await guard.scan();
        await pumpEventQueue();
      }
      expect(calls, 1);
    });

    test('with enforce off, no action blocks or closes', () async {
      host.states[Threat.systemVPN] = CheckState.detected;
      host.states[Threat.hooks] = CheckState.detected;

      final results = await guard.start(
        config(
          {Threat.systemVPN: ThreatAction.blockScreen, Threat.hooks: ThreatAction.close},
          enforce: false,
        ),
      );

      expect(results.every((result) => result.isThreat), isTrue);
      expect(guard.blockingThreats.value, isEmpty);
      expect(host.closeCalls, 0);
    });

    test('dismiss removes an event threat from the block screen', () async {
      await guard.start(config({Threat.screenshot: ThreatAction.blockScreen}));
      guard.debugHandleNativeResult(
        CheckResultMessage(threat: Threat.screenshot, state: CheckState.detected, reasons: []),
      );
      expect(guard.blockingThreats.value, hasLength(1));

      guard.dismiss(Threat.screenshot);

      expect(guard.blockingThreats.value, isEmpty);
    });

    test('stop removes the block screen', () async {
      host.states[Threat.systemVPN] = CheckState.detected;
      await guard.start(config({Threat.systemVPN: ThreatAction.blockScreen}));

      await guard.stop();

      expect(guard.blockingThreats.value, isEmpty);
      expect(guard.isStarted, isFalse);
    });
  });

  group('a block that must stay', () {
    const block = {Threat.hooks: ThreatAction.blockScreen, Threat.screenshot: ThreatAction.blockScreen};

    Future<List<int>> blockCounts(Future<void> Function() action) async {
      final counts = <int>[];
      void listen() => counts.add(guard.blockingThreats.value.length);
      guard.blockingThreats.addListener(listen);
      await action();
      guard.blockingThreats.removeListener(listen);
      return counts;
    }

    test('a new start does not open the app before the new result', () async {
      host.states[Threat.hooks] = CheckState.detected;
      await guard.start(config(block));
      guard.debugHandleNativeResult(
        CheckResultMessage(threat: Threat.screenshot, state: CheckState.detected, reasons: ['screenshot_taken']),
      );

      expect(await blockCounts(() => guard.start(config(block))), isNot(contains(lessThan(2))));
      expect(guard.blockingThreats.value.map((r) => r.threat), [Threat.hooks, Threat.screenshot]);

      host.states[Threat.hooks] = CheckState.clean;
      await guard.start(config(block));
      expect(guard.blockingThreats.value.single.threat, Threat.screenshot);
    });

    test('a new start that does not block for the threat opens the app at once', () async {
      host.states[Threat.hooks] = CheckState.detected;
      for (final next in [
        config(block, enforce: false),
        config({Threat.hooks: ThreatAction.report}),
        config({Threat.debug: ThreatAction.blockScreen}),
      ]) {
        await guard.start(config(block));
        expect(guard.blockingThreats.value, hasLength(1));
        await guard.start(next);
        expect(guard.blockingThreats.value, isEmpty);
      }
    });

    test('stop opens the app', () async {
      host.states[Threat.hooks] = CheckState.detected;
      await guard.start(config(block));
      await guard.stop();
      expect(guard.blockingThreats.value, isEmpty);
    });

    test('dismiss works while start replaces the configuration', () async {
      host.states[Threat.hooks] = CheckState.detected;
      await guard.start(config(block));
      guard.debugHandleNativeResult(
        CheckResultMessage(threat: Threat.screenshot, state: CheckState.detected, reasons: ['screenshot_taken']),
      );
      final restart = guard.start(config(block));
      guard.dismiss(Threat.screenshot);
      await restart;
      expect(guard.blockingThreats.value.single.threat, Threat.hooks);
    });

    test('unknown keeps the block, but not when Android hides that the setting is off', () async {
      host.states[Threat.hooks] = CheckState.detected;
      await guard.start(config(block));
      host.scanError = PlatformException(code: 'broken');
      final failed = await guard.scan();
      expect(failed.single.reasons, ['platform_error']);
      expect(guard.blockingThreats.value.single.threat, Threat.hooks);

      host.scanError = null;
      host.states[Threat.hooks] = CheckState.unknown;
      host.reasons[Threat.hooks] = ['memory_map_unreadable'];
      await guard.scan();
      expect(guard.blockingThreats.value.single.threat, Threat.hooks);

      await guard.start(config({Threat.adbEnabled: ThreatAction.blockScreen}));
      guard.debugHandleNativeResult(
        CheckResultMessage(threat: Threat.adbEnabled, state: CheckState.detected, reasons: ['usb_debugging']),
      );
      expect(guard.blockingThreats.value.single.threat, Threat.adbEnabled);
      host.states[Threat.adbEnabled] = CheckState.unknown;
      host.reasons[Threat.adbEnabled] = ['usb_debugging_unreadable', 'wireless_debugging_unreadable'];
      await guard.scan();
      expect(guard.blockingThreats.value, isEmpty);
    });

    test('an error in the native check keeps the block', () async {
      host.states[Threat.hooks] = CheckState.detected;
      await guard.start(config(block));
      host.states[Threat.hooks] = CheckState.unknown;
      host.reasons[Threat.hooks] = ['error:SecurityException'];
      await guard.scan();
      expect(guard.blockingThreats.value.single.threat, Threat.hooks);
    });

    test('a block for an unknown result ends when the new configuration permits it', () async {
      host.scanError = PlatformException(code: 'broken');
      await guard.start(config(block, unknownIsThreat: {Threat.hooks}));
      expect(guard.blockingThreats.value.single.state, CheckState.unknown);
      await guard.start(config(block));
      expect(guard.blockingThreats.value, isEmpty);
    });

    test('a block ends when the new configuration makes its reason weak, also with no answer', () async {
      host.states[Threat.hooks] = CheckState.detected;
      host.reasons[Threat.hooks] = ['frida_thread'];
      await guard.start(config(block));
      expect(guard.blockingThreats.value, hasLength(1));
      host.scanError = PlatformException(code: 'broken');
      await guard.start(
        const RuntimeGuardConfig(
          checks: block,
          enforce: true,
          reasonStrengths: {'frida_thread': ReasonStrength.weak},
        ),
      );
      expect(guard.blockingThreats.value, isEmpty);
    });

    test('a start with a wrong configuration changes nothing', () async {
      host.states[Threat.hooks] = CheckState.detected;
      await guard.start(config(block));
      await expectLater(
        guard.start(const RuntimeGuardConfig(checks: block, enforce: true, timeTolerance: Duration.zero)),
        throwsAssertionError,
      );
      expect(guard.isStarted, isTrue);
      expect(guard.blockingThreats.value, hasLength(1));
      await guard.stop();
      expect(guard.blockingThreats.value, isEmpty);
    });

    test('a check that gives no answer never starts a block', () async {
      host.scanError = PlatformException(code: 'broken');
      await guard.start(config(block));
      expect(guard.blockingThreats.value, isEmpty);
    });
  });

  group('unknown state', () {
    test('unknown is not a threat by default', () async {
      host.states[Threat.debug] = CheckState.unknown;

      final results = await guard.start(config({Threat.debug: ThreatAction.blockScreen}));

      expect(results.single.state, CheckState.unknown);
      expect(results.single.isThreat, isFalse);
      expect(guard.blockingThreats.value, isEmpty);
    });

    test('unknown is a threat for the checks that the app lists', () async {
      host.states[Threat.debug] = CheckState.unknown;

      final results = await guard.start(
        config({Threat.debug: ThreatAction.blockScreen}, unknownIsThreat: {Threat.debug}),
      );

      expect(results.single.isThreat, isTrue);
      expect(guard.blockingThreats.value, hasLength(1));
    });

    test('notSupported is never a threat', () async {
      host.states[Threat.bootloader] = CheckState.notSupported;

      final results = await guard.start(
        config({Threat.bootloader: ThreatAction.close}, unknownIsThreat: {Threat.bootloader}),
      );

      expect(results.single.isThreat, isFalse);
      expect(host.closeCalls, 0);
    });
  });

  group('restart and failure', () {
    test('a restart during a scan still scans with the new configuration', () async {
      host.scanDelay = const Duration(milliseconds: 50);
      host.states[Threat.hooks] = CheckState.detected;

      final first = guard.start(config({Threat.debug: ThreatAction.report}));
      final second = guard.start(config({Threat.hooks: ThreatAction.blockScreen}));

      expect(await first, isEmpty);
      expect((await second).single.threat, Threat.hooks);
      expect(guard.blockingThreats.value.single.threat, Threat.hooks);
    });

    test('stop during start leaves no timer and no listener', () async {
      final started = guard.start(
        RuntimeGuardConfig(
          checks: const {Threat.debug: ThreatAction.report},
          enforce: true,
          rescanInterval: const Duration(milliseconds: 10),
        ),
      );
      final stopped = guard.stop();
      await Future.wait([started, stopped]);
      final scansAfterStop = host.scans.length;

      await Future<void>.delayed(const Duration(milliseconds: 60));

      expect(guard.isStarted, isFalse);
      expect(host.scans.length, scansAfterStop);
    });

    test('a platform error gives unknown results and does not throw', () async {
      host.scanError = Exception('channel failure');

      final results = await guard.start(config({Threat.debug: ThreatAction.close}));

      expect(results.single.state, CheckState.unknown);
      expect(results.single.reasons, ['platform_error']);
      expect(host.closeCalls, 0);
    });

    test('a scan that takes too long gives unknown results', () async {
      host.scanDelay = const Duration(milliseconds: 200);

      final results = await guard.start(
        const RuntimeGuardConfig(
          checks: {Threat.debug: ThreatAction.report},
          enforce: true,
          scanTimeout: Duration(milliseconds: 20),
        ),
      );

      expect(results.single.state, CheckState.unknown);
      expect(results.single.reasons, ['scan_timeout']);
    });

    test('a slow check loses only its own result', () async {
      host.scanDelay = const Duration(milliseconds: 200);
      host.slowThreats.add(Threat.debug);
      host.states[Threat.locationSpoofing] = CheckState.detected;

      final results = await guard.start(
        const RuntimeGuardConfig(
          checks: {Threat.debug: ThreatAction.report, Threat.locationSpoofing: ThreatAction.report},
          enforce: false,
          scanTimeout: Duration(milliseconds: 20),
        ),
      );
      final states = {for (final result in results) result.threat: result.state};

      expect(states[Threat.debug], CheckState.unknown);
      expect(states[Threat.locationSpoofing], CheckState.detected);
    });

    test('a failed protection call returns false', () async {
      host.protectionError = Exception('no activity');

      expect(await guard.setScreenCaptureBlocked(true), isFalse);
    });

    test('a sensitive copy sends the text and its time limit', () async {
      expect(await guard.copySensitive('1234'), isTrue);
      expect(host.sensitiveCopy, ('1234', 120000));

      await guard.copySensitive('5678', expiry: const Duration(milliseconds: 1500));
      expect(host.sensitiveCopy, ('5678', 1500));
    });

    test('a failed sensitive copy returns false', () async {
      host.protectionError = Exception('no clipboard');

      expect(await guard.copySensitive('1234'), isFalse);
    });

    test('a sensitive copy with no time is an error that does not have the text', () {
      expect(
        () => guard.copySensitive('1234', expiry: Duration.zero),
        throwsA(isA<ArgumentError>().having((e) => '$e', 'text', isNot(contains('1234')))),
      );
      expect(host.sensitiveCopy, isNull);
    });
  });

  group('results of a scan', () {
    CheckResultMessage location(CheckState state) =>
        CheckResultMessage(threat: Threat.locationSpoofing, state: state, reasons: []);

    test('each result acts when it arrives, and scan() keeps the order of the checks', () async {
      // Longer than pumpEventQueue, which is slow in a browser.
      host.scanDelay = const Duration(milliseconds: 500);
      host.slowThreats.add(Threat.debug);
      host.states[Threat.debug] = CheckState.detected;
      host.states[Threat.hooks] = CheckState.detected;

      final started = guard.start(config({
        Threat.debug: ThreatAction.blockScreen,
        Threat.hooks: ThreatAction.blockScreen,
      }));
      await pumpEventQueue();

      expect(guard.blockingThreats.value.single.threat, Threat.hooks);
      expect(guard.latestResults.keys, [Threat.hooks]);
      expect((await started).map((r) => r.threat), [Threat.debug, Threat.hooks]);
      expect(guard.blockingThreats.value.map((r) => r.threat), [Threat.debug, Threat.hooks]);
    });

    test('a scan result does not replace a live result that came after the start of the scan', () async {
      await guard.start(config({Threat.locationSpoofing: ThreatAction.blockScreen}));
      host.scanDelay = const Duration(milliseconds: 20);

      final scan = guard.scan();
      guard.debugHandleNativeResult(location(CheckState.detected));

      expect((await scan).single.state, CheckState.detected);
      expect(guard.latestResults[Threat.locationSpoofing]?.state, CheckState.detected);
      expect(guard.blockingThreats.value, hasLength(1));

      // The next scan starts after the live result, so its result counts.
      expect((await guard.scan()).single.state, CheckState.clean);
      expect(guard.blockingThreats.value, isEmpty);
    });

    test('a live result unknown does not replace the result of a scan that runs', () async {
      await guard.start(config({Threat.locationSpoofing: ThreatAction.blockScreen}));
      host.scanDelay = const Duration(milliseconds: 20);
      host.states[Threat.locationSpoofing] = CheckState.detected;

      final scan = guard.scan();
      // Android sends it when the guard starts before the app has an activity.
      guard.debugHandleNativeResult(location(CheckState.unknown));

      expect((await scan).single.state, CheckState.detected);
      expect(guard.blockingThreats.value, hasLength(1));
    });

    test('stop during a scan drops the results that come later', () async {
      // Longer than pumpEventQueue, which is slow in a browser.
      host.scanDelay = const Duration(milliseconds: 500);
      host.slowThreats.add(Threat.hooks);
      host.states[Threat.hooks] = CheckState.detected;

      final started = guard.start(config({
        Threat.debug: ThreatAction.report,
        Threat.hooks: ThreatAction.close,
      }));
      await pumpEventQueue();
      expect(guard.latestResults.keys, [Threat.debug]);
      await guard.stop();

      expect(await started, isEmpty);
      expect(guard.latestResults, isEmpty);
      expect(host.closeCalls, 0);
    });

    test('a new start with the same configuration drops the results of the old scan', () async {
      final same = config({Threat.debug: ThreatAction.blockScreen});
      await guard.start(same);
      host.scanDelay = const Duration(milliseconds: 20);
      host.states[Threat.debug] = CheckState.detected;
      final published = <ThreatResult>[];
      final subscription = guard.results.listen(published.add);

      final oldScan = guard.scan();
      final restarted = guard.start(same);

      expect(await oldScan, isEmpty);
      expect(await restarted, hasLength(1));
      await pumpEventQueue();
      expect(published, hasLength(1));
      await subscription.cancel();
    });
  });

  testWidgets('the rescan timer does not scan while the app is hidden or paused', (tester) async {
    // A guard of its own: tearDown cannot stop a guard that the fake clock of this test holds.
    final guard = RuntimeGuard.withHost(host);
    await guard.start(const RuntimeGuardConfig(
      checks: {Threat.debug: ThreatAction.report},
      enforce: true,
      rescanInterval: Duration(seconds: 10),
    ));
    host.scans.clear();

    for (final state in [AppLifecycleState.hidden, AppLifecycleState.paused]) {
      tester.binding.handleAppLifecycleStateChanged(state);
      await tester.pump(const Duration(seconds: 25));
      expect(host.scans, isEmpty, reason: state.name);
    }

    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    expect(host.scans, hasLength(1), reason: 'rescanOnResume');
    await tester.pump(const Duration(seconds: 10));
    expect(host.scans, hasLength(2));
    await guard.stop();
  });

  group('scan again', () {
    const both = RuntimeGuardConfig(
      checks: {Threat.systemVPN: ThreatAction.blockScreen, Threat.bootloader: ThreatAction.report},
      enforce: true,
    );

    testWidgets('a return to the app reads an ended check at once, and an open one again after it ended', (tester) async {
      final guard = RuntimeGuard.withHost(host);
      host
        ..states[Threat.systemVPN] = CheckState.detected
        ..slowThreats.add(Threat.bootloader)
        ..scanDelay = const Duration(seconds: 5);
      final first = guard.start(both);
      await tester.pump();
      expect(guard.blockingThreats.value.single.threat, Threat.systemVPN);

      host.states[Threat.systemVPN] = CheckState.clean;
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pump();
      expect(guard.blockingThreats.value, isEmpty);
      expect(host.scannedThreats, [Threat.systemVPN, Threat.bootloader, Threat.systemVPN]);

      host.states[Threat.bootloader] = CheckState.detected;
      // A second return waits for the same new run.
      unawaited(guard.scanAgain());
      await tester.pump();
      expect(host.scannedThreats.where((t) => t == Threat.bootloader), hasLength(1));

      await tester.pump(const Duration(seconds: 5));
      expect((await first).map((r) => r.threat), both.checks.keys);
      expect(host.scannedThreats.where((t) => t == Threat.bootloader), hasLength(2));
      host.scans.clear();
      await tester.pump(const Duration(seconds: 5));
      expect(host.scans, isEmpty);

      host.scanDelay = Duration.zero;
      expect(await guard.scan(), hasLength(2));
      expect(host.scans, hasLength(2), reason: 'nothing is open, so each check runs');
      await guard.stop();
    });

    testWidgets('a check that waits for an open one does not run after stop', (tester) async {
      final guard = RuntimeGuard.withHost(host);
      host.scanDelay = const Duration(seconds: 5);
      unawaited(guard.start(both));
      await tester.pump();
      final again = guard.scanAgain();
      await tester.pump();
      await guard.stop();
      await tester.pump(const Duration(seconds: 10));

      expect(await again, isEmpty);
      expect(host.scans, hasLength(2));
    });

    test('a reset of the device binding makes the next scan read it again', () async {
      host
        ..scanDelay = const Duration(milliseconds: 20)
        ..states[Threat.deviceBinding] = CheckState.detected;
      unawaited(guard.start(config({Threat.deviceBinding: ThreatAction.blockScreen, Threat.debug: ThreatAction.report})));
      await Future<void>.delayed(const Duration(milliseconds: 5));
      await guard.resetDeviceBinding();
      final scan = guard.scan();
      host.states[Threat.deviceBinding] = CheckState.clean;
      await scan;

      expect(host.scannedThreats, [Threat.deviceBinding, Threat.debug, Threat.deviceBinding]);
      expect(guard.blockingThreats.value, isEmpty);
    });

    testWidgets('a lost focus alone does not scan, only when the app is blocked or after some time', (tester) async {
      void loseFocus() {
        tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
        tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      }

      final guard = RuntimeGuard.withHost(host);
      await guard.start(both);
      host.scans.clear();
      loseFocus();
      expect(host.scans, isEmpty);

      host.states[Threat.systemVPN] = CheckState.detected;
      await guard.scan();
      host
        ..scans.clear()
        ..states.clear();
      loseFocus();
      await tester.pump();
      expect(host.scans, hasLength(2));
      expect(guard.blockingThreats.value, isEmpty);
      await guard.stop();

      final later = RuntimeGuard.withHost(host, focusScanInterval: Duration.zero);
      await later.start(both);
      host.scans.clear();
      loseFocus();
      expect(host.scans, hasLength(2));
      await tester.pump();
      await later.stop();
    });
  });

  group('a new configuration while beforeClose runs', () {
    late Completer<void> hook;

    Future<void> startClosing() async {
      hook = Completer();
      host.states[Threat.hooks] = CheckState.detected;
      await guard.start(RuntimeGuardConfig(
        checks: const {Threat.hooks: ThreatAction.close},
        enforce: true,
        beforeClose: (_) => hook.future,
      ));
    }

    Future<void> endHook() async {
      hook.complete();
      await pumpEventQueue();
    }

    test('stop cancels the close', () async {
      await startClosing();
      await guard.stop();
      await endHook();
      expect(host.closeCalls, 0);
    });

    test('a configuration that only reports cancels the close', () async {
      await startClosing();
      await guard.start(config({Threat.hooks: ThreatAction.close}, enforce: false));
      await endHook();
      expect(host.closeCalls, 0);
    });

    test('a configuration that also closes still closes the app', () async {
      await startClosing();
      await guard.start(config({Threat.hooks: ThreatAction.close}));
      await endHook();
      expect(host.closeCalls, 1);
    });
  });

  test('a live result that comes after stop does not go to the next start', () async {
    await guard.start(config({Threat.timeSpoofing: ThreatAction.close}));
    await guard.stop();
    final late = CheckResultMessage(threat: Threat.timeSpoofing, state: CheckState.detected, reasons: ['clock_skew']);
    unawaited(TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger.handlePlatformMessage(
      'dev.flutter.pigeon.runtime_guard.RuntimeGuardFlutterApi.onResult',
      RuntimeGuardFlutterApi.pigeonChannelCodec.encodeMessage([late]),
      (_) {},
    ));
    await pumpEventQueue();
    await guard.start(config({Threat.timeSpoofing: ThreatAction.close}));
    await pumpEventQueue();

    expect(guard.latestResults[Threat.timeSpoofing]?.state, CheckState.clean);
    expect(host.closeCalls, 0);
    // The codec of the native channel has 64-bit numbers, which JavaScript cannot write. The web has no such channel.
  }, skip: kIsWeb);

  test('each list of the configuration goes to its own field, the lists of unsafe apps only to the malware check', () async {
    final hashes = [for (final c in ['a', 'b', 'c', 'd']) c * 64];
    final full = RuntimeGuardConfig(
      checks: const {Threat.malware: ThreatAction.report},
      enforce: false,
      timeTolerance: const Duration(seconds: 77),
      android: AndroidGuardConfig(
        signingCertificateHashes: [hashes[0]],
        packageNames: const ['own.name'],
        allowedInstallers: const ['allowed.installer'],
        blockedPackageNames: const ['blocked.name'],
        watchedPackageNames: const ['watched.name'],
        blockedSigningCertificateHashes: [hashes[1]],
        riskyPermissionSets: const [
          ['PERMISSION'],
        ],
        trustedAppSources: const ['trusted.source'],
        acceptedApps: [AcceptedApp('accepted.name', certificateHash: hashes[2])],
        trustedBootKeys: [hashes[3]],
      ),
      ios: const IosGuardConfig(
        bundleIds: ['own.bundle'],
        teamIds: ['TEAMTEAM12'],
        allowedMarketplaces: ['market.place'],
        accessoryLocationIsThreat: true,
      ),
    );
    await guard.start(full);
    final malware = host.lastConfig!;
    await guard.checkOnce(Threat.appIntegrity, full);
    final other = host.lastConfig!;

    expect(malware.androidBlockedPackageNames, ['blocked.name']);
    expect(malware.androidWatchedPackageNames, ['watched.name']);
    expect(malware.androidBlockedSigningCertificateHashes, [hashes[1]]);
    expect(malware.androidRiskyPermissionSets, [
      ['PERMISSION'],
    ]);
    expect(malware.androidTrustedAppSources, ['trusted.source']);
    expect(other.androidBlockedPackageNames, isEmpty);
    expect(other.androidWatchedPackageNames, isEmpty);
    expect(other.androidBlockedSigningCertificateHashes, isEmpty);
    expect(other.androidRiskyPermissionSets, isEmpty);
    expect(other.androidTrustedAppSources, isEmpty);
    for (final message in [malware, other]) {
      expect(message.androidSigningCertificateHashes, [hashes[0]]);
      expect(message.androidPackageNames, ['own.name']);
      expect(message.androidAllowedInstallers, ['allowed.installer']);
      expect(message.androidAcceptedApps.single.packageName, 'accepted.name');
      expect(message.androidAcceptedApps.single.certificateHash, hashes[2]);
      expect(message.androidTrustedBootKeys, [hashes[3]]);
      expect(message.iosBundleIds, ['own.bundle']);
      expect(message.iosTeamIds, ['TEAMTEAM12']);
      expect(message.iosAllowedMarketplaces, ['market.place']);
      expect(message.iosAccessoryLocationIsThreat, isTrue);
      expect(message.timeToleranceSeconds, 77);
    }
  });

  group('time check in the background', () {
    // The steps that Flutter makes from one change of the system.
    const toBackground = [AppLifecycleState.inactive, AppLifecycleState.hidden, AppLifecycleState.paused];
    const toForeground = [AppLifecycleState.hidden, AppLifecycleState.inactive, AppLifecycleState.resumed];

    void go(WidgetTester tester, List<AppLifecycleState> states) =>
        states.forEach(tester.binding.handleAppLifecycleStateChanged);

    RuntimeGuardConfig both() => const RuntimeGuardConfig(
          checks: {Threat.debug: ThreatAction.report, Threat.timeSpoofing: ThreatAction.blockScreen},
          enforce: true,
          unknownIsThreat: {Threat.timeSpoofing},
          rescanOnResume: false,
          scanTimeout: Duration(seconds: 1),
        );

    testWidgets('runs one time, alone, and an equal result is not published again', (tester) async {
      final guard = RuntimeGuard.withHost(host);
      await guard.start(both());
      host.scans.clear();
      final published = <ThreatResult>[];
      final subscription = guard.results.listen(published.add);

      go(tester, toBackground);
      await tester.pump();
      go(tester, toForeground);
      await tester.pump();
      expect(host.scannedThreats, [Threat.timeSpoofing]);
      expect(published, isEmpty);

      host.states[Threat.timeSpoofing] = CheckState.detected;
      go(tester, toBackground);
      await tester.pump();
      expect(published.single.state, CheckState.detected);
      go(tester, toForeground);
      unawaited(subscription.cancel());
      await guard.stop();
    });

    testWidgets('does not run when the check is not selected or the guard is stopped', (tester) async {
      final guard = RuntimeGuard.withHost(host);
      await guard.start(config({Threat.debug: ThreatAction.report}));
      host.scans.clear();
      go(tester, toBackground);
      await guard.stop();
      await guard.start(both());
      await guard.stop();
      host.scans.clear();
      go(tester, toForeground);
      go(tester, toBackground);
      await tester.pump();

      expect(host.scans, isEmpty);
      go(tester, toForeground);
    });

    testWidgets('a stop of the app by the system during the check is not a timeout', (tester) async {
      final guard = RuntimeGuard.withHost(host);
      await guard.start(both());
      host.scanDelay = const Duration(minutes: 1);

      go(tester, toBackground);
      await tester.pump(const Duration(seconds: 30));
      expect(guard.latestResults[Threat.timeSpoofing]?.state, CheckState.clean);
      expect(guard.blockingThreats.value, isEmpty);

      await tester.pump(const Duration(seconds: 30));
      go(tester, toForeground);
      await guard.stop();
    });
  });

  test('a test build is not obfuscated, so the obfuscation check detects it', () async {
    final results = await guard.start(config({Threat.obfuscationIssues: ThreatAction.report}));

    expect(results.single.state, CheckState.detected);
    expect(results.single.reasons, contains('dart_not_obfuscated'));
  }, skip: kIsWeb);

  test('results stream carries each result', () async {
    host.states[Threat.debug] = CheckState.detected;
    final received = <ThreatResult>[];
    final subscription = guard.results.listen(received.add);

    await guard.start(config({Threat.debug: ThreatAction.report}));
    await Future<void>.delayed(Duration.zero);
    await subscription.cancel();

    expect(received.single.threat, Threat.debug);
    expect(received.single.reasons, ['test_signal']);
  });

  test('the trusted time goes to the platform in milliseconds', () async {
    await guard.setTrustedTime(DateTime.fromMillisecondsSinceEpoch(1234567));

    expect(host.trustedTime, 1234567);
  });

  group('updateTrustedTime on Android and iOS', () {
    final answer = DateTime.fromMillisecondsSinceEpoch(1234567);

    test('gives a fresh answer to the platform and runs the time check', () async {
      await guard.start(config({Threat.timeSpoofing: ThreatAction.report}));
      host.scans.clear();

      expect(await guard.updateTrustedTime(() async => answer), isTrue);
      await pumpEventQueue();

      expect(host.trustedTime, 1234567);
      expect(host.scannedThreats, [Threat.timeSpoofing]);
    });

    test('refuses an answer when the device clock moved too far, in both directions', () async {
      for (final change in const [Duration(milliseconds: 10001), Duration(hours: -1)]) {
        var now = DateTime(2027);
        final guard = RuntimeGuard.withHost(host, now: () => now);
        final isAccepted = await guard.updateTrustedTime(() async {
          now = now.add(change);
          return answer;
        });
        expect(isAccepted, isFalse);
      }
      expect(host.trustedTime, isNull);
    });

    test('a stop of the app in the last step gives false, and the check does not run with the old answer', () async {
      var now = DateTime(2027);
      final host = _SlowClockHost(() => now = now.add(const Duration(hours: 1)));
      final guard = RuntimeGuard.withHost(host, now: () => now);
      addTearDown(guard.stop);
      await guard.start(config({Threat.timeSpoofing: ThreatAction.blockScreen}));
      host.scans.clear();

      expect(await guard.updateTrustedTime(() async => answer), isFalse);
      await pumpEventQueue();

      expect(host.trustedTime, 1234567);
      expect(host.scans, isEmpty);
    });

    test('an error of the request goes to the app', () async {
      await expectLater(guard.updateTrustedTime(() async => throw StateError('offline')), throwsStateError);
      expect(host.trustedTime, isNull);
    });

    test('trustedNow is empty', () async {
      await guard.updateTrustedTime(() async => answer);
      final range = await guard.trustedNow();
      expect((range.earliest, range.latest, range.isProved), (null, null, false));
    });
  });

  group('time check after setTrustedTime', () {
    test('runs at once when the check is selected and the guard is started', () async {
      await guard.start(config({Threat.timeSpoofing: ThreatAction.blockScreen, Threat.debug: ThreatAction.report}));
      host.scans.clear();
      host.states[Threat.timeSpoofing] = CheckState.detected;

      await guard.setTrustedTime(DateTime.now());
      await pumpEventQueue();

      expect(host.scannedThreats, [Threat.timeSpoofing]);
      expect(guard.blockingThreats.value.single.threat, Threat.timeSpoofing);
    });

    test('an equal result is not published again, so a report to the server makes no loop', () async {
      host.states[Threat.timeSpoofing] = CheckState.detected;
      await guard.start(config({Threat.timeSpoofing: ThreatAction.report}));
      await pumpEventQueue();
      var reports = 0;
      // The app sends each threat to its server, and each response has the server time.
      final subscription = guard.results.listen((_) {
        if (++reports < 5) unawaited(guard.setTrustedTime(DateTime.now()));
      });

      await guard.setTrustedTime(DateTime.now());
      await pumpEventQueue();
      expect(reports, 0);

      host.states[Threat.timeSpoofing] = CheckState.clean;
      await guard.setTrustedTime(DateTime.now());
      await pumpEventQueue();
      expect(reports, 1);
      await subscription.cancel();
    });

    test('does not run when the check is not selected or the guard is not started', () async {
      await guard.setTrustedTime(DateTime.now());
      await guard.start(config({Threat.debug: ThreatAction.report}));
      host.scans.clear();

      await guard.setTrustedTime(DateTime.now());
      await pumpEventQueue();

      expect(host.scans, isEmpty);
    });

    test('a failed check gives unknown, and the call does not fail', () async {
      await guard.start(config({Threat.timeSpoofing: ThreatAction.report}));
      host.scanError = Exception('channel failure');

      await guard.setTrustedTime(DateTime.now());
      await pumpEventQueue();

      expect(guard.latestResults[Threat.timeSpoofing]?.state, CheckState.unknown);
    });
  });

  test('a time tolerance below one second is an error in debug, and one second in release', () async {
    const tooSmall = RuntimeGuardConfig(
      checks: {Threat.timeSpoofing: ThreatAction.report},
      enforce: true,
      timeTolerance: Duration(milliseconds: 500),
    );

    await expectLater(guard.start(tooSmall), throwsAssertionError);
    expect(guard.isStarted, isFalse);

    // checkOnce has no assert, so it shows the value of a release build.
    await guard.checkOnce(Threat.timeSpoofing, tooSmall);
    expect(host.lastConfig?.timeToleranceSeconds, 1);
  });

  test('a device binding reset goes to the platform', () async {
    await guard.resetDeviceBinding();

    expect(host.bindingResets, 1);
  });

  test('a scan after a device binding reset does not join the scan that read the old record', () async {
    host
      ..states[Threat.deviceBinding] = CheckState.detected
      ..slowThreats.add(Threat.hooks)
      ..scanDelay = const Duration(milliseconds: 50);
    await guard.start(config({Threat.deviceBinding: ThreatAction.blockScreen, Threat.hooks: ThreatAction.report}));
    final before = guard.scan();
    await pumpEventQueue();
    await guard.resetDeviceBinding();
    host.states[Threat.deviceBinding] = CheckState.clean;

    final results = await guard.scan();
    expect({for (final result in results) result.threat: result.state}[Threat.deviceBinding], CheckState.clean);
    expect(guard.blockingThreats.value, isEmpty);
    await before;
    expect(guard.blockingThreats.value, isEmpty);
  });

  group('install source', () {
    test('the answer of the platform goes to the app, also before start', () async {
      host.installSourceAnswer = InstallSourceMessage(
        kind: InstallSourceKind.otherStore,
        installer: 'com.example.store',
        signals: ['package_source:store'],
      );

      final source = await guard.installSource();

      expect(guard.isStarted, isFalse);
      expect(source.kind, InstallSourceKind.otherStore);
      expect(source.installer, 'com.example.store');
      expect(source.signals, ['package_source:store']);
      expect(source.isIosAppOnMac, isFalse);
    });

    test('an iphone app on a mac is visible to the app', () async {
      host.installSourceAnswer = InstallSourceMessage(
        kind: InstallSourceKind.testFlight,
        signals: ['ios_app_on_mac', 'receipt_name'],
      );

      expect((await guard.installSource()).isIosAppOnMac, isTrue);
    });

    test('a platform error gives unknown and does not throw', () async {
      host.installSourceError = Exception('no platform side');

      final source = await guard.installSource();

      expect(source.kind, InstallSourceKind.unknown);
      expect(source.signals, ['platform_error']);
    });
  });

  group('server report', () {
    const challenge = 'q83vEjRWeJCrze8SNFZ4kA==';

    Future<Map<String, Object?>> report() async =>
        jsonDecode(await guard.serverReport(challenge)) as Map<String, Object?>;

    test('has the challenge, the time and each check, with no name of another app', () async {
      host.states[Threat.malware] = CheckState.detected;
      host.reasons[Threat.malware] = ['blocked_app:com.example.one', 'blocked_app:com.example.two'];
      host.states[Threat.hooks] = CheckState.unknown;
      host.reasons[Threat.hooks] = ['native_side_missing'];
      host.states[Threat.simulator] = CheckState.notSupported;
      host.reasons[Threat.simulator] = ['platform_not_supported'];
      await guard.start(config({
        Threat.malware: ThreatAction.report,
        Threat.hooks: ThreatAction.report,
        Threat.simulator: ThreatAction.report,
        Threat.debug: ThreatAction.report,
      }));

      final before = DateTime.now();
      final json = await report();

      final time = DateTime.parse(json.remove('time')! as String);
      expect(time.isUtc, isTrue);
      expect(time.difference(before).abs(), lessThan(const Duration(seconds: 10)));
      expect(json, {
        'format': 1,
        'challenge': challenge,
        'platform': kIsWeb ? 'web' : 'android',
        'results': [
          {'threat': 'malware', 'state': 'detected', 'isThreat': true, 'reasons': ['blocked_app']},
          {'threat': 'hooks', 'state': 'unknown', 'isThreat': false, 'reasons': ['native_side_missing']},
          {'threat': 'simulator', 'state': 'notSupported', 'isThreat': false, 'reasons': ['platform_not_supported']},
          {'threat': 'debug', 'state': 'clean', 'isThreat': false, 'reasons': <Object?>[]},
        ],
      });
    });

    test('has the system that the app runs on', () async {
      addTearDown(() => debugDefaultTargetPlatformOverride = null);
      await guard.start(config({Threat.hooks: ThreatAction.report}));
      for (final platform in [TargetPlatform.iOS, TargetPlatform.windows, TargetPlatform.macOS, TargetPlatform.linux]) {
        debugDefaultTargetPlatformOverride = platform;
        expect((await report())['platform'], kIsWeb ? 'web' : platform.name.toLowerCase());
      }
    });

    test('a check that is too slow stays in the text as unknown', () async {
      host.scanDelay = const Duration(milliseconds: 200);
      host.slowThreats.add(Threat.debug);
      await guard.start(const RuntimeGuardConfig(
        checks: {Threat.debug: ThreatAction.report, Threat.hooks: ThreatAction.report},
        enforce: false,
        scanTimeout: Duration(milliseconds: 20),
      ));

      expect((await report())['results'], [
        {'threat': 'debug', 'state': 'unknown', 'isThreat': false, 'reasons': ['scan_timeout']},
        {'threat': 'hooks', 'state': 'clean', 'isThreat': false, 'reasons': <Object?>[]},
      ]);
    });

    test('a scan that already runs does not answer for it', () async {
      await guard.start(config({Threat.hooks: ThreatAction.report}));
      host.scans.clear();
      host.scanDelay = const Duration(milliseconds: 50);

      final running = guard.scan();
      final reports = [report(), report()];
      expect((await running).single.state, CheckState.clean);
      host.states[Threat.hooks] = CheckState.detected;

      for (final json in await Future.wait(reports)) {
        expect(json['results'], [containsPair('state', 'detected')]);
      }
      expect(host.scans, hasLength(3), reason: 'each report has a scan of its own');
    });

    test('is an error before start and after stop', () async {
      await expectLater(guard.serverReport(challenge), throwsStateError);
      await guard.start(config({Threat.hooks: ThreatAction.report}));
      await guard.stop();
      await expectLater(guard.serverReport(challenge), throwsStateError);
    });

    test('is an error when the guard stops or starts again before the report is ready', () async {
      final same = config({Threat.hooks: ThreatAction.report});
      await guard.start(same);
      host.scanDelay = const Duration(milliseconds: 20);

      final restarted = expectLater(guard.serverReport(challenge), throwsStateError);
      await guard.start(same);
      await restarted;

      final running = guard.scan();
      final stopped = expectLater(guard.serverReport(challenge), throwsStateError);
      await guard.stop();
      await running;
      await stopped;
    });

    test('a challenge with a wrong size or a wrong character is an error, and no check runs', () async {
      await guard.start(config({Threat.hooks: ThreatAction.report}));
      host.scans.clear();

      for (final wrong in ['', 'a' * 15, 'a' * 257, '${'a' * 16}\n', '${'a' * 16}"', '${'a' * 16} ', '${'a' * 16}\u00e9']) {
        await expectLater(guard.serverReport(wrong), throwsArgumentError, reason: wrong);
      }
      expect(host.scans, isEmpty);

      for (final right in ['a' * 16, 'a' * 256, 'AZaz09-_.+/=AZaz']) {
        expect(await guard.serverReport(right), contains('"challenge":"$right"'));
      }
    });
  });

  test('toJson gives the values of a result', () async {
    host.states[Threat.hooks] = CheckState.detected;
    final results = await guard.start(config({Threat.hooks: ThreatAction.report}));

    expect(results.single.toJson(), {
      'threat': 'hooks',
      'state': 'detected',
      'reasons': ['test_signal'],
      'isThreat': true,
      'action': 'report',
    });
  });

  group('platform side', () {
    test('a missing native side has its own reason and does not block', () async {
      guard = RuntimeGuard.withHost(rawHost(null));

      final results = await guard.start(config({
        Threat.debug: ThreatAction.close,
        Threat.screenshot: ThreatAction.blockScreen,
      }));

      expect(results.single.state, CheckState.unknown);
      expect(results.single.reasons, ['native_side_missing']);
      expect(guard.latestResults[Threat.screenshot]?.reasons, ['native_side_missing']);
      expect(guard.blockingThreats.value, isEmpty);
      expect((await guard.installSource()).toJson(), {
        'kind': 'unknown',
        'installer': null,
        'signals': ['native_side_missing'],
      });
      expect((await guard.deviceId()).toJson(), {
        'kind': 'unknown',
        'value': null,
        'signals': ['native_side_missing'],
      });
    });

    test('another error code is a platform error', () async {
      final error = PlatformException(code: 'other');
      host
        ..scanError = error
        ..installSourceError = error
        ..deviceIdError = error;

      final results = await guard.start(config({Threat.debug: ThreatAction.report}));

      expect(results.single.reasons, ['platform_error']);
      expect((await guard.installSource()).signals, ['platform_error']);
      expect((await guard.deviceId()).signals, ['platform_error']);
    });

    for (final (name, answer) in [
      ('no list', 'text'),
      ('a wrong value', <Object?>['text']),
      ('a list with a wrong item', <Object?>[<Object?>[1]]),
      // A list with the value 99 of the enum Threat.
      ('an enum value that is not known', ByteData.sublistView(Uint8List.fromList([12, 1, 129, 3, 99, 0, 0, 0]))),
    ]) {
      test('an answer that cannot be read is a platform error: $name', () async {
        guard = RuntimeGuard.withHost(rawHost(answer));

        final results = await guard.start(config({Threat.debug: ThreatAction.close}));

        expect(results.single.state, CheckState.unknown);
        expect(results.single.reasons, ['platform_error']);
        expect(guard.blockingThreats.value, isEmpty);
        expect((await guard.installSource()).signals, ['platform_error']);
        expect((await guard.deviceId()).signals, ['platform_error']);
        expect(await guard.installedApp('com.example.app'), isNull);
        expect(await guard.appSigners(), isEmpty);
        expect(await guard.setScreenCaptureBlocked(true), isFalse);
        await guard.stop();
      });
    }

    test('a start of the live listeners with an answer that cannot be read is a platform error', () async {
      guard = RuntimeGuard.withHost(rawHost('text'));

      await guard.start(config({Threat.screenshot: ThreatAction.blockScreen}));

      expect(guard.latestResults[Threat.screenshot]?.state, CheckState.unknown);
      expect(guard.latestResults[Threat.screenshot]?.reasons, ['platform_error']);
      expect(guard.blockingThreats.value, isEmpty);
    });

    test('a close call with an answer that cannot be read does not throw', () async {
      guard = RuntimeGuard.withHost(rawHost('text'));
      await guard.start(config({Threat.debug: ThreatAction.close}));

      guard.debugHandleNativeResult(
        CheckResultMessage(threat: Threat.debug, state: CheckState.detected, reasons: ['traced']),
      );
      await pumpEventQueue();

      expect(guard.blockingThreats.value.single.threat, Threat.debug);
    });

    test('a text list with a wrong item is a platform error', () async {
      // As the generated code does it: the error comes when the item is read.
      final wrong = <Object?>[1].cast<String>();
      host
        ..reasons[Threat.debug] = wrong
        ..installSourceAnswer = InstallSourceMessage(kind: InstallSourceKind.unknown, signals: wrong)
        ..deviceIdAnswer = DeviceIdMessage(kind: DeviceIdKind.unknown, signals: wrong);

      final results = await guard.start(config({Threat.debug: ThreatAction.report}));

      expect(results.single.reasons, ['platform_error']);
      expect((await guard.installSource()).signals, ['platform_error']);
      expect((await guard.deviceId()).signals, ['platform_error']);
    });

    test('a call from an isolate with no messenger still throws', () async {
      guard = RuntimeGuard.withHost(rawHost(StateError('no messenger')));

      await expectLater(guard.installSource(), throwsStateError);
      await expectLater(guard.deviceId(), throwsStateError);
      await expectLater(
        guard.checkOnce(Threat.debug, config({Threat.debug: ThreatAction.report})),
        throwsStateError,
      );
    });
    // A browser cannot write the messages of the channel, and the package does not use it there.
  }, skip: kIsWeb);

  group('device id', () {
    test('the identifier of the platform goes to the app, also before start', () async {
      host.deviceIdAnswer = DeviceIdMessage(
        kind: DeviceIdKind.keychain,
        value: 'stored-id',
        signals: ['new_identifier'],
      );

      final id = await guard.deviceId();

      expect(guard.isStarted, isFalse);
      expect(host.deviceIdRequests, [null]);
      expect(id.kind, DeviceIdKind.keychain);
      expect(id.value, 'stored-id');
      expect(id.isNew, isTrue);
      expect(id.canRetry, isFalse);
      expect(id.isIosAppOnMac, isFalse);
    });

    test('the identifier that the app already uses goes to the platform', () async {
      host.deviceIdAnswer = DeviceIdMessage(
        kind: DeviceIdKind.keychain,
        value: 'old-id',
        signals: ['existing_id_stored'],
      );

      final id = await guard.deviceId(existingId: 'old-id');

      expect(host.deviceIdRequests, ['old-id']);
      expect(id.value, 'old-id');
      expect(id.isNew, isFalse);
    });

    test('an identifier that the device cannot read now can be read later', () async {
      host.deviceIdAnswer = DeviceIdMessage(kind: DeviceIdKind.unknown, signals: ['keychain_unavailable']);

      final id = await guard.deviceId();

      expect(id.value, isNull);
      expect(id.canRetry, isTrue);
    });

    test('a platform error gives unknown and does not throw', () async {
      host.deviceIdError = Exception('no platform side');

      final id = await guard.deviceId();

      expect(id.kind, DeviceIdKind.unknown);
      expect(id.value, isNull);
      expect(id.signals, ['platform_error']);
      expect(id.canRetry, isFalse);
    });
  });

  group('reason strength', () {
    CheckResultMessage root(List<String> reasons) => CheckResultMessage(
          threat: Threat.privilegedAccess,
          state: CheckState.detected,
          reasons: reasons,
        );

    Future<void> start({
      Map<String, ReasonStrength> reasonStrengths = const {},
      Set<String> ignoredReasons = const {},
      Set<Threat> strictThreats = const {},
    }) =>
        guard.start(RuntimeGuardConfig(
          checks: const {Threat.privilegedAccess: ThreatAction.blockScreen},
          enforce: true,
          reasonStrengths: reasonStrengths,
          ignoredReasons: ignoredReasons,
          strictThreats: strictThreats,
        ));

    test('only weak reasons: detected, not a threat, no block', () async {
      await start();

      final result = guard.debugHandleNativeResult(root(['url_scheme:sileo', 'test_keys']))!;

      expect(result.state, CheckState.detected);
      expect(result.reasons, ['url_scheme:sileo', 'test_keys']);
      expect(result.isThreat, isFalse);
      expect(guard.blockingThreats.value, isEmpty);
    });

    test('one strong reason is a threat', () async {
      await start();

      final result = guard.debugHandleNativeResult(root(['test_keys', 'su_binary']))!;

      expect(result.isThreat, isTrue);
      expect(guard.blockingThreats.value, hasLength(1));
    });

    test('a strict check counts weak reasons', () async {
      await start(strictThreats: {Threat.privilegedAccess});

      expect(guard.debugHandleNativeResult(root(['test_keys']))!.isThreat, isTrue);
    });

    test('the app can change the strength of a reason, by its key', () async {
      await start(reasonStrengths: {
        'url_scheme': ReasonStrength.strong,
        'path': ReasonStrength.weak,
      });

      expect(guard.debugHandleNativeResult(root(['url_scheme:sileo']))!.isThreat, isTrue);
      expect(guard.debugHandleNativeResult(root(['path:/bin/bash']))!.isThreat, isFalse);
    });

    test('the accessory configuration of doc/location-spoofing.md records and does not block', () async {
      await guard.start(const RuntimeGuardConfig(
        checks: {Threat.locationSpoofing: ThreatAction.blockScreen},
        enforce: true,
        ios: IosGuardConfig(accessoryLocationIsThreat: true),
        reasonStrengths: {'accessory_location': ReasonStrength.weak},
      ));
      ThreatResult judge(List<String> reasons) => guard.debugHandleNativeResult(
          CheckResultMessage(threat: Threat.locationSpoofing, state: CheckState.detected, reasons: reasons))!;

      expect(host.lastConfig?.iosAccessoryLocationIsThreat, isTrue);
      final accessory = judge(['accessory_location']);
      expect(accessory.state, CheckState.detected);
      expect(accessory.reasons, ['accessory_location']);
      expect(accessory.isThreat, isFalse);
      expect(guard.blockingThreats.value, isEmpty);

      expect(judge(['simulated_location', 'accessory_location']).isThreat, isTrue);
      expect(guard.blockingThreats.value, hasLength(1));
    });

    test('an ignored reason is removed, and a result with no other reason is clean', () async {
      await start(ignoredReasons: {'path'});

      final mixed = guard.debugHandleNativeResult(root(['path:/bin/bash', 'sandbox_write']))!;
      expect(mixed.reasons, ['sandbox_write']);
      expect(mixed.isThreat, isTrue);

      final only = guard.debugHandleNativeResult(root(['path:/bin/bash']))!;
      expect(only.state, CheckState.clean);
      expect(only.isThreat, isFalse);
    });

    test('a source that was not read makes the result unknown when each reason is ignored', () async {
      await start(ignoredReasons: {'path'});

      final found = guard.debugHandleNativeResult(root(['sandbox_write', '?mount_tables_unreadable']))!;
      expect(found.state, CheckState.detected);
      expect(found.reasons, ['sandbox_write']);

      final ignored = guard.debugHandleNativeResult(root(['path:/bin/bash', '?mount_tables_unreadable']))!;
      expect(ignored.state, CheckState.unknown);
      expect(ignored.reasons, ['mount_tables_unreadable']);
      expect(ignored.isThreat, isFalse);
    });

    test('a source that was not read does not make a weak reason a threat', () async {
      await start();

      final result = guard.debugHandleNativeResult(root(['test_keys', '?mount_tables_unreadable']))!;

      expect(result.reasons, ['test_keys']);
      expect(result.isThreat, isFalse);
    });

    test('reasonKeys has each key one time, and no name of another app', () async {
      await start();

      final result = guard.debugHandleNativeResult(root(['url_scheme:sileo', 'url_scheme:filza', 'test_keys']))!;

      expect(result.reasonKeys, ['url_scheme', 'test_keys']);
    });

    test('a debug build prints one message for the keys that no check gives', () async {
      final messages = <String?>[];
      final original = debugPrint;
      debugPrint = (message, {wrapWidth}) => messages.add(message);
      addTearDown(() => debugPrint = original);

      await start(
        reasonStrengths: {'path': ReasonStrength.weak, 'verified_boot_orange': ReasonStrength.weak},
        ignoredReasons: {'hider_class', 'platform_error'},
      );
      expect(messages, isEmpty);

      await start(
        reasonStrengths: {'path:/bin/bash': ReasonStrength.weak},
        // The name of a group of keys in doc/reasons.md is not a key.
        ignoredReasons: {'su_binnary', 'verified_boot_*', 'hider_class'},
      );
      expect(messages, [allOf(contains('path:/bin/bash, su_binnary, verified_boot_*.'), isNot(contains('hider_class')))]);
    });

    test('a reason that is weak for one check is strong for the others', () async {
      await guard.start(config({Threat.simulator: ThreatAction.report}));

      final result = guard.debugHandleNativeResult(CheckResultMessage(
        threat: Threat.simulator,
        state: CheckState.detected,
        reasons: ['test_keys'],
      ))!;

      expect(result.isThreat, isTrue);
    });
  });

  group('installed app', () {
    test('gives the name and the icon of an app', () async {
      host.installedAppAnswer = InstalledAppMessage(packageName: 'com.bad.tool', label: 'Fast Cleaner');

      final app = await guard.installedApp('com.bad.tool');

      expect(app?.packageName, 'com.bad.tool');
      expect(app?.label, 'Fast Cleaner');
      expect(app?.icon, isNull);
    });

    test('gives null for an app that is not installed, and when the platform fails', () async {
      expect(await guard.installedApp('com.none'), isNull);

      host.installedAppError = Exception('no platform');
      expect(await guard.installedApp('com.none'), isNull);
    });
  });

  test('a watched app is reported and is not a threat, a blocked app is a threat', () async {
    await guard.start(
      RuntimeGuardConfig(
        enforce: true,
        checks: const {Threat.malware: ThreatAction.blockScreen},
        android: const AndroidGuardConfig(watchedPackageNames: AndroidGuardConfig.networkCaptureApps),
      ),
    );
    expect(host.lastConfig?.androidWatchedPackageNames, AndroidGuardConfig.networkCaptureApps);

    CheckResultMessage malware(String reason) =>
        CheckResultMessage(threat: Threat.malware, state: CheckState.detected, reasons: [reason]);

    expect(guard.debugHandleNativeResult(malware('watched_app:org.proxydroid'))!.isThreat, isFalse);
    expect(guard.blockingThreats.value, isEmpty);
    expect(guard.debugHandleNativeResult(malware('blocked_app:org.proxydroid'))!.isThreat, isTrue);
  });

  test('a certificate that the user added and a fixed private DNS server are weak proxy reasons', () async {
    await guard.start(config({Threat.proxy: ThreatAction.blockScreen}));

    CheckResultMessage proxy(List<String> reasons) =>
        CheckResultMessage(threat: Threat.proxy, state: CheckState.detected, reasons: reasons);

    expect(guard.debugHandleNativeResult(proxy(['user_certificate']))!.isThreat, isFalse);
    expect(guard.debugHandleNativeResult(proxy(['private_dns_server']))!.isThreat, isFalse);
    expect(guard.debugHandleNativeResult(proxy(['system_proxy', 'user_certificate']))!.isThreat, isTrue);
  });

  test('a clock that an honest user can have after a restart is weak, a skew is a threat', () async {
    await guard.start(config({Threat.timeSpoofing: ThreatAction.blockScreen}));

    CheckResultMessage time(List<String> reasons) =>
        CheckResultMessage(threat: Threat.timeSpoofing, state: CheckState.detected, reasons: reasons);

    for (final reason in ['clock_behind', 'clock_ahead', 'clock_before_build']) {
      final result = guard.debugHandleNativeResult(time([reason, 'automatic_time_off']))!;
      expect(result.isThreat, isFalse, reason: reason);
    }
    expect(guard.blockingThreats.value, isEmpty);
    expect(guard.debugHandleNativeResult(time(['clock_skew', 'automatic_time_off']))!.isThreat, isTrue);
  });

  test('the signs of the library list and of changed system code are weak hook reasons', () async {
    await guard.start(config({Threat.hooks: ThreatAction.blockScreen}));

    CheckResultMessage hooks(List<String> reasons) =>
        CheckResultMessage(threat: Threat.hooks, state: CheckState.detected, reasons: reasons);

    for (final reason in [
      'library_count_mismatch',
      'library_from_memory_file',
      'library_outside_loader',
      'system_code_changed:libart.so',
    ]) {
      expect(guard.debugHandleNativeResult(hooks([reason]))!.isThreat, isFalse, reason: reason);
    }
    expect(guard.debugHandleNativeResult(hooks(['library_outside_loader', 'frida_thread']))!.isThreat, isTrue);
  });

  test('the app file inside the folder of the app is a weak integrity reason', () async {
    await guard.start(config({Threat.appIntegrity: ThreatAction.blockScreen}));

    CheckResultMessage integrity(List<String> reasons) =>
        CheckResultMessage(threat: Threat.appIntegrity, state: CheckState.detected, reasons: reasons);

    expect(guard.debugHandleNativeResult(integrity(['app_file_in_data_folder']))!.isThreat, isFalse);
    expect(
      guard.debugHandleNativeResult(integrity(['app_file_in_data_folder', 'signing_certificate']))!.isThreat,
      isTrue,
    );
  });

  test('the iOS debugger block is off in a build that is not a release build', () async {
    await guard.start(RuntimeGuardConfig(
      checks: const {Threat.debug: ThreatAction.report},
      enforce: true,
      ios: const IosGuardConfig(denyDebugger: true),
    ));

    expect(host.lastConfig?.iosDenyDebugger, isFalse);
  });

  test('the accepted apps go to the platform, a hash that is not SHA-256 is an error in debug', () async {
    RuntimeGuardConfig accepting(AcceptedApp app) => RuntimeGuardConfig(
          enforce: true,
          checks: const {Threat.malware: ThreatAction.blockScreen},
          android: AndroidGuardConfig(acceptedApps: [app]),
        );

    await guard.start(accepting(AcceptedApp('com.reader', certificateHash: 'AB:' * 32)));
    final sent = host.lastConfig!.androidAcceptedApps.single;
    expect((sent.packageName, sent.certificateHash), ('com.reader', 'AB:' * 32));
    await guard.stop();

    await guard.start(accepting(const AcceptedApp('com.reader')));
    expect(host.lastConfig!.androidAcceptedApps.single.certificateHash, isNull);
    await guard.stop();

    await expectLater(
      guard.start(accepting(const AcceptedApp('com.reader', certificateHash: 'abc'))),
      throwsAssertionError,
    );
  });

  test('the trusted boot keys go to the platform, a value that is not SHA-256 is an error in debug', () async {
    RuntimeGuardConfig trusting(String key) => RuntimeGuardConfig(
          enforce: true,
          checks: const {Threat.bootloader: ThreatAction.blockScreen},
          android: AndroidGuardConfig(trustedBootKeys: [key]),
        );

    await guard.start(trusting('ab' * 32));
    expect(host.lastConfig!.androidTrustedBootKeys, ['ab' * 32]);
    await guard.stop();

    await expectLater(guard.start(trusting('abc')), throwsAssertionError);
  });

  test('a service that is only in the system setting is weak, a listed service is a threat', () async {
    await guard.start(config({Threat.riskyAccessibilityService: ThreatAction.blockScreen}));

    CheckResultMessage service(String reason) => CheckResultMessage(
          threat: Threat.riskyAccessibilityService,
          state: CheckState.detected,
          reasons: [reason],
        );

    for (final weak in ['service_not_listed:com.a/.S', 'input_service:com.a/.S']) {
      expect(guard.debugHandleNativeResult(service(weak))!.isThreat, isFalse, reason: weak);
    }
    expect(guard.debugHandleNativeResult(service('service:com.a/.S'))!.isThreat, isTrue);
  });

  test('a permission set that an app only requests is a weak malware reason', () async {
    await guard.start(config({Threat.malware: ThreatAction.blockScreen}));

    CheckResultMessage malware(String reason) =>
        CheckResultMessage(threat: Threat.malware, state: CheckState.detected, reasons: [reason]);

    expect(guard.debugHandleNativeResult(malware('risky_permissions:com.a'))!.isThreat, isFalse);
    expect(guard.debugHandleNativeResult(malware('risky_permissions_granted:com.a'))!.isThreat, isTrue);
    expect(guard.debugHandleNativeResult(malware('blocked_signer:com.a'))!.isThreat, isTrue);
  });
}

/// The system stops the app while the platform saves the trusted time.
class _SlowClockHost extends FakeHost {
  _SlowClockHost(this._stop);

  final void Function() _stop;

  @override
  Future<void> setTrustedTime(int serverEpochMilliseconds) async {
    await super.setTrustedTime(serverEpochMilliseconds);
    _stop();
  }
}
