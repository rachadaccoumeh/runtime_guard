@TestOn('vm')
library;

import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/runtime_guard.dart';
import 'package:runtime_guard/src/system_checks.dart';
import 'package:runtime_guard/src/unsupported_host.dart';

/// A system whose closeApp() only counts.
class _Checks extends SystemChecks {
  _Checks({required super.closesApp, this.error}) : super(const {});

  final Object? error;
  int closeCalls = 0;

  @override
  Future<void> closeApp() async {
    closeCalls++;
    if (error != null) throw error!;
  }
}

class _Windows extends WindowsGuardConfig {
  const _Windows(this._checks);
  final _Checks _checks;
  @override
  SystemChecks systemChecks() => _checks;
}

class _Calls extends SystemCalls {
  _Calls(this.onClear);
  final void Function() onClear;
  int cleared = 0;

  @override
  bool clearSensitiveCopy() {
    cleared++;
    onClear();
    return true;
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  late RuntimeGuard guard;
  setUp(() => guard = RuntimeGuard.withHost(const UnsupportedHost()));
  tearDown(() => guard.stop());

  /// `obfuscationIssues` is a real threat in each test build on a desktop.
  Future<void> startWithThreat({WindowsGuardConfig? windows, Future<void> Function(ThreatResult)? beforeClose}) =>
      guard.start(
        RuntimeGuardConfig(
          checks: const {Threat.timeSpoofing: ThreatAction.close, Threat.obfuscationIssues: ThreatAction.close},
          enforce: true,
          windows: windows,
          beforeClose: beforeClose,
        ),
      );

  test('the close action only covers the app with no configuration for the system', () async {
    final calls = <String>[];
    final messenger = TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(SystemChannels.platform, (call) async {
      calls.add(call.method);
      return null;
    });
    addTearDown(() => messenger.setMockMethodCallHandler(SystemChannels.platform, null));

    await startWithThreat();
    await pumpEventQueue();

    expect(guard.blockingThreats.value.single.threat, Threat.obfuscationIssues);
    expect(calls, isEmpty);
  });

  test('the close action only covers the app when closeApp is false, and ends it when it is true', () async {
    for (final closesApp in [false, true]) {
      final checks = _Checks(closesApp: closesApp);
      await startWithThreat(windows: _Windows(checks));
      await pumpEventQueue();
      expect(guard.blockingThreats.value, hasLength(1));
      expect(checks.closeCalls, closesApp ? 1 : 0);
    }
  });

  test('beforeClose runs first', () async {
    final checks = _Checks(closesApp: true);
    final report = Completer<void>();
    await startWithThreat(windows: _Windows(checks), beforeClose: (_) => report.future);
    await pumpEventQueue();
    expect(checks.closeCalls, 0);
    report.complete();
    await pumpEventQueue();
    expect(checks.closeCalls, 1);
  });

  test('the sensitive copy goes away before the app ends, also when that fails', () async {
    for (final error in [null, ArgumentError('no such symbol')]) {
      final checks = _Checks(closesApp: true);
      final calls = _Calls(() {
        expect(checks.closeCalls, 0);
        if (error != null) throw error;
      });
      guard = RuntimeGuard.withHost(UnsupportedHost(calls: calls));
      await startWithThreat(windows: _Windows(checks));
      await pumpEventQueue();
      expect((calls.cleared, checks.closeCalls), (1, 1));
      await guard.stop();
    }
  });

  test('an error of the system leaves the app covered', () async {
    final checks = _Checks(closesApp: true, error: ArgumentError('no such symbol'));
    await startWithThreat(windows: _Windows(checks));
    await pumpEventQueue();
    expect(checks.closeCalls, 1);
    expect(guard.blockingThreats.value, hasLength(1));
  });
}
