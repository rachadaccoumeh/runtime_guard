import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart' show AppLifecycleState;
import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/runtime_guard.dart';
import 'package:runtime_guard/src/messages.g.dart';
import 'package:runtime_guard/src/result_judge.dart';
import 'package:runtime_guard/src/secrets_file.dart';
import 'package:runtime_guard/src/system_checks.dart';
import 'package:runtime_guard/src/unsupported_host.dart';

typedef _Check = FutureOr<SystemAnswer?> Function(Threat threat);

/// The checks of a system that gives [answer] to each selected threat.
class _FakeChecks extends SystemChecks {
  _FakeChecks(super.selected, this.answer);

  final _Check answer;

  @override
  FutureOr<SystemAnswer?> check(Threat threat, {required Duration limit}) => answer(threat);
}

class _FakeWindows extends WindowsGuardConfig {
  const _FakeWindows(this.answer, {super.checks});
  final _Check answer;
  @override
  SystemChecks systemChecks() => _FakeChecks(checks, answer);
}

class _FakeMacos extends MacosGuardConfig {
  const _FakeMacos(this.answer, {super.checks});
  final _Check answer;
  @override
  SystemChecks systemChecks() => _FakeChecks(checks, answer);
}

class _FakeLinux extends LinuxGuardConfig {
  const _FakeLinux(this.answer, {super.checks});
  final _Check answer;
  @override
  SystemChecks systemChecks() => _FakeChecks(checks, answer);
}

class _FakeWeb extends WebGuardConfig {
  const _FakeWeb(this.answer, {super.checks});
  final _Check answer;
  @override
  SystemChecks systemChecks() => _FakeChecks(checks, answer);
}

class _FakeCalls extends SystemCalls {
  const _FakeCalls(this.error);

  /// When set, each call throws it.
  final Object? error;

  T _answer<T>(T answer) => error == null ? answer : throw error!;

  @override
  bool setScreenCaptureBlocked(bool blocked) => _answer(true);
  @override
  Future<bool> copySensitive(String text, int expiryMilliseconds) async => _answer(true);
  @override
  Future<bool> clearSensitiveCopy() async => _answer(true);
  @override
  bool hardenProcess() => _answer(true);
  @override
  Future<bool> protectFile(String path) async => _answer(true);
  @override
  Future<bool?> isLocked() async => _answer(true);
  @override
  bool setPrintHidden(bool hidden) => _answer(true);
  @override
  Map<SystemFact, Object?> systemFacts(Set<SystemFact> wanted) => _answer({for (final fact in wanted) fact: 'a'});
  @override
  InstallSourceMessage installSource() =>
      _answer(InstallSourceMessage(kind: InstallSourceKind.localBuild, signals: ['mac_a']));
  @override
  DeviceIdMessage deviceId(String? existingId) => _answer(DeviceIdMessage(kind: DeviceIdKind.localFile, value: 'id', signals: []));
  @override
  List<String> appSigners() => _answer(['ABCDE12345']);
}

class _RenewedCalls extends SystemCalls {
  int renewed = 0;

  @override
  void renewCaptureBlock() {
    renewed++;
    throw ArgumentError('no such symbol');
  }
}

class _SecretsBundle extends CachingAssetBundle {
  @override
  Future<ByteData> load(String key) async => ByteData.sublistView(sealSecrets(const {'KEY': 'abc'}));
}

final _all = Threat.values.toSet();

/// All threats that a system check can answer: the clock and the obfuscation
/// have their own code, and the code of a test is not obfuscated.
final _checked = _all.difference({Threat.obfuscationIssues, Threat.timeSpoofing});

/// The strictest configuration that an app can have for phones.
RuntimeGuardConfig _strictest({
  Set<Threat>? threats,
  WindowsGuardConfig? windows,
  MacosGuardConfig? macos,
  LinuxGuardConfig? linux,
  WebGuardConfig? web,
  Map<String, ReasonStrength> reasonStrengths = const {},
  Duration scanTimeout = const Duration(seconds: 15),
}) =>
    RuntimeGuardConfig(
      checks: {for (final threat in threats ?? _checked) threat: ThreatAction.close},
      enforce: true,
      strictThreats: _all,
      unknownIsThreat: _all,
      windows: windows,
      macos: macos,
      linux: linux,
      web: web,
      reasonStrengths: reasonStrengths,
      scanTimeout: scanTimeout,
    );

/// The strictest configuration, with [answer] for each system in turn.
Map<String, RuntimeGuardConfig> _eachSystem(_Check answer, {Map<String, ReasonStrength> reasonStrengths = const {}}) => {
      'win_': _strictest(windows: _FakeWindows(answer, checks: _all), reasonStrengths: reasonStrengths),
      'mac_': _strictest(macos: _FakeMacos(answer, checks: _all), reasonStrengths: reasonStrengths),
      'linux_': _strictest(linux: _FakeLinux(answer, checks: _all), reasonStrengths: reasonStrengths),
      'web_': _strictest(web: _FakeWeb(answer, checks: _all), reasonStrengths: reasonStrengths),
    };

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  late RuntimeGuard guard;

  setUp(() => guard = RuntimeGuard.withHost(const UnsupportedHost()));
  tearDown(() => guard.stop());

  void expectNotSupported() {
    for (final threat in _checked) {
      final result = guard.latestResults[threat]!;
      expect((result.state, result.isThreat), (CheckState.notSupported, false), reason: threat.name);
      expect(result.reasons, [platformNotSupported]);
    }
    expect(guard.blockingThreats.value, isEmpty);
  }

  group('a present app stays as it is', () {
    test('the strictest old configuration blocks nobody', () async {
      await guard.start(_strictest());
      expectNotSupported();
    });

    test('a filled configuration blocks nobody', () async {
      await guard.start(
        _strictest(
          windows: WindowsGuardConfig(checks: _all, signers: const ['CN=Example'], watchedPrograms: const ['a.exe']),
          macos: MacosGuardConfig(checks: _all, teamIds: const ['ABCDE12345'], bundleIds: const ['com.example']),
          linux: LinuxGuardConfig(checks: _all, packageNames: const ['com.example']),
          web: WebGuardConfig(checks: _all, allowedOrigins: const ['https://example.com']),
        ),
      );
      if (!kIsWeb) return expectNotSupported();
      // The page of the test has another address, so the real check finds it.
      expect(guard.latestResults[Threat.appIntegrity]!.reasonKeys, ['web_other_address']);
      expect(guard.latestResults.values.where((result) => result.isThreat), isEmpty);
      expect(guard.blockingThreats.value, isEmpty);
    });

    test('a configuration with no checks starts no check', () async {
      for (final config in [
        _strictest(windows: _FakeWindows((_) => fail('a check ran'))),
        _strictest(macos: _FakeMacos((_) => fail('a check ran'))),
        _strictest(linux: _FakeLinux((_) => fail('a check ran'))),
        _strictest(web: _FakeWeb((_) => fail('a check ran'))),
      ]) {
        await guard.start(config);
        expectNotSupported();
      }
    });
  });

  group('a sign of a system check blocks only after the app raised its key', () {
    test('detected and unknown block nobody', () async {
      for (final state in [CheckState.detected, CheckState.unknown]) {
        for (final start in ['win_', 'mac_', 'linux_', 'web_']) {
          final config = _eachSystem((_) => (state: state, reasons: ['${start}a:value', '${start}b']))[start]!;
          await guard.start(config);
          for (final threat in _checked) {
            final result = guard.latestResults[threat]!;
            expect((result.state, result.isThreat), (state, false), reason: '$start ${threat.name}');
          }
          expect(guard.blockingThreats.value, isEmpty);
        }
      }
    });

    test('one raised key blocks', () async {
      for (final start in ['win_', 'mac_', 'linux_', 'web_']) {
        final config = _eachSystem(
          (threat) => (state: CheckState.detected, reasons: [threat == Threat.hooks ? '${start}a:value' : '${start}b']),
          reasonStrengths: {'${start}a': ReasonStrength.strong},
        )[start]!;
        await guard.start(config);
        expect(guard.blockingThreats.value.single.threat, Threat.hooks);
      }
    });

    test('a raised key counts also for one check with no action', () async {
      final config = _strictest(
        windows: _FakeWindows((_) => (state: CheckState.detected, reasons: ['win_a']), checks: {Threat.hooks}),
        reasonStrengths: const {'win_a': ReasonStrength.strong},
      );
      expect((await guard.checkOnce(Threat.hooks, config)).isThreat, isTrue);
      expect((await guard.checkOnce(Threat.debug, config)).state, CheckState.notSupported);
    });

    test('a strict check still counts a weak reason that is not from a system check', () {
      ThreatResult judge(Threat threat, CheckState state, List<String> reasons, {bool isDartHost = true}) => judgeResult(
            CheckResultMessage(threat: threat, state: state, reasons: reasons),
            _strictest(),
            ThreatAction.report,
            isDartHost: isDartHost,
          );

      expect(judge(Threat.timeSpoofing, CheckState.detected, ['clock_behind']).isThreat, isTrue);
      expect(judge(Threat.hooks, CheckState.detected, ['win_a', 'loose_library']).isThreat, isTrue);
      expect(judge(Threat.timeSpoofing, CheckState.unknown, ['no_trusted_time']).isThreat, isTrue);
      expect(judge(Threat.hooks, CheckState.unknown, ['scan_timeout']).isThreat, isFalse);
      expect(judge(Threat.hooks, CheckState.unknown, ['scan_timeout'], isDartHost: false).isThreat, isTrue);
    });
  });

  group('a sign next to a part that is not readable', () {
    const sign = (state: CheckState.detected, reasons: ['mac_library_validation_off:a']);
    const unread = (state: CheckState.unknown, reasons: ['mac_trust_unavailable']);
    const clean = (state: CheckState.clean, reasons: <String>[]);

    ThreatResult judge(List<SystemAnswer> parts, Set<String> ignored) {
      final (:state, :reasons) = joinAnswers(parts);
      return judgeResult(
        CheckResultMessage(threat: Threat.appIntegrity, state: state, reasons: reasons),
        RuntimeGuardConfig(checks: const {}, enforce: false, ignoredReasons: ignored),
        ThreatAction.report,
        isDartHost: true,
      );
    }

    test('shows only the sign, and an ignored sign gives unknown and not clean', () {
      final seen = judge([sign, unread], const {});
      expect((seen.state, seen.isThreat), (CheckState.detected, false));
      expect(seen.reasons, ['mac_library_validation_off:a']);
      final ignored = judge([sign, unread], const {'mac_library_validation_off'});
      expect(ignored.state, CheckState.unknown);
      expect(ignored.reasons, ['mac_trust_unavailable']);
      expect(judge([sign, clean], const {'mac_library_validation_off'}).state, CheckState.clean);
    });

    test('that the app ignores gives the state of the check with no sign', () {
      for (final state in [CheckState.unknown, CheckState.notSupported, CheckState.clean]) {
        final answer = withSigns(const ['mac_library_validation_off'], (state: state, reasons: const ['why']));
        final result = judge([answer], const {'mac_library_validation_off'});
        expect(result.state, state);
        expect(result.reasons, ['why']);
        expect(judge([answer], const {}).reasons, ['mac_library_validation_off']);
      }
    });
  });

  group('a failed check', () {
    test('gives unknown, and the other checks keep their results', () async {
      for (final error in [ArgumentError('no such symbol'), const OutOfMemoryError(), StateError('a'), 'text']) {
        await guard.start(
          _strictest(
            windows: _FakeWindows(
              (threat) => threat == Threat.hooks ? throw error : (state: CheckState.clean, reasons: const <String>[]),
              checks: _all,
            ),
          ),
        );
        for (final threat in _checked.where((threat) => !_liveOnly.contains(threat))) {
          final result = guard.latestResults[threat]!;
          expect(result.state, threat == Threat.hooks ? CheckState.unknown : CheckState.clean, reason: '$threat $error');
        }
        expect(guard.latestResults[Threat.hooks]!.reasons, ['platform_error']);
        expect(guard.blockingThreats.value, isEmpty);
      }
    });

    test('that is too slow gives unknown and blocks nobody', () async {
      const limit = Duration(milliseconds: 50);
      final never = Completer<SystemAnswer?>();
      for (final answer in <_Check>[(_) => never.future, (_) => throw TimeoutException('slow read')]) {
        await guard.start(
          _strictest(threats: {Threat.hooks}, scanTimeout: limit, linux: _FakeLinux(answer, checks: _all)),
        );
        expect(guard.latestResults[Threat.hooks]!.state, CheckState.unknown);
        expect(guard.latestResults[Threat.hooks]!.reasons, ['scan_timeout']);
        expect(guard.blockingThreats.value, isEmpty);
      }
    });

    test('that never answers does not stop the start, also for a threat that a scan does not read', () async {
      final never = Completer<SystemAnswer?>();
      await guard
          .start(
            _strictest(
              scanTimeout: const Duration(milliseconds: 50),
              macos: _FakeMacos((_) => never.future, checks: _all),
            ),
          )
          .timeout(const Duration(seconds: 5));
      for (final threat in _checked) {
        expect(guard.latestResults[threat]!.reasons, ['scan_timeout'], reason: threat.name);
      }
      expect(guard.blockingThreats.value, isEmpty);
    });

    test('a detected answer with no reason is unknown, because it would be strong', () async {
      await guard.start(
        _strictest(
          threats: {Threat.hooks},
          macos: _FakeMacos((_) => (state: CheckState.detected, reasons: const <String>[]), checks: _all),
        ),
      );
      expect(guard.latestResults[Threat.hooks]!.state, CheckState.unknown);
    });
  });

  group('the calls with no configuration', () {
    test('each scan applies the capture block again, also when that fails', () async {
      final calls = _RenewedCalls();
      final guard = RuntimeGuard.withHost(UnsupportedHost(calls: calls));
      addTearDown(guard.stop);
      await guard.start(_strictest());
      await guard.scan();
      expect(calls.renewed, 2);
    });

    test('a window that gets the focus again has the capture block, also with no scan', () async {
      final calls = _RenewedCalls();
      final guard = RuntimeGuard.withHost(UnsupportedHost(calls: calls));
      addTearDown(guard.stop);
      await guard.start(const RuntimeGuardConfig(checks: {}, enforce: false));
      expect(calls.renewed, 1);
      guard
        ..didChangeAppLifecycleState(AppLifecycleState.inactive)
        ..didChangeAppLifecycleState(AppLifecycleState.resumed);
      expect(calls.renewed, 2);
    });

    test('give the answer of the system', () async {
      final guard = RuntimeGuard.withHost(const UnsupportedHost(calls: _FakeCalls(null)));
      expect(await guard.setScreenCaptureBlocked(true), isTrue);
      expect(await guard.copySensitive('a'), isTrue);
      expect(await guard.clearSensitiveCopy(), isTrue);
      expect(await guard.hardenProcess(), isTrue);
      expect(await guard.protectFile('a'), isTrue);
      expect(await guard.isSystemLocked(), isTrue);
      expect(await guard.setPrintHidden(true), isTrue);
      expect(await guard.systemFacts({SystemFact.timeZone}), {SystemFact.timeZone: 'a'});
      expect((await guard.installSource()).kind, InstallSourceKind.localBuild);
      expect((await guard.deviceId()).value, 'id');
      expect(await guard.appSigners(), ['ABCDE12345']);
    });

    test('answer as with no such function when the system throws', () async {
      final guard = RuntimeGuard.withHost(UnsupportedHost(calls: _FakeCalls(ArgumentError('no such symbol'))));
      expect(await guard.setScreenCaptureBlocked(true), isFalse);
      expect(await guard.copySensitive('a'), isFalse);
      expect(await guard.clearSensitiveCopy(), isFalse);
      expect(await guard.hardenProcess(), isFalse);
      expect(await guard.protectFile('a'), isFalse);
      expect(await guard.isSystemLocked(), isNull);
      expect(await guard.setPrintHidden(true), isFalse);
      expect(await guard.systemFacts({SystemFact.timeZone}), isEmpty);
      expect((await guard.installSource()).signals, ['platform_error']);
      expect((await guard.deviceId()).signals, ['platform_error']);
      expect(await guard.appSigners(), isEmpty);
    });
  });

  test('a wrong address of the web configuration is an error in a debug build', () async {
    for (final web in [
      const WebGuardConfig(allowedOrigins: ['app.example.com']),
      const WebGuardConfig(allowedFrameOrigins: ['https://bücher.example']),
    ]) {
      await expectLater(guard.start(_strictest(web: web)), throwsAssertionError);
    }
  });

  group('the hidden values', () {
    setUp(() => RuntimeGuardSecrets.debugReleaseMode = true);
    tearDown(() => RuntimeGuardSecrets.debugReleaseMode = false);

    Future<RuntimeGuardSecrets> load({
      WindowsGuardConfig? windows,
      MacosGuardConfig? macos,
      LinuxGuardConfig? linux,
      SecretsCheck binding = SecretsCheck.enforce,
      SecretsCheck toolCheck = SecretsCheck.enforce,
      Map<String, ReasonStrength> reasonStrengths = const {},
    }) =>
        RuntimeGuardSecrets.load(
          binding: binding,
          toolCheck: toolCheck,
          reasonStrengths: reasonStrengths,
          android: AndroidGuardConfig(signingCertificateHashes: ['aa' * 32]),
          ios: const IosGuardConfig(teamIds: ['ABCDE12345']),
          windows: windows,
          macos: macos,
          linux: linux,
          bundle: _SecretsBundle(),
          guard: guard,
        );

    test('open with no configuration for the system, as before', () async {
      final secrets = await load();
      expect((secrets.status.binding, secrets.status.tools), (CheckState.notSupported, CheckState.notSupported));
      expect(secrets.read('KEY'), 'abc');
    });

    test('close only for a raised key, for each desktop and both checks', () async {
      SystemAnswer sign(Threat threat) => (state: CheckState.detected, reasons: ['win_${threat.name.toLowerCase()}']);
      for (final reason in ['win_appintegrity', 'win_hooks']) {
        for (final strength in ReasonStrength.values) {
          for (final load in [
            () => load(windows: _FakeWindows(sign, checks: _all), reasonStrengths: {reason: strength}),
            () => load(macos: _FakeMacos(sign, checks: _all), reasonStrengths: {reason: strength}),
            () => load(linux: _FakeLinux(sign, checks: _all), reasonStrengths: {reason: strength}),
          ]) {
            final secrets = await load();
            expect((secrets.status.binding, secrets.status.tools), (CheckState.detected, CheckState.detected));
            expect(secrets.status.isOpen, strength == ReasonStrength.weak);
          }
        }
      }
    });

    test('close for another signer or package only when the app raises the key', () async {
      _Check gives(String reason) => (_) => (state: CheckState.detected, reasons: [reason]);
      const checks = {Threat.appIntegrity};
      for (final (key, windows, macos, linux) in [
        ('win_other_signer', _FakeWindows(gives('win_other_signer'), checks: checks), null, null),
        ('mac_signature_mismatch', null, _FakeMacos(gives('mac_signature_mismatch'), checks: checks), null),
        ('linux_other_package', null, null, _FakeLinux(gives('linux_other_package'), checks: checks)),
      ]) {
        for (final raised in [false, true]) {
          final secrets = await load(
            windows: windows,
            macos: macos,
            linux: linux,
            reasonStrengths: {if (raised) key: ReasonStrength.strong},
          );
          expect(secrets.status.reasons, [key]);
          expect(secrets.read('KEY'), raised ? isNull : 'abc');
        }
      }
    });
  });
}

/// A scan does not read them. The start of the guard asks for them one time.
const _liveOnly = {Threat.screenshot, Threat.screenRecording, Threat.ongoingCall};
