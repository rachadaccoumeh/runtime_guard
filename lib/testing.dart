/// A guard for the tests of an app that uses this package.
///
/// Import it only in a test: `runtime_guard.dart` does not have it, so it is
/// not in a release app.
library;

import 'dart:typed_data';

import 'src/device_key.dart';
import 'src/fake_host.dart';
import 'src/messages.g.dart' show CheckResultMessage, CheckState, Threat;
import 'src/runtime_guard.dart';
import 'src/system_fact.dart';
import 'src/threat_result.dart';
import 'src/trusted_time_range.dart';

/// A [RuntimeGuard] whose results the test sets. It calls no platform code.
///
/// Each check is clean until [setResult] says otherwise. All else is the
/// real guard: the configuration decides what is a threat, the block screen
/// shows, and [results] gives each result.
///
/// It uses the rules of a phone, also in a test for desktop or web: there the
/// real guard counts [RuntimeGuardConfig.unknownIsThreat] only for
/// [Threat.timeSpoofing].
///
/// Give it to the code that uses a [RuntimeGuard], for example with
/// `RuntimeGuardScope(guard: guard)`. It does not replace
/// [RuntimeGuard.instance].
///
/// In a `test()`, call `TestWidgetsFlutterBinding.ensureInitialized()` before
/// [start]. A `testWidgets()` does it.
class FakeRuntimeGuard extends RuntimeGuard {
  /// Creates a guard with only clean checks.
  FakeRuntimeGuard() : this._(FakeHost());

  // ignore: invalid_use_of_visible_for_testing_member
  FakeRuntimeGuard._(this._host) : super.withHost(_host);

  final FakeHost _host;

  /// How many times [RuntimeGuard] tried to end the app. The fake never ends it.
  int get closeCalls => _host.closeCalls;

  /// What [trustedNow] gives. Empty until the test sets it, as on a device
  /// with no trusted time.
  TrustedTimeRange trustedRange = const TrustedTimeRange();

  /// Set it to false to test an answer that is too old: [updateTrustedTime]
  /// then runs the request and returns false.
  bool acceptsTrustedTime = true;

  @override
  Future<TrustedTimeRange> trustedNow() async => trustedRange;

  @override
  Future<bool> updateTrustedTime(Future<DateTime> Function() fetch) async {
    if (acceptsTrustedTime) return super.updateTrustedTime(fetch);
    await fetch();
    return false;
  }

  /// What the protection calls give, for example [setScreenCaptureBlocked]. Set it to
  /// false to test a system with no such protection. [setScreenControlBlocked] is
  /// always false, as on most phones.
  bool get appliesProtections => _host.protects;
  set appliesProtections(bool value) => _host.protects = value;

  /// Gives true one time after each [copySensitive].
  @override
  Future<bool> clearSensitiveCopy() async {
    final hasCopy = _host.sensitiveCopy != null;
    _host.sensitiveCopy = null;
    return hasCopy;
  }

  @override
  Future<bool> hardenProcess() async => appliesProtections;

  @override
  Future<bool> setPrintHidden(bool hidden) async => appliesProtections;

  /// What [systemFacts] can give. Empty until the test sets it, as on a system with no
  /// facts.
  Map<SystemFact, Object?> facts = {};

  @override
  Future<Map<SystemFact, Object?>> systemFacts(Set<SystemFact> wanted) async => {
        for (final fact in wanted)
          if (facts.containsKey(fact)) fact: facts[fact],
      };

  /// Set it to true to test a browser that can keep a key. False is each other system,
  /// where [deviceKey] gives null.
  bool hasDeviceKeys = false;

  final Set<String> _keyNames = {};

  /// Each name has the same public key, and the signature is 64 zeros: it is not valid.
  @override
  Future<DeviceKey?> deviceKey(String name) async {
    checkKeyName(name);
    return hasDeviceKeys ? _FakeDeviceKey(() => deleteDeviceKey(name), isNew: _keyNames.add(name)) : null;
  }

  @override
  Future<void> deleteDeviceKey(String name) async => _keyNames.remove(checkKeyName(name));

  /// Changes no file.
  @override
  Future<bool> protectFile(String path) async => appliesProtections;

  /// Sets what the next scans give for [threat].
  ///
  /// `doc/reasons.md` lists the [reasons] of the real checks. Without
  /// [reasons], a detected result has one strong reason, so it is a threat.
  ///
  /// [Threat.obfuscationIssues] is always [CheckState.detected] here,
  /// because the code of a test is not obfuscated. Only a test in a browser
  /// gives the [state] that you set.
  void setResult(Threat threat, CheckState state, {List<String>? reasons}) {
    _host.states[threat] = state;
    _host.reasons[threat] = _reasonsOf(state, reasons);
  }

  /// Gives a result at once, as a live listener does. Use it for the events
  /// that a scan does not read, for example [Threat.screenshot].
  ///
  /// Returns null when the guard is not started, or when its configuration
  /// does not select [threat].
  ThreatResult? sendLiveResult(Threat threat, CheckState state, {List<String>? reasons}) =>
      // ignore: invalid_use_of_visible_for_testing_member
      debugHandleNativeResult(
        CheckResultMessage(threat: threat, state: state, reasons: _reasonsOf(state, reasons)),
      );

  static List<String> _reasonsOf(CheckState state, List<String>? reasons) =>
      reasons ?? (state == CheckState.clean ? const [] : const ['test_signal']);
}

class _FakeDeviceKey implements DeviceKey {
  const _FakeDeviceKey(this._delete, {required this.isNew});

  final Future<void> Function() _delete;

  @override
  final bool isNew;

  // The public key of the example in RFC 7515, A.3. Its private key is public too.
  @override
  Map<String, String> get publicJwk => const {
        'kty': 'EC',
        'crv': 'P-256',
        'x': 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU',
        'y': 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0',
      };

  @override
  Future<Uint8List> sign(Uint8List bytes) async => Uint8List(64);

  @override
  Future<void> delete() => _delete();
}
