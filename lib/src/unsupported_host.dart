import 'dart:async';

import 'package:flutter/services.dart';

import 'clock_device_io.dart' if (dart.library.js_interop) 'clock_device_web.dart';
import 'clock_record_store.dart';
import 'clock_rule.dart';
import 'guard_config.dart';
import 'messages.g.dart';
import 'system_checks.dart';
import 'system_checks_io.dart' if (dart.library.js_interop) 'system_checks_web.dart';
import 'system_fact.dart';
import 'system_name_io.dart' if (dart.library.js_interop) 'system_name_web.dart';
import 'trusted_time_range.dart';

/// The reason of each check that this package does not have on the platform.
const String platformNotSupported = 'platform_not_supported';

/// The platform side for the platform that the app runs on. A test gives
/// [system].
///
/// Flutter for an Apple TV or an Apple Watch gives iOS as
/// defaultTargetPlatform. Only the system name shows the difference.
RuntimeGuardHostApi platformHost({String? system}) => switch (system ?? systemName) {
      'android' || 'ios' => RuntimeGuardHostApi(),
      _ => _unsupportedHost(),
    };

UnsupportedHost _unsupportedHost() {
  final device = systemClockDevice();
  return UnsupportedHost(clock: device == null ? null : ClockRecordStore(device), calls: systemCalls());
}

/// True when the app runs on a platform with checks and has no list of
/// signers for it. A test gives [system], as for [platformHost].
bool isSignerListMissing(AndroidGuardConfig android, IosGuardConfig ios, {String? system}) =>
    switch (system ?? systemName) {
      'android' => android.signingCertificateHashes.isEmpty,
      'ios' => ios.teamIds.isEmpty,
      _ => false,
    };

/// The platform side on each system other than Android and iOS. It has
/// [Threat.timeSpoofing] after the app gave the first trusted time, and the
/// checks that the configuration of this system makes. Each other check gives an
/// honest "not supported" answer. It never fails.
class UnsupportedHost implements RuntimeGuardHostApi {
  /// Creates the host. With no [clock], it has no time check.
  const UnsupportedHost({this.clock, this.calls = const SystemCalls()});

  /// The saved trusted time.
  final ClockRecordStore? clock;

  /// The calls of this system that need no configuration.
  final SystemCalls calls;

  @override
  Future<List<CheckResultMessage>> runChecks(List<Threat> threats, NativeConfigMessage config) =>
      runSystemChecks(threats, config, const RuntimeGuardConfig(checks: {}, enforce: false));

  /// As [runChecks], with the part of the configuration that only Dart code uses.
  Future<List<CheckResultMessage>> runSystemChecks(
    List<Threat> threats,
    NativeConfigMessage nativeConfig,
    RuntimeGuardConfig config,
  ) async =>
      [for (final threat in threats) await _check(threat, nativeConfig, config)];

  /// Each check has its own guard. Dart gives an [Error] for a missing library or
  /// function, and one failed check must not take the results of the others.
  Future<CheckResultMessage> _check(Threat threat, NativeConfigMessage nativeConfig, RuntimeGuardConfig config) async {
    SystemAnswer answer;
    try {
      answer = await _answer(threat, nativeConfig, config) ??
          (state: CheckState.notSupported, reasons: const [platformNotSupported]);
      // The app would read it as a strong sign.
      if (answer.state == CheckState.detected && answer.reasons.isEmpty) throw StateError('no reason for $threat');
    } on TimeoutException {
      answer = (state: CheckState.unknown, reasons: const ['scan_timeout']);
    } on Object {
      answer = (state: CheckState.unknown, reasons: const ['platform_error']);
    }
    return CheckResultMessage(threat: threat, state: answer.state, reasons: answer.reasons);
  }

  FutureOr<SystemAnswer?> _answer(Threat threat, NativeConfigMessage nativeConfig, RuntimeGuardConfig config) {
    if (threat == Threat.timeSpoofing) return _checkTime(nativeConfig, config.scanTimeout);
    final checks = _checksOf(config);
    return checks != null && checks.selected.contains(threat) ? checks.check(threat, limit: config.scanTimeout) : null;
  }

  // Each configuration gives null on another system than its own. Do not
  // select the class here: then each app has the code of all checks.
  static SystemChecks? _checksOf(RuntimeGuardConfig config) =>
      config.windows?.systemChecks() ??
      config.macos?.systemChecks() ??
      config.linux?.systemChecks() ??
      config.web?.systemChecks();

  static Future<T> _orElse<T>(FutureOr<T> Function() call, T Function() fallback) async {
    try {
      return await call();
    } on Object {
      return fallback();
    }
  }

  Future<SystemAnswer?> _checkTime(NativeConfigMessage config, Duration limit) async {
    final answer = await clock?.check(config.timeToleranceSeconds * 1000, limit: limit);
    if (answer == null) return null;
    final state = switch (answer.state) {
      ClockState.clean => CheckState.clean,
      ClockState.detected => CheckState.detected,
      ClockState.unknown => CheckState.unknown,
    };
    return (state: state, reasons: [?answer.reason]);
  }

  @override
  Future<void> startMonitoring(List<Threat> threats) async {}

  @override
  Future<void> stopMonitoring() async {}

  @override
  Future<void> setTrustedTime(int serverEpochMilliseconds) async =>
      await clock?.setTrustedTime(serverEpochMilliseconds);

  /// See [ClockRecordStore.updateTrustedTime].
  Future<bool> updateTrustedTime(Future<DateTime> Function() fetch) async =>
      await clock?.updateTrustedTime(fetch) ?? false;

  /// See [ClockRecordStore.trustedNow].
  Future<TrustedTimeRange> trustedNow(Duration tolerance, {required Duration limit}) async =>
      await clock?.trustedNow(tolerance.inMilliseconds, limit: limit) ?? const TrustedTimeRange();

  /// Runs one protection call of this system. An error is false.
  Future<bool> protect(FutureOr<bool> Function(SystemCalls calls) call) => _orElse(() => call(calls), () => false);

  @override
  Future<bool> setScreenCaptureBlocked(bool blocked) =>
      protect((calls) => calls.setScreenCaptureBlocked(blocked));

  /// True when the user locked the computer. Null when nobody knows it.
  Future<bool?> isLocked() => _orElse(() => calls.isLocked(), () => null);

  /// The [wanted] facts of this system.
  Future<Map<SystemFact, Object?>> systemFacts(Set<SystemFact> wanted) =>
      _orElse(() => calls.systemFacts(wanted), () => const {});

  /// Gives the capture block to the windows that came after the last call.
  Future<void> renewCaptureBlock() => _orElse(() => calls.renewCaptureBlock(), () {});

  @override
  Future<bool> setOverlayWindowsBlocked(bool blocked) async => false;

  @override
  Future<bool> setScreenControlBlocked(bool blocked) async => false;

  @override
  Future<bool> setAppSwitcherCovered(bool covered) async => false;

  @override
  Future<bool> copySensitive(String text, int expiryMilliseconds) =>
      protect((calls) => calls.copySensitive(text, expiryMilliseconds));

  @override
  Future<void> resetDeviceBinding() => _orElse(calls.resetDeviceBinding, () {});

  @override
  Future<void> closeApp() async {}

  /// Ends the app when the configuration of this system permits it. If not, the
  /// block screen covers the app.
  Future<void> closeSystemApp(RuntimeGuardConfig config) => _orElse(() async {
        final checks = _checksOf(config);
        if (checks == null || !checks.closesApp) return;
        await protect((calls) => calls.clearSensitiveCopy());
        await checks.closeApp();
      }, () {});

  @override
  Future<InstallSourceMessage> installSource() => _orElse(
        () async => await calls.installSource() ?? _unknownSource(platformNotSupported),
        () => _unknownSource('platform_error'),
      );

  static InstallSourceMessage _unknownSource(String signal) =>
      InstallSourceMessage(kind: InstallSourceKind.unknown, signals: [signal]);

  @override
  Future<DeviceIdMessage> deviceId(String? existingId) => _orElse(
        () async => await calls.deviceId(existingId) ?? _unknownId(platformNotSupported),
        () => _unknownId('platform_error'),
      );

  static DeviceIdMessage _unknownId(String signal) => DeviceIdMessage(kind: DeviceIdKind.unknown, signals: [signal]);

  @override
  Future<InstalledAppMessage?> installedApp(String packageName) async => null;

  @override
  Future<List<String>> appSigners() => _orElse(calls.appSigners, () => const []);

  @override
  // ignore: non_constant_identifier_names
  BinaryMessenger? get pigeonVar_binaryMessenger => null;

  @override
  // ignore: non_constant_identifier_names
  String get pigeonVar_messageChannelSuffix => '';
}
