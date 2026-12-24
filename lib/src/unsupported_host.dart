import 'package:flutter/services.dart';

import 'clock_device_io.dart' if (dart.library.js_interop) 'clock_device_web.dart';
import 'clock_record_store.dart';
import 'guard_config.dart';
import 'messages.g.dart';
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
  return UnsupportedHost(clock: device == null ? null : ClockRecordStore(device));
}

/// True when the app runs on a platform with checks and has no list of
/// signers for it. A test gives [system], as for [platformHost].
bool isSignerListMissing(AndroidGuardConfig android, IosGuardConfig ios, {String? system}) =>
    switch (system ?? systemName) {
      'android' => android.signingCertificateHashes.isEmpty,
      'ios' => ios.teamIds.isEmpty,
      _ => false,
    };

/// The platform side on each system other than Android and iOS, where this
/// package has only [Threat.timeSpoofing], and only after the app gave the
/// first trusted time. Each other check gives an honest "not supported"
/// answer. It never fails.
class UnsupportedHost implements RuntimeGuardHostApi {
  /// Creates the host. With no [clock], it has no check.
  const UnsupportedHost({this.clock});

  /// The saved trusted time.
  final ClockRecordStore? clock;

  @override
  Future<List<CheckResultMessage>> runChecks(List<Threat> threats, NativeConfigMessage config) async => [
        for (final threat in threats)
          (threat == Threat.timeSpoofing ? _checkTime(config) : null) ??
              CheckResultMessage(
                threat: threat,
                state: CheckState.notSupported,
                reasons: const [platformNotSupported],
              ),
      ];

  CheckResultMessage? _checkTime(NativeConfigMessage config) {
    final answer = clock?.check(config.timeToleranceSeconds * 1000);
    if (answer == null) return null;
    return CheckResultMessage(
      threat: Threat.timeSpoofing,
      state: answer.state,
      reasons: [if (answer.reason case final reason?) reason],
    );
  }

  @override
  Future<void> startMonitoring(List<Threat> threats) async {}

  @override
  Future<void> stopMonitoring() async {}

  @override
  Future<void> setTrustedTime(int serverEpochMilliseconds) async => clock?.setTrustedTime(serverEpochMilliseconds);

  /// See [ClockRecordStore.updateTrustedTime].
  Future<bool> updateTrustedTime(Future<DateTime> Function() fetch) async =>
      await clock?.updateTrustedTime(fetch) ?? false;

  /// See [ClockRecordStore.trustedNow].
  TrustedTimeRange trustedNow(Duration tolerance) =>
      clock?.trustedNow(tolerance.inMilliseconds) ?? const TrustedTimeRange();

  @override
  Future<bool> setScreenCaptureBlocked(bool blocked) async => false;

  @override
  Future<bool> setOverlayWindowsBlocked(bool blocked) async => false;

  @override
  Future<bool> setScreenControlBlocked(bool blocked) async => false;

  @override
  Future<bool> setAppSwitcherCovered(bool covered) async => false;

  @override
  Future<bool> copySensitive(String text, int expiryMilliseconds) async => false;

  @override
  Future<void> resetDeviceBinding() async {}

  @override
  Future<void> closeApp() async {}

  @override
  Future<InstallSourceMessage> installSource() async =>
      InstallSourceMessage(kind: InstallSourceKind.unknown, signals: const [platformNotSupported]);

  @override
  Future<DeviceIdMessage> deviceId(String? existingId) async =>
      DeviceIdMessage(kind: DeviceIdKind.unknown, signals: const [platformNotSupported]);

  @override
  Future<InstalledAppMessage?> installedApp(String packageName) async => null;

  @override
  Future<List<String>> appSigners() async => const [];

  @override
  // ignore: non_constant_identifier_names
  BinaryMessenger? get pigeonVar_binaryMessenger => null;

  @override
  // ignore: non_constant_identifier_names
  String get pigeonVar_messageChannelSuffix => '';
}
