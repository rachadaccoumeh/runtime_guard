import 'package:flutter/services.dart';

import 'guard_config.dart';
import 'messages.g.dart';
import 'system_name_io.dart' if (dart.library.js_interop) 'system_name_web.dart';

/// The reason of each answer on a platform that has no checks.
const String platformNotSupported = 'platform_not_supported';

/// The platform side for the platform that the app runs on. A test gives
/// [system].
///
/// Flutter for an Apple TV or an Apple Watch gives iOS as
/// defaultTargetPlatform. Only the system name shows the difference.
RuntimeGuardHostApi platformHost({String? system}) => switch (system ?? systemName) {
      'android' || 'ios' => RuntimeGuardHostApi(),
      _ => const UnsupportedHost(),
    };

/// True when the app runs on a platform with checks and has no list of
/// signers for it. A test gives [system], as for [platformHost].
bool isSignerListMissing(AndroidGuardConfig android, IosGuardConfig ios, {String? system}) =>
    switch (system ?? systemName) {
      'android' => android.signingCertificateHashes.isEmpty,
      'ios' => ios.teamIds.isEmpty,
      _ => false,
    };

/// The platform side on each system other than Android and iOS, where this
/// package has no checks.
/// It gives an honest "not supported" answer and never fails.
class UnsupportedHost implements RuntimeGuardHostApi {
  /// Creates the host.
  const UnsupportedHost();

  @override
  Future<List<CheckResultMessage>> runChecks(List<Threat> threats, NativeConfigMessage config) async => [
        for (final threat in threats)
          CheckResultMessage(
            threat: threat,
            state: CheckState.notSupported,
            reasons: const [platformNotSupported],
          ),
      ];

  @override
  Future<void> startMonitoring(List<Threat> threats) async {}

  @override
  Future<void> stopMonitoring() async {}

  @override
  Future<void> setTrustedTime(int serverEpochMilliseconds) async {}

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
