import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import 'messages.g.dart';

/// The reason of each answer on a platform that has no checks.
const String platformNotSupported = 'platform_not_supported';

/// The platform side for the platform that the app runs on.
RuntimeGuardHostApi platformHost() {
  // In a browser, defaultTargetPlatform is the system of the browser.
  if (kIsWeb) return const UnsupportedHost();
  return switch (defaultTargetPlatform) {
    TargetPlatform.android || TargetPlatform.iOS => RuntimeGuardHostApi(),
    _ => const UnsupportedHost(),
  };
}

/// The platform side on web and desktop, where this package has no checks.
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
