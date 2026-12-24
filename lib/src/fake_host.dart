import 'package:flutter/services.dart';

import 'messages.g.dart';

/// A platform side for tests, also for `testing.dart`: it returns prepared
/// results and records each call. The library `runtime_guard.dart` must not
/// import it, so that it is not in a release app.
class FakeHost implements RuntimeGuardHostApi {
  /// The state that a scan returns for each threat. The default is clean.
  final Map<Threat, CheckState> states = {};

  /// The reasons of each threat. The default for a detected threat is
  /// `test_signal`, and no reason for the other states.
  final Map<Threat, List<String>> reasons = {};

  /// The threats of each call, in call order. A scan makes one call for each check.
  final List<List<Threat>> scans = [];

  /// All threats that the scans asked for.
  List<Threat> get scannedThreats => scans.expand((threats) => threats).toList();
  List<Threat> monitored = [];
  int closeCalls = 0;
  int? trustedTime;
  int bindingResets = 0;

  /// What the protection calls give.
  bool protects = true;

  /// The value of each capture block call, in call order.
  final List<bool> captureBlocks = [];

  /// The text and the expiry in milliseconds of the last sensitive copy.
  (String, int)? sensitiveCopy;

  /// How long a check takes.
  Duration scanDelay = Duration.zero;

  /// When not empty, only these checks take [scanDelay].
  final Set<Threat> slowThreats = {};

  /// When set, a scan fails with this error.
  Exception? scanError;

  /// When set, a protection call fails with this error.
  Exception? protectionError;

  /// What the install source call returns.
  InstallSourceMessage installSourceAnswer = InstallSourceMessage(kind: InstallSourceKind.unknown, signals: []);

  /// When set, the install source call fails with this error.
  Exception? installSourceError;

  /// What the device id call returns.
  DeviceIdMessage deviceIdAnswer = DeviceIdMessage(kind: DeviceIdKind.unknown, signals: []);

  /// When set, the device id call fails with this error.
  Exception? deviceIdError;

  /// The identifier that the app gave on each device id call.
  final List<String?> deviceIdRequests = [];

  /// The configuration of the last scan.
  NativeConfigMessage? lastConfig;

  @override
  Future<List<CheckResultMessage>> runChecks(List<Threat> threats, NativeConfigMessage config) async {
    lastConfig = config;
    scans.add(threats);
    final isSlow = slowThreats.isEmpty || threats.any(slowThreats.contains);
    if (isSlow && scanDelay > Duration.zero) await Future<void>.delayed(scanDelay);
    final error = scanError;
    if (error != null) throw error;
    return [
      for (final threat in threats)
        CheckResultMessage(
          threat: threat,
          state: states[threat] ?? CheckState.clean,
          reasons: reasons[threat] ?? [if (states[threat] == CheckState.detected) 'test_signal'],
        ),
    ];
  }

  @override
  Future<void> startMonitoring(List<Threat> threats) async => monitored = threats;

  @override
  Future<void> stopMonitoring() async => monitored = [];

  @override
  Future<void> setTrustedTime(int serverEpochMilliseconds) async => trustedTime = serverEpochMilliseconds;

  @override
  Future<bool> setScreenCaptureBlocked(bool blocked) async {
    final error = protectionError;
    if (error != null) throw error;
    captureBlocks.add(blocked);
    return protects;
  }

  @override
  Future<bool> setOverlayWindowsBlocked(bool blocked) async => protects;

  @override
  Future<bool> setScreenControlBlocked(bool blocked) async => false;

  @override
  Future<bool> setAppSwitcherCovered(bool covered) async => protects;

  @override
  Future<bool> copySensitive(String text, int expiryMilliseconds) async {
    final error = protectionError;
    if (error != null) throw error;
    if (protects) sensitiveCopy = (text, expiryMilliseconds);
    return protects;
  }

  @override
  Future<void> resetDeviceBinding() async => bindingResets++;

  @override
  Future<void> closeApp() async => closeCalls++;

  @override
  Future<InstallSourceMessage> installSource() async {
    final error = installSourceError;
    if (error != null) throw error;
    return installSourceAnswer;
  }

  @override
  Future<DeviceIdMessage> deviceId(String? existingId) async {
    deviceIdRequests.add(existingId);
    final error = deviceIdError;
    if (error != null) throw error;
    return deviceIdAnswer;
  }

  /// What the installed app call returns. Null means "not installed".
  InstalledAppMessage? installedAppAnswer;

  /// When set, the installed app call fails with this error.
  Exception? installedAppError;

  @override
  Future<InstalledAppMessage?> installedApp(String packageName) async {
    final error = installedAppError;
    if (error != null) throw error;
    return installedAppAnswer;
  }

  @override
  // ignore: non_constant_identifier_names
  BinaryMessenger? get pigeonVar_binaryMessenger => null;

  @override
  // ignore: non_constant_identifier_names
  String get pigeonVar_messageChannelSuffix => '';

  /// What the app signers call returns.
  List<String> appSignersAnswer = [];

  @override
  Future<List<String>> appSigners() async => appSignersAnswer;
}
