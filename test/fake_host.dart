import 'package:flutter/services.dart';
import 'package:runtime_guard/src/messages.g.dart';

/// A platform side that returns prepared results and records each call.
class FakeHost implements RuntimeGuardHostApi {
  /// The state that a scan returns for each threat. The default is clean.
  final Map<Threat, CheckState> states = {};

  final List<List<Threat>> scans = [];
  List<Threat> monitored = [];
  int closeCalls = 0;
  int? trustedTime;

  @override
  Future<List<CheckResultMessage>> runChecks(List<Threat> threats, NativeConfigMessage config) async {
    scans.add(threats);
    return [
      for (final threat in threats)
        CheckResultMessage(
          threat: threat,
          state: states[threat] ?? CheckState.clean,
          reasons: states[threat] == CheckState.detected ? ['test_signal'] : [],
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
  Future<bool> setScreenCaptureBlocked(bool blocked) async => true;

  @override
  Future<bool> setOverlayWindowsBlocked(bool blocked) async => true;

  @override
  Future<bool> setScreenControlBlocked(bool blocked) async => false;

  @override
  Future<void> closeApp() async => closeCalls++;

  @override
  // ignore: non_constant_identifier_names
  BinaryMessenger? get pigeonVar_binaryMessenger => null;

  @override
  // ignore: non_constant_identifier_names
  String get pigeonVar_messageChannelSuffix => '';
}
