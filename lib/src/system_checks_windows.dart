import 'dart:async';
import 'dart:io';

import 'package:flutter/widgets.dart';

import 'device_record_rules.dart';
import 'device_record_windows.dart';
import 'guard_config.dart';
import 'messages.g.dart';
import 'slow_reads.dart';
import 'system_checks.dart';
import 'system_fact.dart';
import 'system_fact_reads.dart';
import 'windows_computer.dart';
import 'windows_computer_rules.dart';
import 'windows_facts.dart';
import 'windows_network.dart';
import 'windows_network_rules.dart';
import 'windows_process.dart';
import 'windows_process_rules.dart';
import 'windows_protections.dart';
import 'windows_signature.dart';
import 'windows_signature_rules.dart';

/// The checks of Windows. The rules are in the files `windows_*_rules.dart`.
class WindowsChecks extends SystemChecks {
  /// Creates the checks that the configuration selects.
  WindowsChecks(this._config) : super(_config.checks, closesApp: _config.closeApp);

  final WindowsGuardConfig _config;

  @override
  Future<SystemAnswer?> check(Threat threat, {required Duration limit}) async => switch (threat) {
        Threat.appIntegrity => await _checkSigner(limit),
        Threat.unofficialStore => await _checkSource(limit),
        Threat.debug => checkWindowsDebugger(isDebugged: hasWindowsDebugger()),
        Threat.hooks => await _checkHooks(limit),
        Threat.privilegedAccess => checkWindowsElevation(isWindowsElevated()),
        Threat.bootloader => checkWindowsBoot(readWindowsBoot()),
        Threat.simulator => checkWindowsHardware(
            await SlowReads.shared.run(readWindowsHardware, readWindowsHardware, limit: limit),
            user: Platform.environment['USERNAME'],
          ),
        Threat.malware => await _checkPrograms(_config.watchedPrograms, limit),
        Threat.systemVPN => checkWindowsRoutes(
            await SlowReads.shared.run(readWindowsRoutes, readWindowsRoutes, limit: limit),
          ),
        Threat.proxy => checkWindowsProxy(
            await SlowReads.shared.run(readWindowsProxy, readWindowsProxy, limit: limit),
            Platform.environment,
          ),
        Threat.deviceBinding => await checkDeviceRecord(
            WindowsDeviceRecord(),
            otherDevice: 'win_data_from_other_device',
            unreadable: 'win_device_record_unreadable',
            limit: limit,
          ),
        _ => null,
      };

  Future<SystemAnswer> _checkHooks(Duration limit) async {
    final (libraries, unlisted) = await SlowReads.shared.run(_readLibraries, _readLibraries, limit: limit);
    return checkWindowsHooks(libraries, unlisted);
  }

  Future<SystemAnswer> _checkSigner(Duration limit) async {
    final signers = _config.signers;
    if (signers.isEmpty) return _notConfigured;
    return firstAnswer('signer $signers', () async => checkWindowsSigner(await _readCopy(limit), signers));
  }

  Future<SystemAnswer> _checkSource(Duration limit) async {
    final allowed = _config.allowedSources;
    return allowed.isEmpty ? _notConfigured : checkWindowsSource(await _readSource(limit), allowed);
  }

  // Static, because the read goes to another isolate and must not take this object with it.
  static Future<SystemAnswer> _checkPrograms(List<String> watched, Duration limit) async => checkWindowsPrograms(
        watched,
        watched.isEmpty
            ? null
            : await SlowReads.shared.run('programs $watched', () => readWindowsPrograms(watched), limit: limit),
      );

  static const SystemAnswer _notConfigured = (state: CheckState.notSupported, reasons: ['win_not_configured']);

  @override
  Future<void> closeApp() => closeWindowsApp();
}

(List<String>?, List<String>?) _readLibraries() => (readWindowsLibraries(), readUnlistedWindowsLibraries());

Future<WindowsCopy> _readCopy(Duration limit) => SlowReads.shared.run(_readCopyNow, _readCopyNow, limit: limit);

WindowsCopy _readCopyNow() => readWindowsCopy(Platform.resolvedExecutable);

Future<InstallSourceMessage> _readSource(Duration limit) async =>
    windowsInstallSource(await SlowReads.shared.run(readWindowsOrigin, readWindowsOrigin, limit: limit));

/// The calls of Windows.
class WindowsCalls extends SystemCalls {
  WindowsClipboard? _clipboard;
  WindowsCaptureBlock? _captureBlock;
  AppLifecycleListener? _resumed;

  @override
  bool setScreenCaptureBlocked(bool blocked) {
    final block = _captureBlock ??= WindowsCaptureBlock();
    final isApplied = block.set(isOn: blocked);
    // Also for an app that does not start the guard.
    _resumed ??= AppLifecycleListener(onResume: block.renew);
    return isApplied;
  }

  @override
  void renewCaptureBlock() => _captureBlock?.renew();

  @override
  Future<bool> copySensitive(String text, int expiryMilliseconds) =>
      (_clipboard ??= WindowsClipboard()).copy(text, Duration(milliseconds: expiryMilliseconds));

  @override
  FutureOr<bool> clearSensitiveCopy() => _clipboard?.clear() ?? false;

  @override
  bool hardenProcess() => hardenWindowsProcess();

  @override
  Future<bool?> isLocked() =>
      SlowReads.shared.run(isWindowsLocked, isWindowsLocked, limit: const Duration(seconds: 5));

  @override
  Future<Map<SystemFact, Object?>> systemFacts(Set<SystemFact> wanted) => readFacts(wanted, windowsFacts);

  @override
  Future<InstallSourceMessage> installSource() => _readSource(slowCallLimit);

  @override
  Future<List<String>> appSigners() async => windowsSigners(await _readCopy(slowCallLimit));

  @override
  Future<DeviceIdMessage> deviceId(String? existingId) => readDeviceId(
        WindowsDeviceRecord(),
        existingId,
        otherDevice: 'win_identifier_from_other_device',
        unreadable: 'win_identifier_unreadable',
        fromPath: 'win_id_from_path',
      );

  @override
  Future<void> resetDeviceBinding() => WindowsDeviceRecord().reset(limit: slowCallLimit);
}
