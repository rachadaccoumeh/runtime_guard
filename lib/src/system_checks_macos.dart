import 'dart:async';
import 'dart:ffi';
import 'dart:io';

import 'package:flutter/foundation.dart';

import 'device_record_macos.dart';
import 'device_record_rules.dart';
import 'exit_app.dart';
import 'guard_config.dart';
import 'linux_macos_native.dart';
import 'macos_computer.dart';
import 'macos_computer_rules.dart';
import 'macos_facts.dart';
import 'macos_network.dart';
import 'macos_network_rules.dart';
import 'macos_process.dart';
import 'macos_process_rules.dart';
import 'macos_protections.dart';
import 'macos_signature.dart';
import 'macos_signature_rules.dart';
import 'messages.g.dart';
import 'slow_reads.dart';
import 'system_checks.dart';
import 'system_fact.dart';
import 'system_fact_reads.dart';

/// The checks of macOS. The rules are in the files `macos_*_rules.dart`.
class MacosChecks extends SystemChecks {
  /// Creates the checks that the configuration selects.
  MacosChecks(this._config) : super(_config.checks, closesApp: _config.closeApp);

  final MacosGuardConfig _config;

  /// One for the app, because a check needs its first look at the next scan.
  static final MacFileCheck _files = MacFileCheck(_readFiles, () => _time.elapsed);
  static final Stopwatch _time = Stopwatch()..start();

  @override
  Future<SystemAnswer?> check(Threat threat, {required Duration limit}) async => switch (threat) {
        Threat.appIntegrity => await _checkIntegrity(limit),
        Threat.unofficialStore => await _checkSource(limit),
        Threat.debug => checkMacDebugger(await SlowReads.shared.run(readMacDebugger, readMacDebugger, limit: limit)),
        Threat.hooks => await _checkCode(limit),
        Threat.privilegedAccess => checkMacPrivileges(readMacPrivileges()),
        Threat.simulator => checkMacVirtualMachine(isMacVirtualMachine()),
        Threat.malware => await _checkPrograms(_config.watchedPrograms, limit),
        Threat.passcode => checkMacPassword(await SlowReads.shared.run(readMacPassword, readMacPassword, limit: limit)),
        Threat.systemVPN => checkMacRoutes(await SlowReads.shared.run(readMacRoutes, readMacRoutes, limit: limit)),
        Threat.proxy => checkMacProxy(await SlowReads.shared.run(readMacProxy, readMacProxy, limit: limit)),
        Threat.unsecureWifi => checkMacWifi(
            await SlowReads.shared.run(readMacWifiSecurity, readMacWifiSecurity, limit: limit),
          ),
        Threat.deviceBinding => await checkDeviceRecord(
            MacosDeviceRecord(),
            otherDevice: 'mac_data_from_other_device',
            unreadable: 'mac_device_record_unreadable',
            limit: limit,
          ),
        _ => null,
      };

  Future<SystemAnswer> _checkIntegrity(Duration limit) async => MacFileCheck.join(
        await _checkSigner(limit),
        // The scan ends at [limit], and the answer about the signer must be there before.
        _config.checkFiles ? await _checkFiles(limit ~/ 2) : null,
      );

  Future<SystemAnswer> _checkSigner(Duration limit) async {
    final (teams, bundles) = (_config.teamIds, _config.bundleIds);
    if (teams.isEmpty) return (state: CheckState.notSupported, reasons: const ['mac_not_configured']);
    final requirements = macSignerRequirements(teams, bundles);
    if (requirements == null) return (state: CheckState.unknown, reasons: const ['mac_bad_configuration']);
    return firstAnswer(
      'signer $teams $bundles',
      () async => checkMacSigner(await _readSignature(requirements, limit), teams),
    );
  }

  /// An error or a slow disk must not take the answer about the signer.
  static Future<SystemAnswer?> _checkFiles(Duration limit) async {
    try {
      return await _files.check(limit);
    } on Object {
      return (state: CheckState.unknown, reasons: const ['mac_files_unreadable']);
    }
  }

  // Static, because the read goes to another isolate and must not take this object with it.
  static Future<SystemAnswer> _checkPrograms(List<String> watched, Duration limit) async => checkMacPrograms(
        watched,
        watched.isEmpty
            ? null
            : await SlowReads.shared.run('programs $watched', () => readMacPrograms(watched), limit: limit),
      );

  Future<SystemAnswer> _checkSource(Duration limit) async {
    final allowed = _config.allowedSources;
    if (allowed.isEmpty) return (state: CheckState.notSupported, reasons: const ['mac_not_configured']);
    return sourceAnswer(
      (await _readSource(limit)).kind,
      allowed,
      notAllowed: 'mac_source_not_allowed',
      unreadable: 'mac_source_unreadable',
    );
  }

  Future<SystemAnswer> _checkCode(Duration limit) async => checkMacCode(
        await SlowReads.shared.run(readMacCode, readMacCode, limit: limit),
        program: Platform.resolvedExecutable.split('/').last,
        allowedLibraries: _config.allowedLibraries,
        hasInsertVariable: Platform.environment['DYLD_INSERT_LIBRARIES']?.isNotEmpty ?? false,
        // A debug build and Rosetta make code with no file. No Intel Mac was measured.
        checksMemory: kReleaseMode && Abi.current() == Abi.macosArm64,
      );

  @override
  Future<void> closeApp() => closeFlutterApp();
}

Future<MacSignature> _readSignature(Map<MacRequirement, String> requirements, Duration limit) =>
    SlowReads.shared.run('mac signature $requirements', () => readMacSignature(requirements), limit: limit);

/// The first known source. After an update of the files, macOS gives no answer.
InstallSourceMessage? _source;

Future<InstallSourceMessage> _readSource(Duration limit) async {
  final known = _source;
  if (known != null) return known;
  final source = await SlowReads.shared.run(_readSourceNow, _readSourceNow, limit: limit);
  if (source.kind != InstallSourceKind.unknown) _source = source;
  return source;
}

InstallSourceMessage _readSourceNow() {
  final bundle = macBundleOf(Platform.resolvedExecutable);
  return macInstallSource(readMacOrigin(bundle, macSourceRequirements), bundle);
}

Future<MacFiles> _readFiles(Duration limit) => SlowReads.shared.run(_readFilesNow, _readFilesNow, limit: limit);

MacFiles _readFilesNow() => readMacFiles(macBundleOf(Platform.resolvedExecutable));

/// The calls of macOS.
class MacosCalls extends SystemCalls {
  MacClipboard? _clipboard;
  MacKeyboard? _keyboard;

  @override
  Future<bool> copySensitive(String text, int expiryMilliseconds) =>
      (_clipboard ??= MacClipboard()).copy(text, Duration(milliseconds: expiryMilliseconds));

  @override
  FutureOr<bool> clearSensitiveCopy() => _clipboard?.clear() ?? false;

  @override
  bool setKeyboardProtected(bool isOn) => (_keyboard ??= MacKeyboard()).set(isOn: isOn);

  @override
  Future<Map<SystemFact, Object?>> systemFacts(Set<SystemFact> wanted) => readFacts(wanted, macosFacts);

  @override
  Future<InstallSourceMessage> installSource() => _readSource(slowCallLimit);

  @override
  Future<List<String>> appSigners() async => macSigners(await _readSignature(macTeamRequirements, slowCallLimit));

  @override
  Future<bool> protectFile(String path) => protectFileOfUser(path);

  @override
  Future<DeviceIdMessage> deviceId(String? existingId) => readDeviceId(
        MacosDeviceRecord(),
        existingId,
        otherDevice: 'mac_identifier_from_other_device',
        unreadable: 'mac_identifier_unreadable',
        fromPath: 'mac_id_from_path',
      );

  @override
  Future<void> resetDeviceBinding() => MacosDeviceRecord().reset(limit: slowCallLimit);
}
