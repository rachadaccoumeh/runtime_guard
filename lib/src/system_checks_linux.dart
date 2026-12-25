import 'dart:io';

import 'device_record_linux.dart';
import 'device_record_rules.dart';
import 'exit_app.dart';
import 'guard_config.dart';
import 'linux_computer.dart';
import 'linux_computer_rules.dart';
import 'linux_facts.dart';
import 'linux_macos_native.dart';
import 'linux_network.dart';
import 'linux_network_rules.dart';
import 'linux_package.dart';
import 'linux_package_rules.dart';
import 'linux_process.dart';
import 'linux_process_rules.dart';
import 'linux_protections.dart';
import 'messages.g.dart';
import 'slow_reads.dart';
import 'system_checks.dart';
import 'system_fact.dart';
import 'system_fact_reads.dart';

/// The checks of Linux. The rules are in the files `linux_*_rules.dart`.
class LinuxChecks extends SystemChecks {
  /// Creates the checks that the configuration selects.
  LinuxChecks(this._config) : super(_config.checks, closesApp: _config.closeApp);

  final LinuxGuardConfig _config;

  @override
  Future<SystemAnswer?> check(Threat threat, {required Duration limit}) async => switch (threat) {
        Threat.appIntegrity => _config.packageNames.isEmpty
            ? _notConfigured
            : checkLinuxPackage(await _readPackage(limit), _config.packageNames),
        Threat.unofficialStore => await _checkSource(limit),
        Threat.debug => checkLinuxTracer(
            await SlowReads.shared.run(_readTracerNow, _readTracerNow, limit: limit),
          ),
        Threat.hooks => checkLinuxHooks(await SlowReads.shared.run(readLinuxCode, readLinuxCode, limit: limit)),
        Threat.privilegedAccess => checkLinuxUser(
            await SlowReads.shared.run(readLinuxUser, readLinuxUser, limit: limit),
          ),
        Threat.simulator => checkLinuxHardware(
            await SlowReads.shared.run(_readHardwareNow, _readHardwareNow, limit: limit),
          ),
        Threat.systemVPN => checkLinuxRoutes(
            await SlowReads.shared.run(readLinuxRoutes, readLinuxRoutes, limit: limit),
          ),
        Threat.proxy => checkLinuxProxy(Platform.environment),
        Threat.deviceBinding => await checkDeviceRecord(
            LinuxDeviceRecord(),
            otherDevice: 'linux_data_from_other_device',
            unreadable: 'linux_device_record_unreadable',
            limit: limit,
          ),
        _ => null,
      };

  Future<SystemAnswer> _checkSource(Duration limit) async {
    final allowed = _config.allowedSources;
    if (allowed.isEmpty) return _notConfigured;
    return sourceAnswer(
      linuxInstallSource(await _readPackage(limit)).kind,
      allowed,
      notAllowed: 'linux_source_not_allowed',
      unreadable: 'linux_source_unreadable',
    );
  }

  static const SystemAnswer _notConfigured = (state: CheckState.notSupported, reasons: ['linux_not_configured']);

  @override
  Future<void> closeApp() => closeFlutterApp();
}

Future<LinuxPackage> _readPackage(Duration limit) =>
    SlowReads.shared.run(_readPackageNow, _readPackageNow, limit: limit);

LinuxPackage _readPackageNow() =>
    readLinuxPackage(Platform.resolvedExecutable, environment: Platform.environment);

LinuxTracer _readTracerNow() => readLinuxTracer(Platform.resolvedExecutable, environment: Platform.environment);

LinuxHardware _readHardwareNow() =>
    readLinuxHardware(Platform.resolvedExecutable, environment: Platform.environment);

/// The calls of Linux.
class LinuxCalls extends SystemCalls {
  @override
  bool hardenProcess() => limitLinuxCoreFile();

  @override
  Future<Map<SystemFact, Object?>> systemFacts(Set<SystemFact> wanted) =>
      readFacts(wanted, linuxFacts, inMain: linuxFactsInMain);

  @override
  Future<InstallSourceMessage> installSource() async => linuxInstallSource(await _readPackage(slowCallLimit));

  @override
  Future<bool> protectFile(String path) => protectFileOfUser(path);

  @override
  Future<DeviceIdMessage> deviceId(String? existingId) => readDeviceId(
        LinuxDeviceRecord(),
        existingId,
        otherDevice: 'linux_identifier_from_other_device',
        unreadable: 'linux_identifier_unreadable',
        fromPath: 'linux_id_from_path',
      );

  @override
  Future<void> resetDeviceBinding() => LinuxDeviceRecord().reset(limit: slowCallLimit);
}
