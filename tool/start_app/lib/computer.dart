import 'dart:io';

import 'package:runtime_guard/runtime_guard.dart';
// ignore_for_file: implementation_imports
import 'package:runtime_guard/src/linux_computer.dart';
import 'package:runtime_guard/src/linux_network.dart';
import 'package:runtime_guard/src/macos_computer.dart';
import 'package:runtime_guard/src/macos_network.dart';
import 'package:runtime_guard/src/windows_computer.dart';
import 'package:runtime_guard/src/windows_network.dart';

import 'own_copy.dart';

/// Prints the values that the package reads about the computer and its network, and the
/// answers of these checks. `START_APP_WATCHED` has the names for `watchedPrograms`, with
/// `|` between them.
///
/// The scripts `computer_*` in this folder change one setting and compare the lines with
/// the answer of a tool of the system. A look at a value never prints an address, but the
/// lines name the hardware.
Future<bool> readsComputer(void Function(String name, Object? value) print) async {
  // One line for each value, so a failed one does not hide the others.
  final raw = <String, Future<Object?> Function()>{
    if (Platform.isWindows) ...{
      'elevated': () async => isWindowsElevated(),
      'app_container': () async => isInWindowsAppContainer(),
      'boot': () async => readWindowsBoot(),
      'hardware': () async => readWindowsHardware(),
      'routes': () async => readWindowsRoutes(),
      'proxy_settings': () async => readWindowsProxy(),
    },
    if (Platform.isMacOS) ...{
      'privileges': () async => readMacPrivileges(),
      'virtual': () async => isMacVirtualMachine(),
      'password': () async => readMacPassword(),
      'routes': () async => readMacRoutes(),
      'proxy_settings': () async => readMacProxy(),
      'wifi': () async => readMacWifiSecurity(),
    },
    if (Platform.isLinux) ...{
      'user': () async => readLinuxUser(),
      'hardware': () async => readLinuxHardware(Platform.resolvedExecutable, environment: const {}),
      'routes': () async => [for (final route in await readLinuxRoutes()) route.name],
    },
  };
  for (final MapEntry(:key, :value) in raw.entries) {
    try {
      print('raw $key', '${await value()}');
    } on Object catch (error) {
      print('raw $key', 'failed: $error');
    }
  }

  const checks = {
    Threat.privilegedAccess,
    Threat.simulator,
    Threat.bootloader,
    Threat.passcode,
    Threat.malware,
    Threat.systemVPN,
    Threat.proxy,
    Threat.unsecureWifi,
  };
  final watched = [
    for (final name in (settings['START_APP_WATCHED'] ?? '').split('|'))
      if (name.isNotEmpty) name,
  ];
  final results = await RuntimeGuard.instance.start(RuntimeGuardConfig(
    checks: {for (final threat in checks) threat: ThreatAction.report},
    enforce: false,
    windows: WindowsGuardConfig(checks: checks, watchedPrograms: watched),
    macos: MacosGuardConfig(checks: checks, watchedPrograms: watched),
    linux: const LinuxGuardConfig(checks: checks),
  ));
  for (final result in results) {
    print(result.threat.name, [result.state.name, ...result.reasons].join(' '));
  }
  return results.length == checks.length;
}
