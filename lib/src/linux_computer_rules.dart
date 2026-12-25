import 'linux_computer.dart';
import 'messages.g.dart';
import 'system_checks.dart';
import 'virtual_machine.dart';

/// The decisions about the user of the app and the Linux computer. Each function gets the
/// values that `linux_computer.dart` read, so a test has all cases on each computer.

/// Finds an app that runs with all rights on the computer. In a container the number 0 is
/// a normal user, and only the full map is the one of the computer itself.
///
/// Clean says nothing about the user, who can still use `sudo`.
SystemAnswer checkLinuxUser(LinuxUser read) => switch (read) {
      (:final user?, map: _) when user != 0 => (state: CheckState.clean, reasons: const []),
      (user: 0, :final map?) when map.trim().isNotEmpty =>
        map.trim().split(RegExp(r'\s+')).join(' ') == '0 0 4294967295'
          ? (state: CheckState.detected, reasons: const ['linux_runs_as_root'])
          : (state: CheckState.clean, reasons: const []),
      _ => (state: CheckState.unknown, reasons: const ['linux_status_unreadable']),
    };

/// Looks for the names of a virtual machine and for the Linux of Windows (WSL). A computer
/// with an ARM processor often has no such names.
SystemAnswer checkLinuxHardware(LinuxHardware read) {
  final machine = virtualMachineIn([...read.names.nonNulls]);
  final signs = [
    if (machine != null) 'linux_virtual_machine:$machine',
    if (read.release.toLowerCase().contains('microsoft')) 'linux_wsl',
  ];
  if (signs.isNotEmpty) return (state: CheckState.detected, reasons: signs);
  if (read.names.isNotEmpty && !read.names.contains(null)) return (state: CheckState.clean, reasons: const []);
  if (!read.hasFolder) return (state: CheckState.notSupported, reasons: const ['linux_no_dmi']);
  return read.isSnap
      ? (state: CheckState.notSupported, reasons: const ['linux_sandbox'])
      : (state: CheckState.unknown, reasons: const ['linux_dmi_unreadable']);
}
