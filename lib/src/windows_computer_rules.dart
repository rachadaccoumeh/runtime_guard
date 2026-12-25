import 'messages.g.dart';
import 'system_checks.dart';
import 'virtual_machine.dart';
import 'windows_computer.dart';

/// The decisions about the rights of the app and the state of the Windows computer. Each
/// function gets the values that `windows_computer.dart` read, so a test has all cases on
/// each computer.

/// Clean says nothing about the user, who can still be an administrator.
SystemAnswer checkWindowsElevation(bool? isElevated) => switch (isElevated) {
      true => (state: CheckState.detected, reasons: const ['win_process_elevated']),
      false => (state: CheckState.clean, reasons: const []),
      null => (state: CheckState.unknown, reasons: const ['win_token_unreadable']),
    };

/// Looks at the bits of the start state. A changed Windows can give a false answer.
SystemAnswer checkWindowsBoot(int? options) {
  if (options == null) return (state: CheckState.unknown, reasons: const ['win_boot_state_unreadable']);
  final signs = [
    if (options & 0x02 != 0) 'win_test_signing',
    if (options & 0x80 != 0) 'win_kernel_debugger',
    if (options & 0x01 == 0) 'win_code_integrity_off',
  ];
  return (state: signs.isEmpty ? CheckState.clean : CheckState.detected, reasons: signs);
}

/// Looks for the names of a virtual machine. [user] is the name of the account, which is
/// always the same in the Windows Sandbox.
SystemAnswer checkWindowsHardware(WindowsHardware hardware, {required String? user}) {
  final values = [?hardware.maker, ?hardware.product, ?hardware.firmware];
  final machine =
      virtualMachineIn(values) ?? (values.any((value) => value.startsWith('Amazon EC2')) ? 'cloud' : null);
  final signs = [
    if (machine != null) 'win_virtual_machine:$machine',
    if (user == 'WDAGUtilityAccount') 'win_windows_sandbox',
  ];
  if (signs.isNotEmpty) return (state: CheckState.detected, reasons: signs);
  // Hyper-V needs both names, so with only one of them nobody knows the answer.
  return hardware.maker == null || hardware.product == null
      ? (state: CheckState.unknown, reasons: const ['win_hardware_name_unreadable'])
      : (state: CheckState.clean, reasons: const []);
}

/// Reports the programs of the own list [watched] that run. [programs] is null when the
/// list is empty.
SystemAnswer checkWindowsPrograms(List<String> watched, WindowsPrograms? programs) => switch (programs) {
      _ when watched.isEmpty => (state: CheckState.notSupported, reasons: const ['win_not_configured']),
      (isContained: true, running: _) => (state: CheckState.notSupported, reasons: const ['win_app_container']),
      (isContained: _, :final running?) => (
          state: running.isEmpty ? CheckState.clean : CheckState.detected,
          reasons: [for (final name in running) 'win_watched_program:$name'],
        ),
      _ => (state: CheckState.unknown, reasons: const ['win_program_list_unreadable']),
    };
