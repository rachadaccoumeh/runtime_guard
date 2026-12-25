import 'macos_computer.dart';
import 'messages.g.dart';
import 'system_checks.dart';

/// The decisions about the rights of the app and the state of the Mac. Each function gets
/// the values that `macos_computer.dart` read, so a test has all cases on each computer.

/// Looks for the root user and for a macOS that somebody started with less protection.
///
/// Clean does not say that System Integrity Protection is on. The information reason
/// `mac_sip_not_checked` tells it in each build that did not read it.
SystemAnswer checkMacPrivileges(MacPrivileges read) {
  final (:isRoot, :bootArguments, :protection) = read;
  final arguments = {
    for (final argument in (bootArguments ?? '').split(RegExp(r'\s+')))
      if (!RegExp(r'=(0x)?0+$').hasMatch(argument)) argument.split('=').first,
  };
  final signs = [
    if (isRoot) 'mac_running_as_root',
    for (final name in _dangerousArguments)
      if (arguments.contains(name)) 'mac_boot_argument:$name',
    if (protection != null && protection & _allowsDebugger != 0) 'mac_sip_debug_off',
    if (protection != null && protection & _otherParts != 0) 'mac_sip_partial',
  ];
  if (signs.isNotEmpty) return (state: CheckState.detected, reasons: signs);
  return bootArguments == null
      ? (state: CheckState.unknown, reasons: const ['mac_boot_arguments_unreadable'])
      : (state: CheckState.clean, reasons: [if (protection == null) 'mac_sip_not_checked']);
}

/// They turn off the test of signatures. `cs_debug` only changes a log.
const List<String> _dangerousArguments = [
  'amfi_get_out_of_my_way',
  'amfi_allow_any_signature',
  'amfi_unrestrict_task_for_pid',
  'cs_enforcement_disable',
];

const int _allowsDebugger = 0x4; // CSR_ALLOW_TASK_FOR_PID

/// Kernel extensions, system files, kernel debugger, DTrace, NVRAM, kernel extensions with
/// no permission, programs with no permission, and a changed system volume.
const int _otherParts = 0x1 | 0x2 | 0x8 | 0x20 | 0x40 | 0x200 | 0x400 | 0x800;

/// A virtual machine that hides itself is not found.
SystemAnswer checkMacVirtualMachine(bool? isVirtual) => switch (isVirtual) {
      true => (state: CheckState.detected, reasons: const ['mac_virtual_machine']),
      false => (state: CheckState.clean, reasons: const []),
      null => (state: CheckState.unknown, reasons: const ['mac_vm_state_unavailable']),
    };

/// Reports the programs of the own list [watched] that run.
SystemAnswer checkMacPrograms(List<String> watched, List<String>? running) {
  if (watched.isEmpty) return (state: CheckState.notSupported, reasons: const ['mac_not_configured']);
  if (running == null) return (state: CheckState.unknown, reasons: const ['mac_program_list_unreadable']);
  return (
    state: running.isEmpty ? CheckState.clean : CheckState.detected,
    reasons: [for (final id in running) 'mac_watched_program:$id'],
  );
}

/// A password does not prove that the screen locks. In a restricted process macOS gives
/// another code, so only one code means "no password".
SystemAnswer checkMacPassword(int? code) => switch (code) {
      0 => (state: CheckState.clean, reasons: const []),
      -5 => (state: CheckState.detected, reasons: const ['mac_no_password']), // kLAErrorPasscodeNotSet
      _ => (state: CheckState.unknown, reasons: const ['mac_password_state_unavailable']),
    };
