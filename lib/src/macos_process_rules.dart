import 'macos_process.dart';
import 'messages.g.dart';
import 'system_checks.dart';
import 'tool_library.dart';

/// The decisions about the debugger and the code in a macOS app. Each function gets the
/// values that `macos_process.dart` read, so a test has all cases on each computer.

/// Compares the two marks of macOS. The one for a past debugger stays until the app ends.
SystemAnswer checkMacDebugger(MacDebugger read) {
  final (:isTraced, :wasDebugged) = read;
  final signs = [if (isTraced ?? false) 'mac_traced', if (wasDebugged ?? false) 'mac_was_debugged'];
  if (signs.isNotEmpty) return (state: CheckState.detected, reasons: signs);
  return isTraced == null || wasDebugged == null
      ? (state: CheckState.unknown, reasons: const ['mac_process_info_unavailable'])
      : (state: CheckState.clean, reasons: const []);
}

/// Looks for code that is not from the app and not from the system. [program] is the file
/// name of the main program. [checksMemory] is true only where a clean app has no code
/// without a file: a Flutter release build on Apple silicon, without Rosetta.
///
/// Clean means only that nothing of this was found.
SystemAnswer checkMacCode(
  MacCode? code, {
  required String program,
  required List<String> allowedLibraries,
  required bool hasInsertVariable,
  required bool checksMemory,
}) {
  final paths = code?.paths ?? const [];
  final foreign = foreignMacPaths(paths, program);
  final names = {
    // A changed copy can have the tool in its own folder, so first look at all files.
    for (final path in paths)
      if (isToolLibrary(macFileName(path))) 'mac_hook_tool:${macFileName(path)}',
    for (final path in foreign ?? const <String>[])
      if (!isToolLibrary(macFileName(path)) && !allowedLibraries.contains(macFileName(path)))
        'mac_library_outside_app:${macFileName(path)}',
  };
  final signs = [
    ...names.take(maxNames),
    if (checksMemory && (code?.hasUnnamed ?? false)) 'mac_unnamed_executable_memory',
    if (hasInsertVariable) 'mac_library_insert_variable',
  ];
  if (signs.isNotEmpty) return (state: CheckState.detected, reasons: signs);
  return foreign == null
      ? (state: CheckState.unknown, reasons: const ['mac_library_list_unreadable'])
      : (state: CheckState.clean, reasons: const []);
}
