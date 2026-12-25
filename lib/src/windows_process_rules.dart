import 'messages.g.dart';
import 'system_checks.dart';
import 'tool_library.dart';

/// The decisions about the debugger and the libraries of a Windows app. Each function gets
/// the values that `windows_process.dart` read, so a test has all cases on each computer.

/// A debugger can hide itself from the call of Windows, so clean means "none is seen now".
SystemAnswer checkWindowsDebugger({required bool isDebugged}) => isDebugged
    ? (state: CheckState.detected, reasons: const ['win_debugger'])
    : (state: CheckState.clean, reasons: const []);

/// Looks for the file name of a known tool in [libraries], and reports each one of
/// [unlisted]. A null list was not readable. Clean means only that no known sign is there.
SystemAnswer checkWindowsHooks(List<String>? libraries, List<String>? unlisted) {
  final signs = {
    for (final name in [...?libraries, ...?unlisted])
      if (isToolLibrary(name)) 'win_tool_library:$name',
    for (final name in unlisted ?? const <String>[]) name.isEmpty ? 'win_unlisted_library' : 'win_unlisted_library:$name',
  };
  if (signs.isNotEmpty) return (state: CheckState.detected, reasons: [...signs.take(maxNames)]);
  return libraries == null || unlisted == null
      ? (state: CheckState.unknown, reasons: const ['win_library_list_unreadable'])
      : (state: CheckState.clean, reasons: const []);
}
