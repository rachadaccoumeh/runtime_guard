import 'messages.g.dart';
import 'system_checks.dart';
import 'tool_library.dart';

/// The decisions about the debugger and the libraries of a Windows app. Each function gets
/// the values that `windows_process.dart` read, so a test has all cases on each computer.

/// A debugger can hide itself from the call of Windows, so clean means "none is seen now".
SystemAnswer checkWindowsDebugger({required bool isDebugged}) => isDebugged
    ? (state: CheckState.detected, reasons: const ['win_debugger'])
    : (state: CheckState.clean, reasons: const []);

/// Looks for the file name of a known tool in [libraries]. Clean means only that no known
/// name is there.
SystemAnswer checkWindowsHooks(List<String>? libraries) {
  if (libraries == null) return (state: CheckState.unknown, reasons: const ['win_library_list_unreadable']);
  final tools = {
    for (final name in libraries)
      if (isToolLibrary(name)) 'win_tool_library:$name',
  };
  return (state: tools.isEmpty ? CheckState.clean : CheckState.detected, reasons: [...tools.take(maxNames)]);
}
