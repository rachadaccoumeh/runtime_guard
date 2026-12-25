import 'linux_process.dart';
import 'messages.g.dart';
import 'system_checks.dart';
import 'tool_library.dart';

/// The decisions about the debugger and the libraries of a Linux app. Each function gets
/// the values that `linux_process.dart` read, so a test has all cases on each computer.

/// The namespace that Linux itself makes at its start. In another one, a debugger outside
/// has the number 0.
const String _firstNamespace = 'pid:[4026531836]';

/// Clean means "no debugger now", and only where the app could see it.
SystemAnswer checkLinuxTracer(LinuxTracer read) => switch (read) {
      (tracer: null, namespace: _, sandbox: _) => (
          state: CheckState.unknown,
          reasons: const ['linux_status_unreadable'],
        ),
      (:final tracer?, namespace: _, sandbox: _) when tracer != 0 => (
          state: CheckState.detected,
          reasons: const ['linux_tracer'],
        ),
      (tracer: _, namespace: _firstNamespace, sandbox: LinuxSandbox.snap || LinuxSandbox.none) => (
          state: CheckState.clean,
          reasons: const [],
        ),
      (tracer: _, namespace: null, sandbox: LinuxSandbox.none) => (
          state: CheckState.unknown,
          reasons: const ['linux_namespace_unreadable'],
        ),
      _ => (state: CheckState.notSupported, reasons: const ['linux_tracer_hidden_by_sandbox']),
    };

/// Looks for the names of a known tool. Clean means only that no known name is there: the
/// tool can hide its threads, so the libraries are the main read.
SystemAnswer checkLinuxHooks(LinuxCode code) {
  final (:libraries, :threads) = code;
  final tools = [
    for (final name in libraries ?? const <String>{})
      if (isToolLibrary(name)) 'linux_hook_library:$name',
    for (final name in threads ?? const <String>{})
      if (name == 'gum-js-loop' || name.startsWith('frida-')) 'linux_hook_thread:$name',
  ];
  if (tools.isNotEmpty) return (state: CheckState.detected, reasons: [...tools.take(maxNames)]);
  final failed = [
    if (libraries == null) 'linux_maps_unreadable',
    if (threads == null) 'linux_threads_unreadable',
  ];
  return (state: failed.isEmpty ? CheckState.clean : CheckState.unknown, reasons: failed);
}
