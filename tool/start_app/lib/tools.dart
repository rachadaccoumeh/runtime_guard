import 'dart:ffi';
import 'dart:io';

import 'package:runtime_guard/runtime_guard.dart';

import 'own_copy.dart';

/// Prints the answers of `debug` and `hooks`, and prints one again each time it changes:
///
/// - `START_APP_LIBRARY`: a library that the app opens after the first answers.
/// - `START_APP_ALLOWED`: a file name for `allowedLibraries`.
/// - `START_APP_WAIT`: a number of seconds. The app scans all the time, so that a script
///   can attach a tool.
///
/// The scripts `tools_*` in this folder compare the lines.
Future<bool> watchesTools(void Function(String name, Object? value) print) async {
  final guard = RuntimeGuard.instance;
  final last = <Threat, String>{};
  Future<void> show(Iterable<ThreatResult> results) async {
    for (final result in results) {
      final answer = [result.state.name, ...result.reasons].join(' ');
      if (last[result.threat] == answer) continue;
      last[result.threat] = answer;
      print(result.threat.name, answer);
    }
    // The script reads a line while the app runs.
    if (settings['START_APP_LOG'] == null) await stdout.flush();
  }

  const checks = {Threat.debug, Threat.hooks};
  await guard.start(RuntimeGuardConfig(
    checks: {for (final threat in checks) threat: ThreatAction.report},
    enforce: false,
    windows: const WindowsGuardConfig(checks: checks),
    macos: MacosGuardConfig(checks: checks, allowedLibraries: [settings['START_APP_ALLOWED'] ?? '']),
    linux: const LinuxGuardConfig(checks: checks),
  ));
  print('process', pid);
  await show(guard.latestResults.values);
  if (settings['START_APP_LIBRARY'] case final path?) {
    DynamicLibrary.open(path);
    print('opened', path.split(RegExp(r'[/\\]')).last);
    await show(await guard.scan());
  }
  final seconds = int.tryParse(settings['START_APP_WAIT'] ?? '') ?? 0;
  final watch = Stopwatch()..start();
  while (watch.elapsed.inSeconds < seconds) {
    await Future<void>.delayed(const Duration(milliseconds: 200));
    await show(await guard.scan());
  }
  return true;
}
