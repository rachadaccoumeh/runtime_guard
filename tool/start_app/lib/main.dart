import 'dart:io';

import 'package:flutter/widgets.dart';
import 'package:runtime_guard/runtime_guard.dart';

/// Starts the strictest configuration on a system with no checks, prints each
/// result and ends with exit code 0 only when nothing blocks the app.
///
/// Build it with `--obfuscate`: without it, `dart_not_obfuscated` blocks the
/// app by design.
Future<void> main() async {
  runApp(const RuntimeGuardScope(child: SizedBox.expand()));
  var passed = false;
  try {
    passed = await _startsWithNoBlock();
  } on Object catch (error, stack) {
    stdout.writeln('$error\n$stack');
  }
  stdout.writeln(passed ? 'START_APP_OK' : 'START_APP_FAILED');
  await stdout.flush();
  exit(passed ? 0 : 1);
}

Future<bool> _startsWithNoBlock() async {
  final guard = RuntimeGuard.instance;
  final all = Threat.values.toSet();
  await guard.start(
    RuntimeGuardConfig(
      checks: {for (final threat in all) threat: ThreatAction.close},
      enforce: true,
      unknownIsThreat: all,
      strictThreats: all,
    ),
  );
  final results = guard.latestResults;
  for (final result in results.values) {
    stdout.writeln('${result.threat.name}: ${result.state.name} ${result.reasons}');
  }
  final blocking = guard.blockingThreats.value;
  stdout.writeln('blocking: ${[for (final result in blocking) result.threat.name]}');
  return blocking.isEmpty &&
      all.every(
        (threat) =>
            results[threat]?.state ==
            // Dart checks its own obfuscation on each system.
            (threat == Threat.obfuscationIssues ? CheckState.clean : CheckState.notSupported),
      );
}
