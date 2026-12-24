import 'dart:io';

import 'package:flutter/widgets.dart';
import 'package:runtime_guard/runtime_guard.dart';
// ignore_for_file: implementation_imports
import 'package:runtime_guard/src/clock_device_io.dart';
import 'package:runtime_guard/src/clock_file_device.dart';
import 'package:runtime_guard/src/clock_record_store.dart';

/// Starts the strictest configuration on a system with no native checks,
/// prints each result and ends with exit code 0 only when nothing blocks the
/// app. Then it compares the real clock with trusted times.
///
/// Build it with `--obfuscate`: without it, `dart_not_obfuscated` blocks the
/// app by design.
Future<void> main() async {
  runApp(const RuntimeGuardScope(child: SizedBox.expand()));
  var passed = false;
  try {
    // An earlier run left a trusted time, and each check must start with none.
    final record = _clockDevice().file!;
    if (record.existsSync()) record.deleteSync();
    passed = await _startsWithNoBlock() && await _checksTheTime();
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

ClockFileDevice _clockDevice() => systemClockDevice()! as ClockFileDevice;

/// The readers for Windows and Linux run for real only here.
Future<bool> _checksTheTime() async {
  final guard = RuntimeGuard.instance;
  await guard.start(
    const RuntimeGuardConfig(checks: {Threat.timeSpoofing: ThreatAction.report}, enforce: false),
  );
  final device = _clockDevice();
  stdout.writeln('record: ${device.file!.path}, tick: ${device.tick()}, counter: ${device.counter()}');

  const twoDays = Duration(days: 2);
  var passed = true;
  for (final (change, expected) in [
    (Duration.zero, null),
    (twoDays, 'clock_behind'),
    (-twoDays, 'clock_ahead'),
    (Duration.zero, null),
  ]) {
    await guard.setTrustedTime(DateTime.now().add(change));
    final result = (await guard.scan()).single;
    // A new store reads the file and the boot identifier, as the next start of the app does.
    final next = ClockRecordStore(_clockDevice()).check(const Duration(minutes: 5).inMilliseconds);
    stdout.writeln('trusted time $change: ${result.state.name} ${result.reasons}, '
        'next start: ${next?.state.name} ${next?.reason}');
    final state = expected == null ? CheckState.clean : CheckState.detected;
    passed = passed &&
        result.state == state &&
        result.reasons.firstOrNull == expected &&
        next?.state == state &&
        next?.reason == expected;
  }

  final isSaved = await guard.updateTrustedTime(() async => DateTime.now());
  final ranges = [
    await guard.trustedNow(),
    // The next start of the app.
    ClockRecordStore(_clockDevice()).trustedNow(const Duration(minutes: 5).inMilliseconds),
  ];
  final now = DateTime.now();
  stdout.writeln('updateTrustedTime: $isSaved, now: ${now.toUtc()}, $ranges');
  return passed &&
      isSaved &&
      ranges.every((range) => range.isProved && range.earliest!.isBefore(now) && range.latest!.isAfter(now));
}
