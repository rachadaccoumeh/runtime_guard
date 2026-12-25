import 'dart:convert';
import 'dart:io';

import 'package:flutter/widgets.dart';
import 'package:runtime_guard/runtime_guard.dart';
// ignore_for_file: implementation_imports
import 'package:runtime_guard/src/clock_device_io.dart';
import 'package:runtime_guard/src/clock_file_device.dart';
import 'package:runtime_guard/src/clock_record_store.dart';

import 'computer.dart';
import 'device.dart';
import 'facts.dart';
import 'own_copy.dart';
import 'protections.dart';
import 'tools.dart';

/// Starts the package on a real desktop system, prints one JSON line for each
/// result and ends with exit code 0 only when the case passed. The environment
/// variable `START_APP_CASE` selects the case:
///
/// - not set: the strictest configuration for phones, with no configuration for
///   the desktop. Each check is not supported and nothing blocks. The server
///   report names this system. Then it compares the real clock with trusted times.
/// - `new`: the same with a filled configuration for the desktop. Nothing blocks.
/// - `raw`: the values that the package reads, with no rule.
/// - `soak`: 1,000 scans. Nothing blocks and no answer changes.
/// - `protect`: `hardenProcess()`, `protectFile()`, the capture block and the
///   protected keyboard.
/// - `clipboard`: `copySensitive()`. **It replaces the content of your clipboard.**
/// - `close`: `ThreatAction.close` ends the app in less than 1.8 seconds, on Windows 2.8.
/// - `close_refused`: the same with an app that refuses to close. On Windows it ends
///   after 3 seconds, on macOS and Linux nobody asks it.
/// - `own_copy`: who signed this copy and where it is from. The scripts `own_copy_*` in
///   this folder change the copy and compare the answers.
/// - `tools`: a debugger or a hook tool in this app. The scripts `tools_*` in this folder
///   attach one and compare the answers.
/// - `computer`: the rights of this app, the computer and its network. The scripts
///   `computer_*` in this folder change a setting and compare the answers.
/// - `device`: the identifier of this app and the record of this computer. The scripts
///   `device_*` in this folder change the record and compare the answers.
/// - `facts`: each fact of `systemFacts()`. The scripts `facts_*` in this folder change a
///   setting and compare the answers.
/// - `crash` and `crash_hardened` (Linux): a crash, for a look at the memory image.
///
/// `START_APP_LOG` is a file that gets the lines in place of the output.
///
/// It also prints the time of `start()` and of the 1,000 scans, and fails only at
/// 20 times the budget, because a CI computer can be slow.
///
/// Build it with `--obfuscate`: without it, `dart_not_obfuscated` blocks the
/// app by design.
Future<void> main() async {
  final name = settings['START_APP_CASE'] ?? '';
  // It must work before the window is there.
  final isHard = !const {'protect', 'crash_hardened'}.contains(name) || await hardensProcess(_print);
  runApp(RuntimeGuardScope(child: name == 'protect' ? const ProtectedPage() : const SizedBox.expand()));
  var passed = false;
  try {
    // An earlier run left a trusted time, and each check must start with none.
    final record = _clockDevice().file!;
    if (record.existsSync()) record.deleteSync();
    // The proof that a macOS app runs in the App Sandbox.
    _print('app_sandbox', Platform.environment['APP_SANDBOX_CONTAINER_ID']);
    passed = await switch (name) {
      '' => _startsAsBefore(),
      'new' => _startsWithNoBlock(_strictest(isFilled: true)),
      'raw' => _printsRawValues(),
      'soak' => _scansOften(),
      'own_copy' => readsOwnCopy(_print),
      'tools' => watchesTools(_print),
      'computer' => readsComputer(_print),
      'device' => readsDevice(_print),
      'facts' => readsFacts(_print),
      'protect' => protects(_print),
      'clipboard' => copiesSensitive(_print),
      'close' || 'close_refused' => closes(_print, refuses: name == 'close_refused'),
      'crash' || 'crash_hardened' => crashes(),
      final other => throw ArgumentError.value(other, 'START_APP_CASE'),
    };
  } on Object catch (error, stack) {
    _write('$error\n$stack');
  }
  passed = passed && isHard;
  _write(passed ? 'START_APP_OK' : 'START_APP_FAILED');
  if (_log == null) await stdout.flush();
  exit(passed ? 0 : 1);
}

void _print(String name, Object? value) => _write(jsonEncode({'name': name, 'value': value}));

final String? _log = settings['START_APP_LOG'];

void _write(String line) => switch (_log) {
      null => stdout.writeln(line),
      final log => File(log).writeAsStringSync('$line\n', mode: FileMode.append, flush: true),
    };

/// All checks of a start: 50 ms. One later scan: 5 ms.
const int _maxStart = 20 * 50;
const int _maxThousandScans = 20 * 5 * 1000;

final Set<Threat> _all = Threat.values.toSet();

RuntimeGuardConfig _strictest({required bool isFilled}) => RuntimeGuardConfig(
      checks: {for (final threat in _all) threat: ThreatAction.close},
      enforce: true,
      unknownIsThreat: _all,
      strictThreats: _all,
      windows: isFilled
          ? WindowsGuardConfig(
              checks: _all,
              signers: const ['CN=Example; O=Example'],
              allowedSources: const {InstallSourceKind.microsoftStore},
              watchedPrograms: const ['runtime_guard_example.exe'],
            )
          : null,
      macos: isFilled
          ? MacosGuardConfig(
              checks: _all,
              teamIds: const ['ABCDE12345'],
              bundleIds: const ['com.example.other'],
              allowedSources: const {InstallSourceKind.appStore},
              watchedPrograms: const ['com.example.watched'],
              checkFiles: true,
            )
          : null,
      linux: isFilled
          ? LinuxGuardConfig(
              checks: _all,
              packageNames: const ['com.example.other'],
              allowedSources: const {InstallSourceKind.flatpak},
            )
          : null,
    );

Future<bool> _startsWithNoBlock(RuntimeGuardConfig config) async {
  final guard = RuntimeGuard.instance;
  final watch = Stopwatch()..start();
  await guard.start(config);
  final milliseconds = watch.elapsedMilliseconds;
  _print('start_milliseconds', milliseconds);
  final results = guard.latestResults;
  for (final result in results.values) {
    _write(jsonEncode(result.toJson()));
  }
  final blocking = guard.blockingThreats.value;
  _print('blocking', [for (final result in blocking) result.threat.name]);
  return blocking.isEmpty && results.length == _all.length && milliseconds <= _maxStart;
}

Future<bool> _startsAsBefore() async {
  if (!await _startsWithNoBlock(_strictest(isFilled: false))) return false;
  final results = RuntimeGuard.instance.latestResults;
  return _all.every(
        (threat) =>
            results[threat]?.state ==
            // Dart checks its own obfuscation on each system.
            (threat == Threat.obfuscationIssues ? CheckState.clean : CheckState.notSupported),
      ) &&
      await _namesTheSystem() &&
      await _checksTheTime();
}

/// `serverReport()` names the system that the app runs on.
Future<bool> _namesTheSystem() async {
  final report = jsonDecode(await RuntimeGuard.instance.serverReport('0123456789abcdef')) as Map<String, Object?>;
  _print('platform', report['platform']);
  return report['platform'] == Platform.operatingSystem;
}

/// The values of a computer are not in the package results, so print none that
/// names the computer.
Future<bool> _printsRawValues() async {
  final device = _clockDevice();
  _print('tick', device.tick());
  _print('counter', device.counter());
  _print('app_name', device.appName);
  _print('record', device.file?.path);
  final source = await RuntimeGuard.instance.installSource();
  _print('install_source', source.toJson());
  _print('app_signers', await RuntimeGuard.instance.appSigners());
  // ignore: invalid_use_of_internal_member
  _print('locked', await RuntimeGuard.instance.isSystemLocked());
  return true;
}

Future<bool> _scansOften() async {
  final guard = RuntimeGuard.instance;
  await guard.start(_strictest(isFilled: true));
  await guard.setTrustedTime(DateTime.now());
  String answers(List<ThreatResult> results) => jsonEncode([for (final result in results) result.toJson()]);
  final first = answers(await guard.scan());
  final memory = ProcessInfo.currentRss;
  final watch = Stopwatch()..start();
  for (var i = 0; i < 1000; i++) {
    if (answers(await guard.scan()) != first || guard.blockingThreats.value.isNotEmpty) {
      _print('changed_at', i);
      return false;
    }
  }
  final milliseconds = watch.elapsedMilliseconds;
  _print('thousand_scans_milliseconds', milliseconds);
  // No limit here: tool/soak has one, with a better number than the resident memory.
  _print('memory_growth', ProcessInfo.currentRss - memory);
  return milliseconds <= _maxThousandScans;
}

ClockFileDevice _clockDevice() => systemClockDevice()! as ClockFileDevice;

/// The readers for Windows and Linux run for real only here.
Future<bool> _checksTheTime() async {
  final guard = RuntimeGuard.instance;
  await guard.start(
    const RuntimeGuardConfig(checks: {Threat.timeSpoofing: ThreatAction.report}, enforce: false),
  );
  final device = _clockDevice();
  _print('record', device.file!.path);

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
    final next = await ClockRecordStore(_clockDevice()).check(const Duration(minutes: 5).inMilliseconds);
    _print('trusted time $change', {
      ...result.toJson(),
      'next_start': [next?.state.name, next?.reason],
    });
    final state = expected == null ? CheckState.clean : CheckState.detected;
    passed = passed &&
        result.state == state &&
        result.reasons.firstOrNull == expected &&
        next?.state.name == state.name &&
        next?.reason == expected;
  }

  final isSaved = await guard.updateTrustedTime(() async => DateTime.now());
  final ranges = [
    await guard.trustedNow(),
    // The next start of the app.
    await ClockRecordStore(_clockDevice()).trustedNow(const Duration(minutes: 5).inMilliseconds),
  ];
  final now = DateTime.now();
  _print('updateTrustedTime $isSaved, now ${now.toUtc()}', ['$ranges']);
  return passed &&
      isSaved &&
      ranges.every((range) => range.isProved && range.earliest!.isBefore(now) && range.latest!.isAfter(now));
}
