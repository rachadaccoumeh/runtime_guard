import 'dart:io';

import 'package:runtime_guard/runtime_guard.dart';
// ignore_for_file: implementation_imports
import 'package:runtime_guard/src/windows_signature_rules.dart';

/// The settings of the case. An MSIX app does not get the environment of the script that
/// starts it, so they can also be in the file `start_app.env` next to the program.
final Map<String, String> settings = {
  if (File('${File(Platform.resolvedExecutable).parent.path}/start_app.env') case final file when file.existsSync())
    for (final line in file.readAsLinesSync())
      if (line.split('=') case [final name, ...final value]) name: value.join('='),
  ...Platform.environment,
};

/// Prints who signed this copy, where it is from, and the two checks with the values of
/// the script:
///
/// - `START_APP_SIGNERS`: the signers, teams or package names, with `|` between them.
/// - `START_APP_SOURCES`: the names of the permitted sources, with `|` between them.
/// - `START_APP_WAIT`: a number of seconds. Then it scans again, so that the script can
///   change the files of the running app.
///
/// The script compares the lines.
Future<bool> readsOwnCopy(void Function(String name, Object? value) print) async {
  if (Platform.isWindows) {
    final (:package, :signature) = readWindowsCopy(Platform.resolvedExecutable);
    print('raw', [package?.family, package?.folder, signature?.status?.toRadixString(16), signature?.signer]);
  }
  List<String> values(String name) => [
        for (final value in (settings[name] ?? '').split('|'))
          if (value.isNotEmpty) value,
      ];
  final guard = RuntimeGuard.instance;
  Future<void> show(String time, Iterable<ThreatResult> results) async {
    print('${time}signers', await guard.appSigners());
    final source = await guard.installSource();
    print('${time}source', [source.kind.name, ...source.signals].join(' '));
    for (final result in results) {
      print('$time${result.threat.name}', [result.state.name, ...result.reasons].join(' '));
    }
  }

  const checks = {Threat.appIntegrity, Threat.unofficialStore};
  final signers = values('START_APP_SIGNERS');
  final sources = {for (final name in values('START_APP_SOURCES')) InstallSourceKind.values.byName(name)};
  await guard.start(RuntimeGuardConfig(
    checks: {for (final threat in checks) threat: ThreatAction.report},
    enforce: false,
    windows: WindowsGuardConfig(checks: checks, signers: signers, allowedSources: sources),
    macos: MacosGuardConfig(checks: checks, teamIds: signers, allowedSources: sources, checkFiles: true),
    linux: LinuxGuardConfig(checks: checks, packageNames: signers, allowedSources: sources),
  ));
  await show('', guard.latestResults.values);
  if (int.tryParse(settings['START_APP_WAIT'] ?? '') case final seconds?) {
    print('waiting', seconds);
    if (settings['START_APP_LOG'] == null) await stdout.flush();
    await Future<void>.delayed(Duration(seconds: seconds));
    await show('later ', await guard.scan());
  }
  return true;
}
