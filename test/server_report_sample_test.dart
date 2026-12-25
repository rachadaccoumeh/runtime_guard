@TestOn('vm')
library;

import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/runtime_guard.dart';
import 'package:runtime_guard/src/reason_table.dart';
import 'package:runtime_guard/testing.dart';

/// `doc/server_report.py` is the server sample of `doc/server.md`.
void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test('the fixed text of the server sample has the form of a real report', () async {
    final sample = RegExp(r"^REPORT = b'(.*)'$", multiLine: true)
        .firstMatch(File('doc/server_report.py').readAsStringSync())![1]!;
    final challenge = RegExp('"challenge":"([^"]*)"').firstMatch(sample)![1]!;
    final guard = FakeRuntimeGuard();
    addTearDown(guard.stop);
    await guard.start(const RuntimeGuardConfig(
      checks: {Threat.hooks: ThreatAction.report, Threat.appIntegrity: ThreatAction.report},
      enforce: false,
    ));

    final report = await guard.serverReport(challenge);

    final time = RegExp('"time":"[^"]*"');
    expect(report.replaceFirst(time, ''), sample.replaceFirst(time, ''));
  });

  test('the server sample asks each system only for checks that the package has there', () {
    final lists = {
      for (final match in RegExp(r'^    "(\w+)": (?:\{(.*)\}|set\(\)),$', multiLine: true)
          .allMatches(File('doc/server_report.py').readAsStringSync()))
        match[1]!: {for (final name in RegExp(r'"(\w+)"').allMatches(match[2] ?? '')) name[1]!},
    };
    expect(lists.keys, ['android', 'ios', 'windows', 'macos', 'linux', 'web']);
    for (final MapEntry(key: system, value: names) in lists.entries) {
      expect(checksOn(system).map((threat) => threat.name), containsAll(names), reason: system);
    }
  });

  test('the server sample passes its own tests', () {
    final ProcessResult result;
    try {
      result = Process.runSync('python3', ['-B', 'doc/server_report.py']);
    } on ProcessException {
      markTestSkipped('This computer has no python3.');
      return;
    }
    expect(result.exitCode, 0, reason: '${result.stdout}${result.stderr}');
  });
}
