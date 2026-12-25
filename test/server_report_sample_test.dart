@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/runtime_guard.dart';
import 'package:runtime_guard/src/reason_table.dart';
import 'package:runtime_guard/testing.dart';

/// The same bytes as on the server. No value can have a line break.
Uint8List bytesToSign({
  required String challenge,
  required String account,
  required String action,
  required String bodyHash,
}) =>
    utf8.encode(['device-key-1', challenge, account, action, bodyHash].join('\n'));

/// `doc/server_report.py` and `doc/device_key.py` are the server samples of `doc/server.md`.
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

  for (final file in ['server_report.py', 'device_key.py']) {
    test('$file passes its own tests', () {
      final ProcessResult result;
      try {
        result = Process.runSync('python3', ['-B', 'doc/$file']);
      } on ProcessException {
        markTestSkipped('This computer has no python3.');
        return;
      }
      if ('${result.stderr}'.contains("No module named 'cryptography'") && !Platform.environment.containsKey('CI')) {
        markTestSkipped('This computer has no Python package "cryptography".');
        return;
      }
      expect(result.exitCode, 0, reason: '${result.stdout}${result.stderr}');
    });
  }

  test('the sample of the app signs the same bytes as the server sample', () {
    final signed = RegExp(r'^SIGNED = b"(.*)"$', multiLine: true).firstMatch(File('doc/device_key.py').readAsStringSync())![1]!;
    final [_, challenge, account, action, bodyHash] = signed.split(r'\n');
    expect(
      utf8.decode(bytesToSign(challenge: challenge, account: account, action: action, bodyHash: bodyHash)),
      signed.replaceAll(r'\n', '\n'),
    );
    final own = File('test/server_report_sample_test.dart').readAsStringSync();
    final sample = own.substring(own.indexOf('/// The same bytes'), own.indexOf('/// `doc/server_report.py`')).trim();
    expect(File('doc/server.md').readAsStringSync(), contains(sample));
  });
}
