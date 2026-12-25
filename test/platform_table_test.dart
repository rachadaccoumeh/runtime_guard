@TestOn('vm')
library;

import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/runtime_guard.dart';
import 'package:runtime_guard/src/reason_table.dart';

/// The columns of the table "What works where" of the README.
const _systems = ['android', 'ios', 'windows', 'macos', 'linux', 'web'];

/// The calls that have no row: they belong to a check or to another call.
const _noRow = {'runChecks', 'startMonitoring', 'stopMonitoring', 'setTrustedTime', 'renewCaptureBlock'};

/// The calls whose row has the name that the app uses.
const _rowNames = {
  'closeApp': 'ThreatAction.close',
  'isLocked': 'lockWithSystem',
  'setKeyboardProtected': 'RuntimeGuardProtectedKeyboard',
};

/// The calls and the getters of [RuntimeGuard] that work on each system.
const _everywhere = {
  'start', 'stop', 'scan', 'serverReport', 'setTrustedTime', 'updateTrustedTime', 'dismiss', //
  'results', 'blockingThreats', 'latestResults', 'isStarted', //
};

/// The name of a public method or getter in the body of a class, with each type of answer.
const _member = r'^  (?![ /@]|const )[^=\n]*? (?:get (?=\w+ )|(?=\w+\())([a-z]\w*)';

String _read(String path) => File(path).readAsStringSync();

Set<String> _names(String text, String pattern) =>
    {for (final match in RegExp(pattern, multiLine: true).allMatches(text)) match[1]!};

/// The body of a class. Its end is the first line with only a `}`.
String _classBody(String path, String start) => _read(path).split(start)[1].split('\n}\n').first;

/// The calls that have real code on [system]. A native call that always gives false or
/// nothing has none, and a desktop call has code only when it replaces the base class.
Set<String> _callsOf(String system) => switch (system) {
      'android' => _names(
          _read('android/src/main/kotlin/dev/runtimeguard/runtime_guard/RuntimeGuardPlugin.kt'),
          r'^    override (?:suspend )?fun (\w+)\((?!.*= (?:false|null)$)',
        ),
      'ios' => _names(
          _read('ios/runtime_guard/Sources/runtime_guard/RuntimeGuardPlugin.swift'),
          r'^  func (\w+)\((?!.*\{ (?:false|nil) \}$)',
        ),
      _ => _names(_read('lib/src/system_checks_$system.dart'), r'^  @override\n  .*? (\w+)\('),
    };

/// Each row that the table must have, with the systems where the code has it.
Map<String, Set<String>> _rowsOfCode() {
  final calls = {
    ..._names(_classBody('pigeon/messages.dart', 'abstract class RuntimeGuardHostApi {'), _member),
    ..._names(_classBody('lib/src/system_checks.dart', 'class SystemCalls {'), _member),
  }.difference(_noRow);
  final window = _read('lib/src/runtime_guard_scope.dart').split('_hasWindow =>')[1].split(';').first.toLowerCase();
  Set<String> where(bool Function(String system) has) => _systems.where(has).toSet();
  return {
    for (final threat in Threat.values) threat.name: where((system) => checksOn(system).contains(threat)),
    for (final call in calls) _rowNames[call] ?? call: where((system) => _callsOf(system).contains(call)),
    'trustedNow': where((system) => File('lib/src/clock_device_$system.dart').existsSync()),
    'coverWhenInactive': where(window.contains),
    'acrossTabs': where((system) => File('lib/src/page_storage_$system.dart').existsSync()),
  };
}

void main() {
  test('each public call and getter of RuntimeGuard has a row or works on each system', () {
    final code = _classBody('lib/src/runtime_guard.dart', 'class RuntimeGuard with WidgetsBindingObserver {')
        .replaceAll(RegExp(r'^  @(?:internal|override|visibleForTesting)\n  .*$', multiLine: true), '');
    final calls = _names(code, _member);
    expect(calls, containsAll([..._everywhere, 'trustedNow', 'protectFile']));
    expect(calls.difference(_everywhere).difference(_rowsOfCode().keys.toSet()), isEmpty);
  });

  test('the table "What works where" of the README is what the code has', () {
    final lines = _read('README.md').split('\n## What works where\n')[1].split('\n## ').first.split('\n');
    List<String> cellsOf(String line) => line.split('|').map((cell) => cell.trim()).toList();
    final header = cellsOf(lines.firstWhere((line) => line.startsWith('| ')));
    expect(header.sublist(2, header.length - 1).map((name) => name.toLowerCase()), _systems);

    final table = <String, Set<String>>{};
    for (final line in lines.where((line) => line.startsWith('| `'))) {
      final cells = cellsOf(line);
      final name = RegExp(r'^`([\w.]+)').firstMatch(cells[1])![1]!;
      expect(cells, hasLength(header.length), reason: name);
      expect(cells.sublist(2, header.length - 1), everyElement(isNotEmpty), reason: name);
      expect(table, isNot(contains(name)), reason: 'two rows');
      table[name] = {
        for (final (index, system) in _systems.indexed)
          if (cells[index + 2] != 'no') system,
      };
    }

    final code = _rowsOfCode();
    for (final name in {...code.keys, ...table.keys}) {
      expect(table[name], code[name], reason: 'the row `$name` of "What works where" in the README');
    }
  });
}
