@TestOn('vm')
library;

import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

import 'system_functions.dart';

void main() {
  test('the table of doc/false-alarms.md names each system function and file of the code, and no other one', () {
    final table = <String, String>{};
    for (final line in File('doc/false-alarms.md').readAsLinesSync()) {
      final cells = line.split('|').map((cell) => cell.trim()).toList();
      if (cells.length != 6 || !cells[1].startsWith('`')) continue;
      final name = cells[1].replaceAll('`', '');
      expect(table, isNot(contains(name)), reason: 'two rows');
      expect(cells.sublist(3, 5), everyElement(isNotEmpty), reason: '$name needs a purpose and a setting');
      table[name] = cells[2];
    }
    expect(table, systemFunctions());
  });
}
