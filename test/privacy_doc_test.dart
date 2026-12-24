@TestOn('vm')
library;

import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/runtime_guard.dart';

/// A name that code needs to open a connection. `dart:io` and the reads of the
/// network state are permitted, and so is `fetch()`, the request that the app
/// gives to `updateTrustedTime`: a browser call always has an address.
final _networkClient = RegExp(
  r'HttpClient|Socket|sys/socket|URLSession|URLRequest|NWConnection|java\.net\.|URLConnection|openConnection|'
  r'XMLHttpRequest|fetch\((?!\))|sendBeacon|NetworkImage|Image\.network|permission\.INTERNET',
);

void main() {
  test('each threat has a row in the first table of doc/privacy.md', () {
    final table = File('doc/privacy.md').readAsStringSync().split('\n## ')[1];
    final firstCells = [
      for (final line in table.split('\n'))
        if (line.startsWith('| ')) line.split('|')[1],
    ].join();
    final missing = [
      for (final threat in Threat.values)
        if (!firstCells.contains('`${threat.name}`')) threat.name,
    ];
    expect(missing, isEmpty);
  });

  // doc/privacy.md promises that the package sends nothing.
  for (final folder in ['lib', 'bin', 'android/src/main', 'ios/runtime_guard/Sources']) {
    test('$folder has no network client', () {
      final files = [
        for (final file in Directory(folder).listSync(recursive: true).whereType<File>())
          if (RegExp(r'\.(dart|kt|swift|c|xml)$').hasMatch(file.path)) file,
      ];
      expect(files, isNotEmpty);
      final users = [
        for (final file in files)
          if (_networkClient.firstMatch(file.readAsStringSync()) case final match?) '${file.path}: ${match[0]}',
      ];
      expect(users, isEmpty);
    });
  }
}
