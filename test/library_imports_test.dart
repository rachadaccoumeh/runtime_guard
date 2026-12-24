@TestOn('vm')
library;

import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

void main() {
  test('only testing.dart imports the fake, so a release app does not have it', () {
    final users = [
      for (final file in Directory('lib').listSync(recursive: true).whereType<File>())
        if (RegExp("^(import|export) .*(testing|fake_host).dart'", multiLine: true).hasMatch(file.readAsStringSync()))
          file.path,
    ];
    expect(users, ['lib/testing.dart']);
  });
}
