@TestOn('vm')
library;

import 'dart:isolate';

import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/src/messages.g.dart';
import 'package:runtime_guard/src/runtime_guard.dart';

void main() {
  // doc/limits.md tells it: Flutter gives this error, and the package does not hide it.
  test('a call from a background isolate with no messenger throws', () async {
    await expectLater(
      Isolate.run(() => RuntimeGuard.withHost(RuntimeGuardHostApi()).deviceId()),
      throwsA(isA<StateError>().having((e) => e.message, 'message', contains('BackgroundIsolateBinaryMessenger'))),
    );
  });
}
