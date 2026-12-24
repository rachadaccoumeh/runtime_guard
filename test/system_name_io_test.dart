@TestOn('vm')
library;

import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/src/system_name_io.dart';

void main() {
  test('an app uses the real system, and flutter test uses the selected platform', () {
    addTearDown(() => debugDefaultTargetPlatformOverride = null);
    for (final platform in [TargetPlatform.android, TargetPlatform.iOS]) {
      debugDefaultTargetPlatformOverride = platform;
      expect(systemNameIn(const {}), Platform.operatingSystem);
      expect(systemName, platform.name.toLowerCase());
    }
  });
}
