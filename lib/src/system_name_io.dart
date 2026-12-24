import 'dart:io';

import 'package:flutter/foundation.dart';

/// The name of the real operating system, for example `android` or `tvos`.
///
/// In `flutter test` the real system is the computer, so the platform that
/// the test selected counts. Tests that replace the platform channel need it.
String get systemName => systemNameIn(Platform.environment);

/// The [systemName] for the given environment variables. Only a test calls
/// it directly, to read the name as a real app does.
String systemNameIn(Map<String, String> environment) => environment.containsKey('FLUTTER_TEST')
    ? defaultTargetPlatform.name.toLowerCase()
    : Platform.operatingSystem;
