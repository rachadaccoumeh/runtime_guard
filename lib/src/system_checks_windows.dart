import 'dart:async';

import 'guard_config.dart';
import 'system_checks.dart';
import 'windows_protections.dart';

/// The checks of Windows. This version has none yet.
class WindowsChecks extends SystemChecks {
  /// Creates the checks that [config] selects.
  WindowsChecks(WindowsGuardConfig config) : super(config.checks, closesApp: config.closeApp);

  @override
  Future<void> closeApp() => closeWindowsApp();
}

/// The calls of Windows.
class WindowsCalls extends SystemCalls {
  WindowsClipboard? _clipboard;

  @override
  Future<bool> copySensitive(String text, int expiryMilliseconds) =>
      (_clipboard ??= WindowsClipboard()).copy(text, Duration(milliseconds: expiryMilliseconds));

  @override
  FutureOr<bool> clearSensitiveCopy() => _clipboard?.clear() ?? false;
}
