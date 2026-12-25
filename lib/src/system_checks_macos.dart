import 'dart:async';

import 'exit_app.dart';
import 'guard_config.dart';
import 'linux_macos_native.dart';
import 'macos_protections.dart';
import 'system_checks.dart';

/// The checks of macOS. This version has none yet.
class MacosChecks extends SystemChecks {
  /// Creates the checks that [config] selects.
  MacosChecks(MacosGuardConfig config) : super(config.checks, closesApp: config.closeApp);

  @override
  Future<void> closeApp() => closeFlutterApp();
}

/// The calls of macOS.
class MacosCalls extends SystemCalls {
  MacClipboard? _clipboard;
  MacKeyboard? _keyboard;

  @override
  Future<bool> copySensitive(String text, int expiryMilliseconds) =>
      (_clipboard ??= MacClipboard()).copy(text, Duration(milliseconds: expiryMilliseconds));

  @override
  FutureOr<bool> clearSensitiveCopy() => _clipboard?.clear() ?? false;

  @override
  bool setKeyboardProtected(bool isOn) => (_keyboard ??= MacKeyboard()).set(isOn: isOn);

  @override
  Future<bool> protectFile(String path) => protectFileOfUser(path);
}
