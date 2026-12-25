import 'dart:async';

import 'package:flutter/widgets.dart';

import 'guard_config.dart';
import 'slow_reads.dart';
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
  WindowsCaptureBlock? _captureBlock;
  AppLifecycleListener? _resumed;

  @override
  bool setScreenCaptureBlocked(bool blocked) {
    final block = _captureBlock ??= WindowsCaptureBlock();
    final isApplied = block.set(isOn: blocked);
    // Also for an app that does not start the guard.
    _resumed ??= AppLifecycleListener(onResume: block.renew);
    return isApplied;
  }

  @override
  void renewCaptureBlock() => _captureBlock?.renew();

  @override
  Future<bool> copySensitive(String text, int expiryMilliseconds) =>
      (_clipboard ??= WindowsClipboard()).copy(text, Duration(milliseconds: expiryMilliseconds));

  @override
  FutureOr<bool> clearSensitiveCopy() => _clipboard?.clear() ?? false;

  @override
  bool hardenProcess() => hardenWindowsProcess();

  @override
  Future<bool?> isLocked() =>
      SlowReads.shared.run(isWindowsLocked, isWindowsLocked, limit: const Duration(seconds: 5));
}
