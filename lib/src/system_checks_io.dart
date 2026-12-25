import 'dart:io';

import 'guard_config.dart';
import 'system_checks.dart';
import 'system_checks_linux.dart';
import 'system_checks_macos.dart';
import 'system_checks_windows.dart';

// A test of an app must not read the real computer of the developer.
final bool _isTest = Platform.environment.containsKey('FLUTTER_TEST');

/// The checks of Windows, or null on each other system and in `flutter test`.
/// The compiler knows the system, so another system does not have their code.
SystemChecks? windowsChecks(WindowsGuardConfig config) => Platform.isWindows && !_isTest ? WindowsChecks(config) : null;

/// The checks of macOS, as [windowsChecks].
SystemChecks? macosChecks(MacosGuardConfig config) => Platform.isMacOS && !_isTest ? MacosChecks(config) : null;

/// The checks of Linux, as [windowsChecks].
SystemChecks? linuxChecks(LinuxGuardConfig config) => Platform.isLinux && !_isTest ? LinuxChecks(config) : null;

/// The calls of this desktop system that need no configuration.
SystemCalls systemCalls() {
  if (_isTest) return const SystemCalls();
  if (Platform.isWindows) return WindowsCalls();
  if (Platform.isMacOS) return MacosCalls();
  if (Platform.isLinux) return LinuxCalls();
  return const SystemCalls();
}

/// Null, because this is not a browser.
SystemChecks? webChecks(WebGuardConfig config) => null;
