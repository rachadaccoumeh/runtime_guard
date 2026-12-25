import 'exit_app.dart';
import 'guard_config.dart';
import 'linux_macos_native.dart';
import 'linux_protections.dart';
import 'system_checks.dart';

/// The checks of Linux. This version has none yet.
class LinuxChecks extends SystemChecks {
  /// Creates the checks that [config] selects.
  LinuxChecks(LinuxGuardConfig config) : super(config.checks, closesApp: config.closeApp);

  @override
  Future<void> closeApp() => closeFlutterApp();
}

/// The calls of Linux.
class LinuxCalls extends SystemCalls {
  @override
  bool hardenProcess() => limitLinuxCoreFile();

  @override
  Future<bool> protectFile(String path) => protectFileOfUser(path);
}
