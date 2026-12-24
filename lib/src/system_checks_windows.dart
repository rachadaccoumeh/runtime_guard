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
