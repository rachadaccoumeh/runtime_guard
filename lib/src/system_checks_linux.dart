import 'exit_app.dart';
import 'guard_config.dart';
import 'system_checks.dart';

/// The checks of Linux. This version has none yet.
class LinuxChecks extends SystemChecks {
  /// Creates the checks that [config] selects.
  LinuxChecks(LinuxGuardConfig config) : super(config.checks, closesApp: config.closeApp);

  @override
  Future<void> closeApp() => closeFlutterApp();
}
