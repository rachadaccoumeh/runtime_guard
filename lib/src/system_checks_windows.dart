import 'guard_config.dart';
import 'system_checks.dart';

/// The checks of Windows. This version has none yet.
class WindowsChecks extends SystemChecks {
  /// Creates the checks that [config] selects.
  WindowsChecks(WindowsGuardConfig config) : super(config.checks);
}
