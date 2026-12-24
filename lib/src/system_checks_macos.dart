import 'exit_app.dart';
import 'guard_config.dart';
import 'system_checks.dart';

/// The checks of macOS. This version has none yet.
class MacosChecks extends SystemChecks {
  /// Creates the checks that [config] selects.
  MacosChecks(MacosGuardConfig config) : super(config.checks, closesApp: config.closeApp);

  @override
  Future<void> closeApp() => closeFlutterApp();
}
