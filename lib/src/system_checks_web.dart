import 'guard_config.dart';
import 'system_checks.dart';

/// Null, because a browser hides the real system.
SystemChecks? windowsChecks(WindowsGuardConfig config) => null;

/// Null, as [windowsChecks].
SystemChecks? macosChecks(MacosGuardConfig config) => null;

/// Null, as [windowsChecks].
SystemChecks? linuxChecks(LinuxGuardConfig config) => null;

/// A browser page has none of these calls.
SystemCalls systemCalls() => const SystemCalls();

/// The checks of a browser page.
SystemChecks? webChecks(WebGuardConfig config) => WebChecks(config);

/// The checks of a browser page. This version has none yet.
class WebChecks extends SystemChecks {
  /// Creates the checks that [config] selects.
  WebChecks(WebGuardConfig config) : super(config.checks);
}
