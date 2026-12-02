/// Runtime application self-protection checks for Flutter apps.
///
/// No check is active by default. The app selects each check and the
/// action for it in [RuntimeGuardConfig].
library;

export 'src/guard_config.dart';
export 'src/messages.g.dart' show CheckState, Threat;
export 'src/runtime_guard.dart';
export 'src/runtime_guard_scope.dart';
export 'src/threat_result.dart';
