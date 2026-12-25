/// Runtime application self-protection checks for Flutter apps.
///
/// No check is active by default. The app selects each check and the
/// action for it in [RuntimeGuardConfig].
library;

export 'src/device_id.dart';
export 'src/device_key.dart' show DeviceKey;
export 'src/guard_config.dart';
export 'src/install_source.dart';
export 'src/installed_app.dart';
export 'src/reason_strength.dart' show ReasonStrength;
export 'src/messages.g.dart' show CheckState, DeviceIdKind, InstallSourceKind, Threat;
export 'src/runtime_guard.dart';
export 'src/runtime_guard_capture_block.dart';
export 'src/runtime_guard_idle_timeout.dart';
export 'src/runtime_guard_protected_keyboard.dart';
export 'src/runtime_guard_secrets.dart';
export 'src/runtime_guard_scope.dart';
export 'src/system_fact.dart';
export 'src/threat_result.dart';
export 'src/trusted_time_range.dart';
