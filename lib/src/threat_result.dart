import 'package:flutter/foundation.dart';

import 'guard_config.dart';
import 'messages.g.dart';
import 'reason_strength.dart';

/// The result of one check.
@immutable
class ThreatResult {
  /// Creates a result.
  const ThreatResult({
    required this.threat,
    required this.state,
    required this.reasons,
    required this.isThreat,
    required this.action,
  });

  /// The threat that the check looks for.
  final Threat threat;

  /// What the check found.
  final CheckState state;

  /// Short machine-readable codes that explain [state], for example
  /// `su_binary`. Do not show them to the end user. The part after the first
  /// `:` can name another app of the user, so send [reasonKeys] to your
  /// server or your log.
  final List<String> reasons;

  /// The [reasons] without the part after the first `:`, each one time. They
  /// name no other app. `doc/reasons.md` tells what each one means.
  List<String> get reasonKeys => {...reasons.map(reasonKey)}.toList();

  /// True when the app must treat this result as a threat:
  /// - the state is [CheckState.detected] and one reason is strong, or the
  ///   configuration makes the check strict, or
  /// - the state is [CheckState.unknown] and the configuration counts
  ///   unknown as a threat for this check.
  ///
  /// A detected result that has only weak reasons is not a threat. For desktop
  /// and web see also [RuntimeGuardConfig.strictThreats] and
  /// [RuntimeGuardConfig.unknownIsThreat].
  final bool isThreat;

  /// The action that the configuration gives to this threat.
  final ThreatAction action;

  /// The result as JSON values, for a server or a log. It has the full
  /// [reasons], which can name other apps of the user.
  Map<String, Object?> toJson() => {
        'threat': threat.name,
        'state': state.name,
        'reasons': reasons,
        'isThreat': isThreat,
        'action': action.name,
      };

  @override
  String toString() =>
      'ThreatResult(${threat.name}, ${state.name}, reasons: $reasons, '
      'isThreat: $isThreat, action: ${action.name})';
}
