import 'package:flutter/foundation.dart';

import 'guard_config.dart';
import 'messages.g.dart';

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
  /// `su_binary`. Send them to your server or your log. Do not show them
  /// to the end user.
  final List<String> reasons;

  /// True when the app must treat this result as a threat:
  /// - the state is [CheckState.detected] and one reason is strong, or the
  ///   configuration makes the check strict, or
  /// - the state is [CheckState.unknown] and the configuration counts
  ///   unknown as a threat for this check.
  ///
  /// A detected result that has only weak reasons is not a threat.
  final bool isThreat;

  /// The action that the configuration gives to this threat.
  final ThreatAction action;

  /// The result as JSON values, for a server or a log.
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
