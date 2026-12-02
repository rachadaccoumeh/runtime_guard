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

  /// True when the app must treat this result as a threat: the state is
  /// [CheckState.detected], or it is [CheckState.unknown] and the
  /// configuration counts unknown as a threat for this check.
  final bool isThreat;

  /// The action that the configuration gives to this threat.
  final ThreatAction action;

  @override
  String toString() =>
      'ThreatResult(${threat.name}, ${state.name}, reasons: $reasons, '
      'isThreat: $isThreat, action: ${action.name})';
}
