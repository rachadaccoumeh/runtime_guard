import 'package:flutter/foundation.dart';

import 'guard_config.dart';
import 'messages.g.dart';
import 'obfuscation_canary.dart';
import 'reason_strength.dart';
import 'system_checks.dart';
import 'threat_result.dart';

/// Turns one native result into the result that the app gets: it adds the
/// Dart part of [Threat.obfuscationIssues], removes the ignored reasons and
/// decides [ThreatResult.isThreat]. [isDartHost] is true on each system other
/// than Android and iOS.
@internal
ThreatResult judgeResult(
  CheckResultMessage message,
  RuntimeGuardConfig config,
  ThreatAction action, {
  required bool isDartHost,
}) {
  final checked = _withoutIgnoredReasons(
    message.threat == Threat.obfuscationIssues ? _withDartObfuscation(message) : message,
    config,
  );
  return ThreatResult(
    threat: checked.threat,
    state: checked.state,
    reasons: List.unmodifiable(checked.reasons),
    isThreat: _isThreat(checked, config, isDartHost),
    action: action,
  );
}

/// A detected result with no reason left after the removal has the answer that the check gives
/// with no sign: often clean, but unknown when a part of it was not readable.
CheckResultMessage _withoutIgnoredReasons(CheckResultMessage message, RuntimeGuardConfig config) {
  if (message.state != CheckState.detected) return message;
  final kept = [
    for (final reason in message.reasons)
      if (!restMarks.values.any(reason.startsWith) && !config.ignoredReasons.contains(reasonKey(reason))) reason,
  ];
  if (kept.length == message.reasons.length) return message;
  if (kept.isNotEmpty) return CheckResultMessage(threat: message.threat, state: CheckState.detected, reasons: kept);
  for (final MapEntry(key: state, value: mark) in restMarks.entries) {
    final rest = [
      for (final reason in message.reasons)
        if (reason.startsWith(mark)) reason.substring(mark.length),
    ];
    if (rest.isNotEmpty) return CheckResultMessage(threat: message.threat, state: state, reasons: rest);
  }
  return CheckResultMessage(threat: message.threat, state: CheckState.clean, reasons: const []);
}

/// A detected result is a threat when the check is strict, when it gives
/// no reason, or when one reason is strong.
///
/// An app selects the strict and the unknown threats for phones. So they do not
/// count for a check of a desktop system or of the browser: the app raises one
/// key there. For unknown the host decides and not the key, because
/// `scan_timeout` and `platform_error` come on each system.
bool _isThreat(CheckResultMessage message, RuntimeGuardConfig config, bool isDartHost) => switch (message.state) {
      CheckState.detected =>
        config.strictThreats.contains(message.threat) && !message.reasons.every(isSystemReason) ||
            message.reasons.isEmpty ||
            message.reasons.any(
              (r) => reasonStrength(message.threat, r, config.reasonStrengths) == ReasonStrength.strong,
            ),
      CheckState.unknown =>
        config.unknownIsThreat.contains(message.threat) && (!isDartHost || message.threat == Threat.timeSpoofing),
      _ => false,
    };

/// The Dart code has its own obfuscation, which only Dart can check.
CheckResultMessage _withDartObfuscation(CheckResultMessage native) {
  // A web release build always has short names. That is not obfuscation.
  if (kIsWeb) return native;
  if (isDartCodeObfuscated()) {
    return native.state == CheckState.notSupported
        ? CheckResultMessage(threat: native.threat, state: CheckState.clean, reasons: const [])
        : native;
  }
  return CheckResultMessage(
    threat: native.threat,
    state: CheckState.detected,
    reasons: [
      if (native.state == CheckState.detected) ...native.reasons,
      'dart_not_obfuscated',
    ],
  );
}
