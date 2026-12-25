import 'dart:async';

import 'device_key.dart';
import 'messages.g.dart';
import 'system_fact.dart';

/// The answer of one system check. Each reason starts with the name of the
/// system, and a detected answer has one or more reasons.
typedef SystemAnswer = ({CheckState state, List<String> reasons});

/// The reason of each check that this package does not have on the platform.
const String platformNotSupported = 'platform_not_supported';

/// The longest wait of a call that reads the signature or the source of the app.
const Duration slowCallLimit = Duration(seconds: 15);

/// The start of a reason that a detected answer keeps for the case that the app ignores each
/// sign: the check then has this state and not always clean. The first one wins.
/// `judgeResult` takes these reasons away, so the app never sees a mark.
const Map<CheckState, String> restMarks = {
  CheckState.unknown: '?',
  CheckState.notSupported: '~',
  CheckState.clean: '+',
};

/// The answer for the [signs] of a check. [rest] is its answer with no sign.
SystemAnswer withSigns(List<String> signs, SystemAnswer rest) => signs.isEmpty
    ? rest
    : (
        state: CheckState.detected,
        reasons: [...signs, for (final reason in rest.reasons) '${restMarks[rest.state]}$reason'],
      );

/// The answer for the [signs] of a check, and for the reasons of its parts that were not
/// readable: detected wins, then unknown, then clean.
SystemAnswer answerOf(List<String> signs, {List<String> unread = const []}) =>
    withSigns(signs, (state: unread.isEmpty ? CheckState.clean : CheckState.unknown, reasons: unread));

/// One answer for the parts of one check.
SystemAnswer joinAnswers(List<SystemAnswer> answers) {
  List<String> reasonsOf(CheckState state) => [
        for (final answer in answers)
          if (answer.state == state) ...answer.reasons,
      ];
  final signs = reasonsOf(CheckState.detected);
  final unread = reasonsOf(CheckState.unknown);
  if (signs.isNotEmpty || unread.isNotEmpty) return answerOf(signs, unread: unread);
  return answers.any((answer) => answer.state == CheckState.clean)
      ? (state: CheckState.clean, reasons: reasonsOf(CheckState.clean))
      : answers.first;
}

/// The answer of [Threat.unofficialStore] on a desktop. Each system gives its own
/// reasons. A source that could not be read is never clean, also when
/// [InstallSourceKind.unknown] is in [allowed].
SystemAnswer sourceAnswer(
  InstallSourceKind kind,
  Set<InstallSourceKind> allowed, {
  required String notAllowed,
  required String unreadable,
}) =>
    switch (kind) {
      InstallSourceKind.unknown => (state: CheckState.unknown, reasons: [unreadable]),
      _ when allowed.contains(kind) => (state: CheckState.clean, reasons: const []),
      _ => (state: CheckState.detected, reasons: ['$notAllowed:${kind.name}']),
    };

final Map<String, SystemAnswer> _known = {};

/// Runs [read] until it gives an answer that is not unknown, and then keeps that one
/// until the app ends. The running program does not change, but an update can replace
/// its files. [key] names the check and the values that the app gave for it.
Future<SystemAnswer> firstAnswer(String key, Future<SystemAnswer> Function() read) async {
  final known = _known[key];
  if (known != null) return known;
  final answer = await read();
  if (answer.state != CheckState.unknown) _known[key] = answer;
  return answer;
}

/// The checks of one desktop system or of the browser. Only the configuration
/// class of that system makes this object, so an app with no such configuration
/// does not have the code of the checks, their system calls or their names.
///
/// A check can throw: the host turns each error into [CheckState.unknown].
abstract class SystemChecks {
  /// Creates the checks. Only the ones in [selected] run.
  const SystemChecks(this.selected, {this.closesApp = false});

  /// The checks that the app selected for this system.
  final Set<Threat> selected;

  /// True when the app permits [closeApp].
  final bool closesApp;

  /// Runs the check for [threat]. Null when this system has none. A read that
  /// can wait gets [limit].
  FutureOr<SystemAnswer?> check(Threat threat, {required Duration limit}) => null;

  /// Ends the app. It completes only when the app did not end.
  Future<void> closeApp() async {}
}

/// The calls of the app that need no configuration. This base class is for a
/// system that has none of them.
///
/// They are not in [SystemChecks], so an app that uses one of them gets only
/// its code. A call can throw: the host then answers false or "unknown".
class SystemCalls {
  /// Creates the calls.
  const SystemCalls();

  /// True when the system hides the windows of the app from a capture.
  FutureOr<bool> setScreenCaptureBlocked(bool blocked) => false;

  /// Applies the block of [setScreenCaptureBlocked] again. Each scan calls it, so
  /// it has the same rule as [clearSensitiveCopy].
  void renewCaptureBlock() {}

  /// True when the text is copied with the protection of the system.
  FutureOr<bool> copySensitive(String text, int expiryMilliseconds) => false;

  /// True when the text of [copySensitive] was there and is removed.
  ///
  /// The close action calls it in each app. So it must reach its code only through
  /// an object that [copySensitive] makes: then an app that never copies does not
  /// have that code.
  FutureOr<bool> clearSensitiveCopy() => false;

  /// True when the system hides the keys from other programs, or shows them again.
  FutureOr<bool> setKeyboardProtected(bool isOn) => false;

  /// True when each limit for this process is set.
  bool hardenProcess() => false;

  /// True when only the user can open the file or the folder at [path].
  FutureOr<bool> protectFile(String path) => false;

  /// True when the user locked the computer. Null when nobody knows it.
  FutureOr<bool?> isLocked() => null;

  /// True when a printed page is empty, or when it shows the app again.
  bool setPrintHidden(bool hidden) => false;

  /// The [wanted] facts that this system has. Null for one that could not be read.
  FutureOr<Map<SystemFact, Object?>> systemFacts(Set<SystemFact> wanted) => const {};

  /// Null when the system cannot keep such a key. It throws when it cannot tell now.
  Future<DeviceKey?> deviceKey(String name) async => null;

  /// It throws when the key can still be there.
  Future<void> deleteDeviceKey(String name) async {}

  /// Null when the system has no such information.
  FutureOr<InstallSourceMessage?> installSource() => null;

  /// Null when the package has no identifier on this system.
  FutureOr<DeviceIdMessage?> deviceId(String? existingId) => null;

  /// Accepts this computer in the record of [deviceId] and [Threat.deviceBinding].
  Future<void> resetDeviceBinding() async {}

  /// Empty when the system gives none.
  FutureOr<List<String>> appSigners() => const [];
}
