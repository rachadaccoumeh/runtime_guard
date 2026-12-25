import 'dart:async';

import 'messages.g.dart';
import 'system_fact.dart';

/// The answer of one system check. Each reason starts with the name of the
/// system, and a detected answer has one or more reasons.
typedef SystemAnswer = ({CheckState state, List<String> reasons});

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

  /// Null when the system has no such information.
  FutureOr<InstallSourceMessage?> installSource() => null;

  /// Null when the package has no identifier on this system.
  FutureOr<DeviceIdMessage?> deviceId() => null;

  /// Empty when the system gives none.
  FutureOr<List<String>> appSigners() => const [];
}
