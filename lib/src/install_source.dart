import 'package:flutter/foundation.dart';

import 'messages.g.dart';

/// How the app came to the device.
///
/// It is information for the app, not a check: it has no state and no
/// action. Use `Threat.unofficialStore` to treat a source as a threat.
@immutable
class InstallSource {
  /// Creates an install source.
  const InstallSource({
    required this.kind,
    required this.signals,
    this.installer,
  });

  /// The kind of source.
  final InstallSourceKind kind;

  /// Android: the package name of the app that did the install, for
  /// example of a store. iOS: the identifier of the marketplace. Null
  /// when the platform gives no name.
  final String? installer;

  /// Short machine-readable codes that explain [kind], for example
  /// `receipt_name`. Send them to your server or your log. Do not show
  /// them to the end user.
  final List<String> signals;

  /// True for an iPhone or iPad app that runs on a Mac.
  bool get isIosAppOnMac => signals.contains('ios_app_on_mac');

  /// The answer as JSON values, for a server or a log.
  Map<String, Object?> toJson() => {'kind': kind.name, 'installer': installer, 'signals': signals};

  @override
  String toString() => 'InstallSource(${kind.name}, installer: $installer, signals: $signals)';
}
