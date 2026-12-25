import 'package:flutter/foundation.dart';

import 'messages.g.dart';

/// One identifier for this app on this device.
///
/// On Android and iOS it stays the same when the user removes the app and
/// installs it again. It changes after the user erases the device, and a
/// different device has a different value.
///
/// On Windows, macOS and Linux it is a random value in a file of the app data
/// ([DeviceIdKind.localFile]). It goes away when this data is deleted, for
/// example with an MSIX app or a Snap, and it can stay after the uninstall of
/// another app. Two computers from one disk image can have the same value. App
/// data that moved to another computer keeps the value, with the signal
/// `win_identifier_from_other_device`, `mac_identifier_from_other_device` or
/// `linux_identifier_from_other_device`.
///
/// It is information for the app, not a check and not a proof: a changed
/// app can send any value. On the server, use it together with a device
/// and app proof.
@immutable
class DeviceId {
  /// Creates a device identifier answer.
  const DeviceId({
    required this.kind,
    required this.signals,
    this.value,
  });

  /// Where [value] comes from.
  final DeviceIdKind kind;

  /// The identifier. Null when [kind] is [DeviceIdKind.unknown].
  final String? value;

  /// Short machine-readable codes that explain the answer, for example
  /// `new_identifier`. Send them to your server or your log. Do not show
  /// them to the end user.
  final List<String> signals;

  /// True when this call made the identifier: the first call on this
  /// device, or the first call after the stored value was lost.
  ///
  /// On Windows, macOS and Linux it is false when a scan with [Threat.deviceBinding]
  /// made the identifier before this call.
  bool get isNew => signals.contains('new_identifier');

  /// True when the device cannot read the stored identifier now, for
  /// example before the first unlock after a restart. Call again later.
  bool get canRetry => signals.contains('keychain_unavailable');

  /// True for an iPhone or iPad app that runs on a Mac.
  bool get isIosAppOnMac => signals.contains('ios_app_on_mac');

  /// The answer as JSON values, for a server or a log.
  Map<String, Object?> toJson() => {'kind': kind.name, 'value': value, 'signals': signals};

  @override
  String toString() => 'DeviceId(${kind.name}, value: $value, signals: $signals)';
}
