import 'package:flutter/foundation.dart';

/// The earliest and the latest possible real time of one moment.
///
/// It comes from the last trusted time and the time since the start of the
/// device, never from the device clock. It is as right as the trusted time
/// that your server gave.
///
/// - **An expiry:** use the later one of the device clock and [earliest].
/// - **An unlock date, a daily reward:** open it only when [earliest] has
///   reached the date. With no [earliest], ask your server.
@immutable
class TrustedTimeRange {
  /// Creates a range. With no values it says that nothing is known.
  const TrustedTimeRange({this.earliest, this.latest});

  /// The real time is not before this one, in UTC. Null when there is no
  /// trusted time or when it cannot be read.
  ///
  /// After a restart of the device it does not count the time when the device
  /// was off (a Mac normally counts it), and the time after the last check
  /// before the restart.
  final DateTime? earliest;

  /// The real time is not after this one, in UTC. Null when [isProved] is false.
  final DateTime? latest;

  /// True when the device did not start again after the trusted time, so both
  /// ends are known. A person who controls the device can change the saved
  /// time, so this is no proof against that person.
  bool get isProved => latest != null;

  @override
  String toString() => 'TrustedTimeRange(earliest: $earliest, latest: $latest)';
}
