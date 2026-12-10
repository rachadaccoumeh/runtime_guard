import 'package:flutter/foundation.dart';

/// What the system shows the end user for one installed app.
@immutable
class InstalledApp {
  /// Creates the description of an installed app.
  const InstalledApp({required this.packageName, required this.label, this.icon});

  /// The package name of the app.
  final String packageName;

  /// The name of the app below its icon.
  final String label;

  /// The icon as a PNG image, for `Image.memory`. Null when the system
  /// gives no icon.
  final Uint8List? icon;
}
