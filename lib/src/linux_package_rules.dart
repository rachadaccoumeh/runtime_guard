import 'linux_package.dart';
import 'messages.g.dart';
import 'system_checks.dart';

/// The decisions about the package of a Linux app. Each function gets the values that
/// `linux_package.dart` read, so a test has all cases on each computer.

/// Compares the name of the Flatpak or of the Snap with [names], which is not empty.
///
/// The name is no proof: a copy that keeps it is clean. Linux has no signature of the
/// running app that this check could read.
SystemAnswer checkLinuxPackage(LinuxPackage package, List<String> names) => switch (package) {
      (format: LinuxFormat.flatpak || LinuxFormat.snap || LinuxFormat.localSnap, :final name) => name == null
          ? (state: CheckState.unknown, reasons: const ['linux_package_unreadable'])
          : names.contains(name)
              ? (state: CheckState.clean, reasons: const [])
              : (state: CheckState.detected, reasons: const ['linux_other_package']),
      _ => (state: CheckState.notSupported, reasons: const ['linux_not_configured']),
    };

/// The source of the app.
InstallSourceMessage linuxInstallSource(LinuxPackage package) {
  final (kind, signal) = switch (package.format) {
    LinuxFormat.flatpak => (InstallSourceKind.flatpak, null),
    LinuxFormat.snap => (InstallSourceKind.snap, null),
    LinuxFormat.localSnap => (InstallSourceKind.development, 'linux_snap_local'),
    LinuxFormat.appImage => (InstallSourceKind.appImage, null),
    LinuxFormat.system => (InstallSourceKind.systemPackage, null),
    LinuxFormat.none => (InstallSourceKind.unknown, 'linux_no_package'),
  };
  return InstallSourceMessage(kind: kind, signals: [?signal]);
}
