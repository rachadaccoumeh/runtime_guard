import 'dart:io';

import 'clock_device_linux.dart';
import 'clock_device_macos.dart';
import 'clock_device_windows.dart';
import 'clock_record_store.dart';

/// The clocks of this desktop system, or null on each other system. Android
/// and iOS have this check in their own code.
///
/// The compiler knows the system, so a phone app does not have the code of
/// the three classes.
ClockDevice? systemClockDevice() {
  // A test of an app must not write to the real folders of the developer.
  if (Platform.environment.containsKey('FLUTTER_TEST')) return null;
  if (Platform.isLinux) return LinuxClockDevice();
  if (Platform.isMacOS) return MacosClockDevice();
  if (Platform.isWindows) return WindowsClockDevice();
  return null;
}
