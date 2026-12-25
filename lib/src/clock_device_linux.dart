import 'dart:ffi';
import 'dart:io';

import 'clock_file_device.dart';
import 'device_record_linux.dart';
import 'system_call.dart';

/// The clocks of Linux.
class LinuxClockDevice extends ClockFileDevice with LinuxAppFiles {
  /// Counts the time in sleep. `CLOCK_MONOTONIC`, which `Stopwatch` uses, does not.
  static const int _clockBoottime = 7;

  @override
  int tick() {
    final time = Struct.create<_Timespec>();
    if (systemCall('clock_gettime', -1, () => _clockGettime(_clockBoottime, time.address)) != 0) {
      throw StateError('clock_gettime failed');
    }
    return time.seconds * 1000 + time.nanoseconds ~/ 1000000;
  }

  @override
  String bootId() => File('/proc/sys/kernel/random/boot_id').readAsStringSync().trim();

  @override
  String deviceId() => File('/etc/machine-id').readAsStringSync().trim();

  @override
  String? get dataFolder => linuxStateFolder(Platform.environment);
}

/// The folder for the state of apps. A Flatpak before 1.14 gives no `XDG_STATE_HOME`, and its
/// home folder can be a new one at each start. Later versions give this folder.
String? linuxStateFolder(Map<String, String> environment) => linuxFolder(
      environment,
      'XDG_STATE_HOME',
      switch (environment['FLATPAK_ID']) {
        final id? when id.isNotEmpty => '.var/app/$id/.local/state',
        _ => '.local/state',
      },
    );

final class _Timespec extends Struct {
  @Long()
  external int seconds;

  @Long()
  external int nanoseconds;
}

@Native<Int Function(Int, Pointer<_Timespec>)>(symbol: 'clock_gettime', isLeaf: true)
external int _clockGettime(int clock, Pointer<_Timespec> time);
