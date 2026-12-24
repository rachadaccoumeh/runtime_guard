import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'clock_file_device.dart';
import 'system_call.dart';

/// The clocks of Linux.
class LinuxClockDevice extends ClockFileDevice {
  /// Counts the time in sleep. `CLOCK_MONOTONIC`, which `Stopwatch` uses, does not.
  static const int _clockBoottime = 7;

  /// Read and write for the user only.
  static const int _ownerOnly = 0x180; // 0600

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
  String? get dataFolder {
    final environment = Platform.environment;
    final state = environment['XDG_STATE_HOME'];
    // The XDG rules say to ignore a relative path.
    if (state != null && state.startsWith('/')) return state;
    final home = environment['HOME'];
    return home == null || home.isEmpty ? null : '$home/.local/state';
  }

  /// The identifier of the GTK app, which Flutter puts in each Linux app. It
  /// stays the same for an AppImage or a Snap, where the path changes.
  @override
  String? get appId {
    final app = systemCall('g_application_get_default', nullptr, _applicationDefault);
    if (app == nullptr) return null;
    final id = systemCall('g_application_get_application_id', nullptr, () => _applicationId(app));
    if (id == nullptr) return null;
    var length = 0;
    while (id[length] != 0) {
      length++;
    }
    return ascii.decode(id.asTypedList(length));
  }

  @override
  void protect(File file) {
    final path = Uint8List.fromList([...utf8.encode(file.path), 0]);
    if (systemCall('chmod', -1, () => _chmod(path.address, _ownerOnly)) != 0) {
      throw FileSystemException('chmod failed', file.path);
    }
  }
}

final class _Timespec extends Struct {
  @Long()
  external int seconds;

  @Long()
  external int nanoseconds;
}

@Native<Int Function(Int, Pointer<_Timespec>)>(symbol: 'clock_gettime', isLeaf: true)
external int _clockGettime(int clock, Pointer<_Timespec> time);

@Native<Int Function(Pointer<Uint8>, Uint32)>(symbol: 'chmod', isLeaf: true)
external int _chmod(Pointer<Uint8> path, int mode);

@Native<Pointer<Void> Function()>(symbol: 'g_application_get_default')
external Pointer<Void> _applicationDefault();

@Native<Pointer<Uint8> Function(Pointer<Void>)>(symbol: 'g_application_get_application_id')
external Pointer<Uint8> _applicationId(Pointer<Void> application);
