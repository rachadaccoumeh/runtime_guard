import 'dart:convert';
import 'dart:ffi';
import 'dart:typed_data';

import 'clock_file_device.dart';
import 'device_record_macos.dart';
import 'macos_native.dart';
import 'system_call.dart';

/// The clocks of macOS. Each call also works in the App Sandbox.
class MacosClockDevice extends ClockFileDevice with MacosAppFiles {
  /// Counts the time in sleep, as `mach_continuous_time` does.
  static const int _clockMonotonicRaw = 4;

  @override
  int tick() {
    final nanoseconds = systemCall('clock_gettime_nsec_np', 0, () => _clockGettimeNanoseconds(_clockMonotonicRaw));
    if (nanoseconds == 0) throw StateError('clock_gettime_nsec_np failed');
    return nanoseconds ~/ 1000000;
  }

  /// The first of two numbers of 8 bytes, in microseconds. Apple does not
  /// document it, so it is only used for a lower limit.
  @override
  int? counter() {
    final Uint8List bytes;
    try {
      bytes = macSystemValue('kern.monotonicclock_usecs');
    } on StateError {
      // A virtual machine can have none.
      return null;
    }
    if (bytes.length != 16) return null;
    final microseconds = ByteData.sublistView(bytes).getInt64(0, Endian.host);
    return microseconds > 0 ? microseconds ~/ 1000 : null;
  }

  @override
  String bootId() => _text(macSystemValue('kern.bootsessionuuid'));

  @override
  String deviceId() => macHostId();

  static String _text(Uint8List bytes) => ascii.decode(bytes.takeWhile((byte) => byte != 0).toList());
}

@Native<Uint64 Function(UnsignedInt)>(symbol: 'clock_gettime_nsec_np', isLeaf: true)
external int _clockGettimeNanoseconds(int clock);
