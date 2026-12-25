import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'clock_file_device.dart';
import 'macos_native.dart';
import 'system_call.dart';

/// The clocks of macOS. Each call also works in the App Sandbox.
class MacosClockDevice extends ClockFileDevice {
  /// Counts the time in sleep, as `mach_continuous_time` does.
  static const int _clockMonotonicRaw = 4;
  static const int _idBytes = 16;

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
  String deviceId() => withMacMemory((memory) {
        final id = memory<Uint8>(_idBytes);
        // The longest wait: one second and zero nanoseconds.
        final wait = memory<Int64>(2 * sizeOf<Int64>())..value = 1;
        if (systemCall('gethostuuid', -1, () => _getHostUuid(id, wait)) != 0) throw StateError('gethostuuid failed');
        return base64.encode(id.asTypedList(_idBytes));
      });

  /// In the App Sandbox, `HOME` is the container of the app.
  @override
  String? get dataFolder {
    final home = Platform.environment['HOME'];
    return home == null || home.isEmpty ? null : '$home/Library/Application Support';
  }

  /// The bundle identifier.
  @override
  String? get appId {
    final bundle = systemCall('CFBundleGetMainBundle', nullptr, _mainBundle);
    if (bundle == nullptr) return null;
    return macText(systemCall('CFBundleGetIdentifier', nullptr, () => _bundleIdentifier(bundle)));
  }

  static String _text(Uint8List bytes) => ascii.decode(bytes.takeWhile((byte) => byte != 0).toList());
}

@Native<Uint64 Function(UnsignedInt)>(symbol: 'clock_gettime_nsec_np', isLeaf: true)
external int _clockGettimeNanoseconds(int clock);

// Not a leaf call, because it can wait.
@Native<Int Function(Pointer<Uint8>, Pointer<Int64>)>(symbol: 'gethostuuid')
external int _getHostUuid(Pointer<Uint8> id, Pointer<Int64> wait);

@Native<Pointer<Void> Function()>(symbol: 'CFBundleGetMainBundle')
external Pointer<Void> _mainBundle();

@Native<Pointer<Void> Function(Pointer<Void>)>(symbol: 'CFBundleGetIdentifier')
external Pointer<Void> _bundleIdentifier(Pointer<Void> bundle);
