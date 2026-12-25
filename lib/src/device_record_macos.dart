import 'dart:convert';
import 'dart:ffi';
import 'dart:io';

import 'app_files.dart';
import 'device_record.dart';
import 'linux_macos_native.dart';
import 'macos_native.dart';
import 'system_call.dart';

/// The name and the folder of a macOS app.
mixin MacosAppFiles on AppFiles {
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
}

/// The device record of macOS.
class MacosDeviceRecord extends DeviceRecord with MacosAppFiles {
  @override
  String machineValue() => macHostId();

  @override
  void protect(File file) => closeForOthers(file);

  @override
  bool moveNew(String path, String newPath) => linkFile(path, newPath);
}

const int _idBytes = 16;

/// The identifier of this Mac. A new logic board has another one.
String macHostId() => withMacMemory((memory) {
      final id = memory<Uint8>(_idBytes);
      // The longest wait: one second and zero nanoseconds.
      final wait = memory<Int64>(2 * sizeOf<Int64>())..value = 1;
      if (systemCall('gethostuuid', -1, () => _getHostUuid(id, wait)) != 0) throw StateError('gethostuuid failed');
      return base64.encode(id.asTypedList(_idBytes));
    });

// Not a leaf call, because it can wait.
@Native<Int Function(Pointer<Uint8>, Pointer<Int64>)>(symbol: 'gethostuuid')
external int _getHostUuid(Pointer<Uint8> id, Pointer<Int64> wait);

@Native<Pointer<Void> Function()>(symbol: 'CFBundleGetMainBundle')
external Pointer<Void> _mainBundle();

@Native<Pointer<Void> Function(Pointer<Void>)>(symbol: 'CFBundleGetIdentifier')
external Pointer<Void> _bundleIdentifier(Pointer<Void> bundle);
