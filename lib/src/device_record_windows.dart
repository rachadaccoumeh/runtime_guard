import 'dart:ffi';
import 'dart:io';

import 'app_files.dart';
import 'device_record.dart';
import 'system_call.dart';
import 'windows_native.dart';

/// The name and the folder of a Windows app.
mixin WindowsAppFiles on AppFiles {
  @override
  String? get dataFolder => Platform.environment['LOCALAPPDATA'];

  /// The family name of an app from the store or from an MSIX file: its path
  /// changes with each update. Null for each other app.
  @override
  String? get appId => withMemory((memory) {
        const characters = 128;
        final size = memory<Uint32>(sizeOf<Uint32>())..value = characters;
        final name = memory<Uint16>(characters * sizeOf<Uint16>());
        if (systemCall('GetCurrentPackageFamilyName', noPackage, () => packageFamilyName(size, name)) != 0) return null;
        // The size includes the zero at the end.
        return String.fromCharCodes(name.asTypedList(size.value - 1));
      });
}

/// The device record of Windows.
class WindowsDeviceRecord extends DeviceRecord with WindowsAppFiles {
  /// Windows makes it at its installation, and a normal user can read it.
  @override
  String machineValue() =>
      windowsRegistryText(r'SOFTWARE\Microsoft\Cryptography', 'MachineGuid') ??
      (throw StateError('no MachineGuid'));

  @override
  bool moveNew(String path, String newPath) => withMemory((memory) {
        final from = memory.wide(path);
        final to = memory.wide(newPath);
        // With no option it does not replace a file.
        return systemCall('MoveFileExW', 0, () => _moveFile(from, to, 0)) != 0;
      });
}

final _moveFile = kernel32.lookupFunction<Int32 Function(Pointer<Uint16>, Pointer<Uint16>, Uint32),
    int Function(Pointer<Uint16>, Pointer<Uint16>, int)>('MoveFileExW');
