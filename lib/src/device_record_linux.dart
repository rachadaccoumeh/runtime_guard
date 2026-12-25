import 'dart:convert';
import 'dart:ffi';
import 'dart:io';

import 'app_files.dart';
import 'device_record.dart';
import 'linux_macos_native.dart';
import 'system_call.dart';

/// The name and the files of a Linux app.
mixin LinuxAppFiles on AppFiles {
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
  void protect(File file) => closeForOthers(file);
}

/// The device record of Linux.
class LinuxDeviceRecord extends DeviceRecord with LinuxAppFiles {
  /// Not the state folder of the clock: Flutter plugins keep the data of the app here, so a
  /// copy of the app data has the record too.
  @override
  String? get dataFolder => linuxFolder(Platform.environment, 'XDG_DATA_HOME', '.local/share');

  @override
  String machineValue() => linuxMachineId(File('/etc/machine-id').readAsStringSync());

  @override
  bool moveNew(String path, String newPath) => linkFile(path, newPath);
}

/// The folder of the user in [variable] of the XDG rules, or [fallback] in the home folder.
String? linuxFolder(Map<String, String> environment, String variable, String fallback) {
  final folder = environment[variable];
  // The XDG rules say to ignore a relative path.
  if (folder != null && folder.startsWith('/')) return folder;
  final home = environment['HOME'];
  return home == null || home.isEmpty ? null : '$home/$fallback';
}

/// The identifier in [text], the content of `/etc/machine-id`. An image of a system that did
/// not start yet has none, or the word "uninitialized".
String linuxMachineId(String text) {
  final id = text.trim();
  if (!RegExp(r'^(?!0{32})[0-9a-fA-F]{32}$').hasMatch(id)) throw const FormatException('no machine-id');
  return id;
}

@Native<Pointer<Void> Function()>(symbol: 'g_application_get_default')
external Pointer<Void> _applicationDefault();

@Native<Pointer<Uint8> Function(Pointer<Void>)>(symbol: 'g_application_get_application_id')
external Pointer<Uint8> _applicationId(Pointer<Void> application);
