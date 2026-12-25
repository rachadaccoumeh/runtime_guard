import 'dart:ffi';
import 'dart:io';

import 'linux_macos_native.dart';
import 'system_call.dart';

// Reads which package system started the running Linux app. The rules are in
// linux_package_rules.dart. No Flutter import, so that tool/soak can compile it.

/// The package systems of Linux.
enum LinuxFormat {
  /// Flatpak.
  flatpak,

  /// A Snap from a store.
  snap,

  /// A Snap from a local file. Its revision starts with `x`.
  localSnap,

  /// An AppImage file.
  appImage,

  /// A package of the system, for example deb or rpm.
  system,

  /// None of them.
  none,
}

/// The package of the app. [name] is the identifier of a Flatpak or the name of a Snap,
/// or null when it could not be read. The other formats have none.
typedef LinuxPackage = ({LinuxFormat format, String? name});

/// Reads the package of the main program [program], a path with no links. Each program
/// that a Snap or an AppImage starts gets its values, so the path must be below its folder.
///
/// The user can change each of these values. Throws when a read fails.
LinuxPackage readLinuxPackage(
  String program, {
  required Map<String, String> environment,
  String flatpakInfo = '/.flatpak-info',
}) {
  final info = File(flatpakInfo);
  if (info.existsSync()) return (format: LinuxFormat.flatpak, name: _flatpakName(info.readAsLinesSync()));
  final snap = snapFolderOf(program, environment);
  if (snap != null) {
    final isLocal = snap.split('/').last.startsWith('x');
    return (format: isLocal ? LinuxFormat.localSnap : LinuxFormat.snap, name: environment['SNAP_NAME']);
  }
  if (imageFolderOf(program, environment) != null) return (format: LinuxFormat.appImage, name: null);
  final isSystem = isInSystemFolder(program) && isReadOnly(program) && isReadOnly(File(program).parent.path);
  return (format: isSystem ? LinuxFormat.system : LinuxFormat.none, name: null);
}

/// The folder of the Snap that has [program], or null.
String? snapFolderOf(String program, Map<String, String> environment) {
  final snap = _folder(environment['SNAP']);
  return snap != null && program.startsWith('$snap/') ? snap : null;
}

/// The folder of the open AppImage that has [program], or null.
String? imageFolderOf(String program, Map<String, String> environment) {
  final image = _folder(environment['APPDIR']);
  return image != null && environment['APPIMAGE'] != null && program.startsWith('$image/') ? image : null;
}

/// The value of `name` in the part `[Application]`.
String? _flatpakName(List<String> lines) {
  final name = lines
      .skipWhile((line) => line != '[Application]')
      .skip(1)
      .takeWhile((line) => !line.startsWith('['))
      .where((line) => line.startsWith('name='))
      .firstOrNull
      ?.substring('name='.length);
  return name == null || name.isEmpty ? null : name;
}

/// The folder at [path] with no links, or null when it is not there.
String? _folder(String? path) {
  final folder = Directory(path ?? '');
  return path != null && folder.existsSync() ? folder.resolveSymbolicLinksSync() : null;
}

/// True for a folder where the package system puts programs, and not the user.
bool isInSystemFolder(String path) =>
    path.startsWith('/opt/') || path.startsWith('/usr/') && !path.startsWith('/usr/local/');

/// True when this user cannot write the file or the folder at [path].
bool isReadOnly(String path) {
  int? ask(int right) => withPath(path, (text) => systemCall('access', -1, () => _access(text, right)));
  // Each error looks like "no right", so first ask if the file is there.
  if (ask(_exists) != 0) throw StateError('access failed');
  return ask(_write) == -1;
}

const int _exists = 0; // F_OK
const int _write = 2; // W_OK

@Native<Int Function(Pointer<Uint8>, Int)>(symbol: 'access')
external int _access(Pointer<Uint8> path, int right);
