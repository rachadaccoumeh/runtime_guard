import 'dart:convert';
import 'dart:ffi';
import 'dart:io';

import 'device_record_linux.dart';
import 'linux_computer.dart';
import 'linux_package.dart';
import 'linux_process.dart';
import 'no_such_fact.dart';
import 'system_call.dart';
import 'system_fact.dart';
import 'tool_library.dart';

// Reads the facts of a Linux computer for `systemFacts()`, only from files and with no
// service. No Flutter import, so that tool/soak can compile it.

/// The reader of each fact that Linux has. Null is a failed read.
const Map<SystemFact, Object? Function()> linuxFacts = {
  SystemFact.secureBoot: _secureBoot,
  SystemFact.secureHardware: readLinuxTpm,
  SystemFact.sandbox: _sandbox,
  SystemFact.foreignLibraries: _foreignLibraries,
  SystemFact.appFolderWritable: _isAppWritable,
  SystemFact.programReplaced: _isProgramReplaced,
  SystemFact.displayServer: _displayServer,
  SystemFact.loaderVariables: _loaderVariables,
  SystemFact.storageEncrypted: _isStorageEncrypted,
};

/// The facts of [linuxFacts] that belong to the thread of the window.
const Set<SystemFact> linuxFactsInMain = {SystemFact.displayServer};

final String _program = Platform.resolvedExecutable;

bool? _secureBoot() => _sandbox().isEmpty ? readLinuxSecureBoot() : throw const NoSuchFact();

/// Reads the two values of the firmware. In its setup mode it does not test the system.
bool? readLinuxSecureBoot({String firmware = '/sys/firmware/efi'}) {
  if (!Directory(firmware).existsSync()) throw const NoSuchFact();
  int? valueOf(String name) {
    final bytes = File('$firmware/efivars/$name-8be4df61-93ca-11d2-aa0d-00e098032b8c').readAsBytesSync();
    // The first four bytes are the kind of the value.
    return bytes.length == 5 ? bytes[4] : null;
  }

  return switch ((valueOf('SecureBoot'), valueOf('SetupMode'))) {
    (0, _) || (_, 1) => false,
    (1, 0) => true,
    _ => null,
  };
}

/// True when a TPM with version 2 is there. Linux with no driver for it has no [folder].
bool readLinuxTpm({String folder = '/sys/class/tpm'}) => {
      for (final chip in Directory(folder).listSync()) File('${chip.path}/tpm_version_major').readAsStringSync().trim(),
    }.contains('2');

String _sandbox() => readLinuxSandbox(_program, environment: Platform.environment);

/// The name of the sandbox or the container of [program], or an empty text.
String readLinuxSandbox(
  String program, {
  required Map<String, String> environment,
  String flatpakInfo = '/.flatpak-info',
  String podmanMark = '/run/.containerenv',
  String dockerMark = '/.dockerenv',
}) =>
    switch (linuxSandboxOf(program, environment: environment, flatpakInfo: flatpakInfo)) {
      LinuxSandbox.flatpak => 'flatpak',
      LinuxSandbox.snap => 'snap',
      LinuxSandbox.none when File(podmanMark).existsSync() => 'podman',
      LinuxSandbox.none when File(dockerMark).existsSync() => 'docker',
      LinuxSandbox.none => '',
    };

List<String>? _foreignLibraries() {
  final maps = readLinuxText('/proc/self/maps');
  return maps == null
      ? null
      : foreignLinuxLibraries(
          maps,
          program: _program,
          folders: [File(_program).parent.path, ?imageFolderOf(_program, Platform.environment)],
        );
}

/// The names of the files with code in the memory list [maps] that are not from the
/// [folders] of the app and not from Linux. Null when [program] is not in the list.
List<String>? foreignLinuxLibraries(String maps, {required String program, required List<String> folders}) {
  final paths = {
    for (final line in const LineSplitter().convert(maps))
      // The address, the rights, the place in the file, the device, the number, the path.
      ?RegExp(r'^\S+ ..x\S* \S+ \S+ \d+ +(/.*)$').firstMatch(line)?[1],
  };
  if (!paths.contains(program)) return null;
  return {
    for (final path in paths)
      if (!_systemFolders.any(path.startsWith) && !folders.any((folder) => path.startsWith('$folder/')))
        linuxFileName(path),
  }.take(maxNames).toList();
}

bool? _isAppWritable() => isLinuxAppWritable(_program, user: readLinuxUser().user);

/// True when this user can change [program], the Dart code, or a folder of them. Null for
/// the root [user], who can write each file.
bool? isLinuxAppWritable(String program, {required int? user}) {
  if (user == null || user == 0) return null;
  final folder = File(program).parent.path;
  return [program, folder, '$folder/lib', '$folder/lib/libapp.so'].any((path) => !isReadOnly(path));
}

/// A Flatpak keeps the old files for the running app and makes a mark. A Snap and an AppImage
/// also keep them and make none.
bool _isProgramReplaced() => switch (linuxSandboxOf(_program, environment: Platform.environment)) {
      LinuxSandbox.flatpak => File('/app/.updated').existsSync(),
      LinuxSandbox.none when imageFolderOf(_program, Platform.environment) == null => isLinuxProgramReplaced(),
      _ => throw const NoSuchFact(),
    };

/// Linux marks the link to a program whose file is gone.
bool isLinuxProgramReplaced({String program = '/proc/self/exe'}) => Link(program).targetSync().endsWith(' (deleted)');

List<String> _loaderVariables() => readLoaderVariables(Platform.environment);

/// The names of the variables of the loader that have a value, and of the file that works
/// as `LD_PRELOAD` for each program.
List<String> readLoaderVariables(Map<String, String> environment, {String preloadFile = '/etc/ld.so.preload'}) {
  final file = File(preloadFile);
  return [
    for (final name in const ['LD_PRELOAD', 'LD_AUDIT', 'LD_LIBRARY_PATH'])
      if (environment[name]?.isNotEmpty ?? false) name,
    if (file.existsSync() && file.lengthSync() > 0) 'ld.so.preload',
  ];
}

String? _displayServer() {
  final display = systemCall('gdk_display_get_default', nullptr, _display);
  if (display == nullptr) return null;
  final name = systemCall('g_type_name_from_instance', nullptr, () => _typeName(display));
  if (name == nullptr) return null;
  var length = 0;
  while (name[length] != 0) {
    length++;
  }
  return switch (ascii.decode(name.asTypedList(length))) {
    'GdkWaylandDisplay' => 'wayland',
    'GdkX11Display' => 'x11',
    _ => null,
  };
}

/// True, or null when nobody knows it.
bool? _isStorageEncrypted() {
  final folder = Directory(LinuxDeviceRecord().dataFolder!).resolveSymbolicLinksSync();
  final device = linuxDeviceOf(folder, File('/proc/self/mountinfo').readAsStringSync());
  return device == null ? null : isLinuxDeviceEncrypted(device.path, isBtrfs: device.isBtrfs);
}

/// The disk of [folder], a path with no links, in the text of `/proc/self/mountinfo`. Null
/// when it has none.
({String path, bool isBtrfs})? linuxDeviceOf(String folder, String mounts) {
  // Linux writes a space as `\040`.
  String text(String field) =>
      field.replaceAllMapped(RegExp(r'\\([0-7]{3})'), (code) => String.fromCharCode(int.parse(code[1]!, radix: 8)));
  var place = '';
  ({String path, bool isBtrfs})? device;
  for (final line in const LineSplitter().convert(mounts)) {
    // The numbers, the root, the place, the options, a dash, the kind and the disk.
    final fields = RegExp(r'^\d+ \d+ \S+ \S+ (\S+) .*? - (\S+) (\S+)').firstMatch(line);
    if (fields == null) continue;
    final next = text(fields[1]!);
    // A later mount at the same place covers the one before.
    if (next.length < place.length || next != '/' && folder != next && !folder.startsWith('$next/')) continue;
    place = next;
    device = (path: text(fields[3]!), isBtrfs: fields[2] == 'btrfs');
  }
  return device != null && device.path.startsWith('/') ? device : null;
}

/// True when [device] is encrypted or when each disk below it is, for example with LVM.
/// A Btrfs volume can be on more disks, and the mount shows only one of them.
bool? isLinuxDeviceEncrypted(
  String device, {
  required bool isBtrfs,
  String blocks = '/sys/class/block',
  String volumes = '/sys/fs/btrfs',
}) {
  final name = File(device).resolveSymbolicLinksSync().split('/').last;
  final disks = isBtrfs ? _btrfsDisks(name, volumes) : [name];
  return disks.isNotEmpty && disks.every((disk) => _isBlockEncrypted(disk, blocks)) ? true : null;
}

/// The names of all disks of the volume that has the disk [name]. Empty when it is not found.
List<String> _btrfsDisks(String name, String volumes) {
  for (final volume in Directory(volumes).listSync()) {
    final disks = Directory('${volume.path}/devices');
    if (!disks.existsSync()) continue;
    final names = [for (final disk in disks.listSync()) disk.path.split('/').last];
    if (names.contains(name)) return names;
  }
  return const [];
}

bool _isBlockEncrypted(String name, String blocks) {
  // `CRYPT-VERITY` and `CRYPT-INTEGRITY` only compare the data.
  final kind = RegExp('^CRYPT-(LUKS[12]|PLAIN|TCRYPT|BITLK|FVAULT2)-');
  if (kind.hasMatch(readLinuxText('$blocks/$name/dm/uuid') ?? '')) return true;
  final below = Directory('$blocks/$name/slaves');
  final names = below.existsSync() ? [for (final disk in below.listSync()) disk.path.split('/').last] : const <String>[];
  return names.isNotEmpty && names.every((name) => _isBlockEncrypted(name, blocks));
}

/// Folders where only the package system writes. A sandbox has its files in some of them.
const List<String> _systemFolders = [
  '/usr/', '/lib/', '/lib64/', '/app/', '/snap/', '/var/lib/snapd/snap/', '/nix/store/', '/gnu/store/', //
];

@Native<Pointer<Void> Function()>(symbol: 'gdk_display_get_default')
external Pointer<Void> _display();

@Native<Pointer<Uint8> Function(Pointer<Void>)>(symbol: 'g_type_name_from_instance')
external Pointer<Uint8> _typeName(Pointer<Void> object);
