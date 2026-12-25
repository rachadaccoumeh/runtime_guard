import 'dart:convert';
import 'dart:ffi';
import 'dart:io';

import 'macos_access_list.dart';
import 'macos_file_owners.dart';
import 'slow_reads.dart';
import 'system_call.dart';

// What the Linux and the macOS code share: memory of the C library and the
// rights of a file. No Flutter import, so that tool/soak can compile it.

const int _fileOfUser = 0x180; // 0600: read and write
const int _folderOfUser = 0x1c0; // 0700: also open the folder

/// Closes the file or the folder at [path] for the other users of the computer.
/// False when it did not work. It can throw, for example after the time limit.
Future<bool> protectFileOfUser(String path) =>
    // The key is new for each call: a file that the app made again after the
    // first call must not get the answer of the old one.
    SlowReads.shared.run(Object(), () => _protect(path), limit: const Duration(seconds: 5));

bool _protect(String path) => switch (FileSystemEntity.typeSync(path)) {
      FileSystemEntityType.file => _setAndTest(path, _fileOfUser),
      FileSystemEntityType.directory => _setAndTest(path, _folderOfUser),
      _ => false,
    };

/// Some disks, for example with FAT, say yes and keep the old rights. A Mac can also mount a
/// disk so that each user counts as the owner of each file.
bool _setAndTest(String path, int mode) =>
    setFileMode(path, mode) &&
    FileStat.statSync(path).mode & 0x1ff == mode &&
    (!Platform.isMacOS || (withPath(path, hasMacFileOwners) ?? 0) == 1);

/// Sets the rights of the file at [path], or of the target of a link.
bool setFileMode(String path, int mode) =>
    withPath(path, (text) {
      final result = systemCall('chmod', -1, () => _chmod(text, mode));
      return result != 0 || !Platform.isMacOS || removeMacAccessList(text) ? result : -1;
    }) ==
    0;

/// Closes the new [file] for the other users of the computer.
void closeForOthers(File file) {
  if (!setFileMode(file.path, _fileOfUser)) throw FileSystemException('chmod failed', file.path);
}

/// Gives the file at [path] the second name [newPath]. False when a file has this name, or
/// for an error: some disks permit no second name.
bool linkFile(String path, String newPath) =>
    withPath(path, (from) => withPath(newPath, (to) => systemCall('link', -1, () => _link(from, to))) ?? -1) == 0;

/// Gives [path] to a function of the C library. Null when the text cannot go there.
int? withPath(String path, int Function(Pointer<Uint8> path) action) {
  final bytes = utf8.encode(path);
  // The system would read only the part before it.
  if (bytes.contains(0)) return null;
  final text = systemCall('calloc', nullptr, () => allocateZeros(1, bytes.length + 1));
  if (text == nullptr) return null;
  try {
    text.cast<Uint8>().asTypedList(bytes.length).setAll(0, bytes);
    return action(text.cast());
  } finally {
    freeMemory(text);
  }
}

/// Memory with zeros for [count] times [bytes], or a null pointer.
@Native<Pointer<Void> Function(Size, Size)>(symbol: 'calloc')
external Pointer<Void> allocateZeros(int count, int bytes);

/// Frees the memory of [allocateZeros].
@Native<Void Function(Pointer<Void>)>(symbol: 'free')
external void freeMemory(Pointer<Void> block);

// Not a leaf call, because it can wait for a network folder.
@Native<Int Function(Pointer<Uint8>, Uint32)>(symbol: 'chmod')
external int _chmod(Pointer<Uint8> path, int mode);

@Native<Int Function(Pointer<Uint8>, Pointer<Uint8>)>(symbol: 'link')
external int _link(Pointer<Uint8> path, Pointer<Uint8> newPath);
