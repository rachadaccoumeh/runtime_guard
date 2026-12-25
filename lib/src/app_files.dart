import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'sha256.dart';

/// The folder of this app on a desktop system, where the records of the package are.
mixin AppFiles {
  /// The folder of the user where apps keep their data on this computer, or null.
  String? get dataFolder;

  /// The identifier that the developer gave the app in the system, or null
  /// when it has none.
  String? get appId;

  late final String? _id = _appIdOrNull();

  /// False when the system has no identifier for the app that can name a folder.
  bool get hasAppId => _id != null;

  /// The name of this app for the system. Two apps must not share a record.
  ///
  /// shortcut: an app with no identifier gets a hash of the path of its program, so a
  /// moved app starts with no record. A name that the app gives itself would end that.
  late final String appName = _id ?? 'runtime_guard_${_pathHash()}';

  /// The record [name] in the folder of this app, or null when the system gives no folder.
  File? fileOf(String name) => switch (dataFolder) {
        final folder? => File([folder, appName, name].join(Platform.pathSeparator)),
        null => null,
      };

  /// Closes the new, empty [file] for other users.
  void protect(File file) {}

  /// Runs [action] again for a short time when the file is busy. Windows refuses a file while
  /// another process moves or examines it. It sleeps, so call it only in the helper isolate.
  static T whenFree<T>(T Function() action) {
    for (var tries = 1;; tries++) {
      try {
        return action();
      } on FileSystemException catch (error) {
        // ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION and ERROR_LOCK_VIOLATION.
        if (tries == _maxTries || !const {5, 32, 33}.contains(error.osError?.errorCode)) rethrow;
        sleep(const Duration(milliseconds: 20));
      }
    }
  }

  static const int _maxTries = 15;

  /// Writes a new file and renames it, so a process that stops leaves no half record.
  ///
  /// With [moveNew], a [file] that another process makes at the same time stays. It gives
  /// the first path the name of the second one only when no file has that name.
  void writeFile(File file, Uint8List Function() bytes, {bool Function(String path, String newPath)? moveNew}) {
    // Two processes of the app can write at the same time.
    final temporary = File('${file.path}.${Random().nextInt(1 << 32)}.tmp');
    try {
      temporary.createSync(recursive: true);
      protect(temporary);
      temporary.writeAsBytesSync(bytes(), flush: moveNew != null);
      // Some disks cannot do it, for example one with no second name for a file.
      if (moveNew == null || !moveNew(temporary.path, file.path) && !file.existsSync()) {
        whenFree(() => temporary.renameSync(file.path));
      } else if (temporary.existsSync()) {
        whenFree(temporary.deleteSync);
      }
    } on Object {
      if (temporary.existsSync()) temporary.deleteSync();
      rethrow;
    }
    _removeOldParts(file);
  }

  /// Deletes the files of [writeFile] from a process that ended in the middle of it. A new
  /// one can be from another process that writes now.
  static void _removeOldParts(File file) {
    try {
      final limit = DateTime.now().subtract(const Duration(minutes: 1));
      for (final entry in file.parent.listSync(followLinks: false)) {
        final isPart = entry is File && entry.path.startsWith('${file.path}.') && entry.path.endsWith('.tmp');
        if (isPart && entry.lastModifiedSync().isBefore(limit)) entry.deleteSync();
      }
    } on FileSystemException {
      // The record is saved, and the next save tries it again.
    }
  }

  String? _appIdOrNull() {
    try {
      final id = appId;
      // It becomes the name of a folder.
      return id != null && RegExp(r'^[A-Za-z0-9][A-Za-z0-9._-]*$').hasMatch(id) ? id : null;
    } on Object {
      return null;
    }
  }

  // Windows gives the same path with other capital letters.
  static String _pathHash() {
    final path = Platform.resolvedExecutable;
    return sha256Hex(Platform.isWindows ? path.toLowerCase() : path).substring(0, 32);
  }
}
