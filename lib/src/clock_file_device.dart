import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'clock_record_store.dart';
import 'sha256.dart';
import 'slow_reads.dart';

/// A desktop system: the record is a file in a folder of this app.
abstract class ClockFileDevice extends ClockDevice {
  /// The folder of the user where apps keep their data on this computer, or null.
  String? get dataFolder;

  /// The identifier that the developer gave the app in the system, or null
  /// when it has none.
  String? get appId;

  /// The name of this app for the system. Two apps must not share a record.
  /// An app with no identifier gets a hash of the path of its program, so a
  /// moved app starts with no record.
  late final String appName = _appIdOrNull() ?? 'runtime_guard_${_pathHash()}';

  /// The file of the record, or null when the system gives no folder.
  late final File? file = switch (dataFolder) {
    final folder? => File([folder, appName, 'runtime_guard_clock.record'].join(Platform.pathSeparator)),
    null => null,
  };

  /// The bytes for the file. Windows encrypts them.
  Uint8List seal(Uint8List bytes) => bytes;

  /// The opposite of [seal]. Empty when the bytes are not from this user.
  Uint8List unseal(Uint8List bytes) => bytes;

  /// Closes the new, empty [file] for other users.
  void protect(File file) {}

  @override
  Future<T> slow<T>(Object key, T Function() action, {required Duration limit}) {
    // Reads the name of the app here, one time. The helper gets it with its copy.
    file;
    return SlowReads.shared.run(key, action, limit: limit);
  }

  @override
  String? read() {
    final file = this.file;
    if (file == null || !file.existsSync()) return null;
    return utf8.decode(unseal(file.readAsBytesSync()), allowMalformed: true);
  }

  /// Writes a new file and renames it, so a process that stops leaves no half record.
  @override
  void write(String text) {
    final file = this.file!;
    // Two processes of the app can write at the same time.
    final temporary = File('${file.path}.${Random().nextInt(1 << 32)}.tmp');
    try {
      temporary.createSync(recursive: true);
      protect(temporary);
      temporary.writeAsBytesSync(seal(utf8.encode(text)));
      temporary.renameSync(file.path);
    } on Object {
      if (temporary.existsSync()) temporary.deleteSync();
      rethrow;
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
