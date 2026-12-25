import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'app_files.dart';
import 'clock_record_store.dart';
import 'slow_reads.dart';

/// A desktop system: the record is a file in a folder of this app.
abstract class ClockFileDevice extends ClockDevice with AppFiles {
  /// The file of the record, or null when the system gives no folder.
  late final File? file = fileOf('runtime_guard_clock.record');

  /// The bytes for the file. Windows encrypts them.
  Uint8List seal(Uint8List bytes) => bytes;

  /// The opposite of [seal]. Empty when the bytes are not from this user.
  Uint8List unseal(Uint8List bytes) => bytes;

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
    return utf8.decode(unseal(AppFiles.whenFree(file.readAsBytesSync)), allowMalformed: true);
  }

  @override
  void write(String text) => writeFile(file!, () => seal(utf8.encode(text)));
}
