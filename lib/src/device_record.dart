import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'app_files.dart';
import 'sha256.dart';
import 'slow_reads.dart';

/// What the record says about this computer.
enum DeviceRecordState {
  /// There was no record, and this call made it.
  made,

  /// This computer made the record.
  same,

  /// Another computer made the record.
  otherDevice,

  /// Nobody knows it: the record, the folder or the value of the computer has an error.
  unreadable,
}

/// The state of the record and its identifier, null when it is not readable.
typedef DeviceRecordAnswer = ({DeviceRecordState state, String? id});

/// The record of `deviceId()` and `Threat.deviceBinding` on a desktop system: a random
/// identifier of the app, and a salted hash of a value that names the computer.
///
/// The value itself never leaves this class: it is in no file, answer, error or log. No
/// Flutter import, so that tool/soak can compile it.
abstract class DeviceRecord with AppFiles {
  /// The file of the record, or null when the system gives no folder.
  late final File? file = fileOf('runtime_guard_device.record');

  /// A value that another computer does not have. It throws when there is none.
  String machineValue();

  /// Gives [path] the name [newPath]. False when a file has this name, or for an error.
  bool moveNew(String path, String newPath);

  /// Reads the record in the helper isolate, and makes it when it is missing. A new one gets
  /// [newId], or a random identifier. It never changes a record that is there.
  Future<DeviceRecordAnswer> open(String? newId, {required Duration limit}) {
    // Reads the name of the app here. The helper gets it with its copy.
    file;
    return SlowReads.shared.run(('device record', newId), () => openNow(newId), limit: limit);
  }

  /// Accepts this computer: the identifier stays, and a record that is not readable is deleted.
  /// It throws, and changes nothing, when the value of the computer cannot be read.
  Future<void> reset({required Duration limit}) {
    file;
    return SlowReads.shared.run('device record reset', resetNow, limit: limit);
  }

  /// As [open], in this isolate.
  DeviceRecordAnswer openNow(String? newId) {
    try {
      final file = this.file!;
      final machine = machineValue();
      if (file.existsSync()) return _answer(_read(file), machine);
      final own = _make(newId ?? randomHex(), machine);
      writeFile(file, () => _encode(own), moveNew: moveNew);
      // The record of another process can have been first.
      final saved = _read(file);
      return saved == own ? (state: DeviceRecordState.made, id: own.id) : _answer(saved, machine);
    } on Object {
      return (state: DeviceRecordState.unreadable, id: null);
    }
  }

  /// As [reset], in this isolate.
  void resetNow() {
    final file = this.file;
    if (file == null || !file.existsSync()) return;
    final machine = machineValue();
    final String id;
    try {
      id = _read(file).id;
    } on Object catch (error) {
      // The content of the file has no such number. A disk that fails now can work again.
      if (error is FileSystemException && error.osError != null) rethrow;
      file.deleteSync();
      return;
    }
    final own = _make(id, machine);
    writeFile(file, () => _encode(own));
  }

  static DeviceRecordAnswer _answer(_Record record, String machine) => (
        state: record.hash == _hashOf(record.salt, machine) ? DeviceRecordState.same : DeviceRecordState.otherDevice,
        id: record.id,
      );

  static _Record _make(String id, String machine) {
    final salt = randomHex();
    return (id: id, salt: salt, hash: _hashOf(salt, machine));
  }

  static String _hashOf(String salt, String machine) => sha256Hex('$salt$machine');

  static Uint8List _encode(_Record record) => utf8.encode(jsonEncode([_format, record.id, record.salt, record.hash]));

  /// It throws for each other form, also for the one of a later version.
  static _Record _read(File file) => switch (jsonDecode(AppFiles.whenFree(file.readAsStringSync))) {
        [_format, final String id, final String salt, final String hash]
            when id.isNotEmpty && _isHex(salt, 32) && _isHex(hash, 64) =>
          (id: id, salt: salt, hash: hash),
        _ => throw const FormatException('no device record'),
      };

  static bool _isHex(String text, int length) => text.length == length && RegExp(r'^[0-9a-f]*$').hasMatch(text);

  static const int _format = 1;
}

typedef _Record = ({String id, String salt, String hash});
