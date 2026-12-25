import 'device_record.dart';
import 'messages.g.dart';
import 'system_checks.dart';

/// The answer of [Threat.deviceBinding] on a desktop. Each system gives its own reasons.
Future<SystemAnswer> checkDeviceRecord(
  DeviceRecord record, {
  required String otherDevice,
  required String unreadable,
  required Duration limit,
}) async =>
    switch ((await record.open(null, limit: limit)).state) {
      DeviceRecordState.made || DeviceRecordState.same => (state: CheckState.clean, reasons: const <String>[]),
      DeviceRecordState.otherDevice => (state: CheckState.detected, reasons: [otherDevice]),
      DeviceRecordState.unreadable => (state: CheckState.unknown, reasons: [unreadable]),
    };

/// The answer of `deviceId()` on a desktop. Each system gives its own signals: [fromPath]
/// is for an app with no identifier in the system, which gets a new one when it moves.
Future<DeviceIdMessage> readDeviceId(
  DeviceRecord record,
  String? existingId, {
  required String otherDevice,
  required String unreadable,
  required String fromPath,
  Duration limit = slowCallLimit,
}) async {
  final given = _usable(existingId);
  final (:state, :id) = await record.open(given, limit: limit);
  return DeviceIdMessage(
    kind: id == null ? DeviceIdKind.unknown : DeviceIdKind.localFile,
    value: id,
    signals: [
      if (existingId != null && given == null) 'existing_id_rejected',
      if (state == DeviceRecordState.made) given == null ? 'new_identifier' : 'existing_id_stored',
      if (id != null && given != null && id != given) 'existing_id_differs',
      if (state == DeviceRecordState.otherDevice) otherDevice,
      if (id == null) unreadable else if (!record.hasAppId) fromPath,
    ],
  );
}

/// The identifier of the app, or null when it is empty or too long. The rule of iOS.
String? _usable(String? id) => switch (id?.trim()) {
      final text? when text.isNotEmpty && text.length <= 128 => text,
      _ => null,
    };
