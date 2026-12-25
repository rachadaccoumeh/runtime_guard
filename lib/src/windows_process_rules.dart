import 'dart:typed_data';

import 'messages.g.dart';
import 'system_checks.dart';
import 'tool_library.dart';

/// The decisions about the debugger and the libraries of a Windows app. Each function gets
/// the values that `windows_process.dart` read, so a test has all cases on each computer.

/// A debugger can hide itself from the call of Windows, so clean means "none is seen now".
SystemAnswer checkWindowsDebugger({required bool isDebugged}) => isDebugged
    ? (state: CheckState.detected, reasons: const ['win_debugger'])
    : (state: CheckState.clean, reasons: const []);

/// Looks for the file name of a known tool in [libraries], and reports each one of
/// [unlisted]. A null list was not readable. Clean means only that no known sign is there.
SystemAnswer checkWindowsHooks(List<String>? libraries, List<String>? unlisted) {
  final signs = {
    for (final name in [...?libraries, ...?unlisted])
      if (isToolLibrary(name)) 'win_tool_library:$name',
    for (final name in unlisted ?? const <String>[]) name.isEmpty ? 'win_unlisted_library' : 'win_unlisted_library:$name',
  };
  if (signs.isNotEmpty) return (state: CheckState.detected, reasons: [...signs.take(maxNames)]);
  return libraries == null || unlisted == null
      ? (state: CheckState.unknown, reasons: const ['win_library_list_unreadable'])
      : (state: CheckState.clean, reasons: const []);
}

/// The name that a Windows library in memory gives itself, empty when it gives none, and
/// null when no Windows library is there. [read] gives the bytes at a distance from its
/// start, or null.
///
/// The Dart code of a Flutter app is in the same kind of memory, but it has the format ELF.
String? nameOfLibraryInMemory(ByteData? Function(int offset, int length) read) {
  final start = read(0, 64);
  if (start == null || start.getUint16(0, Endian.little) != 0x5a4d) return null; // MZ
  final offset = start.getUint32(60, Endian.little);
  // `IMAGE_NT_HEADERS64` up to the place of the export table.
  final header = offset > 0xffff ? null : read(offset, 144);
  if (header == null || header.getUint32(0, Endian.little) != 0x4550) return null; // PE
  final exports = header.getUint16(24, Endian.little) == 0x20b ? header.getUint32(136, Endian.little) : 0;
  final table = exports == 0 ? null : read(exports, 16);
  final text = table == null ? null : read(table.getUint32(12, Endian.little), 64);
  if (text == null) return '';
  final name = String.fromCharCodes(Uint8List.sublistView(text).takeWhile((byte) => byte != 0));
  return RegExp(r'^[a-zA-Z0-9_.+-]+$').hasMatch(name) ? name : '';
}
