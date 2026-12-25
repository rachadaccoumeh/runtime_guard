import 'dart:ffi';
import 'dart:typed_data';

import 'system_call.dart';
import 'windows_native.dart';

// Reads the debugger state and the libraries of the running Windows app, never of
// another process. The rules are in windows_process_rules.dart. No Flutter import, so
// that tool/soak can compile it.

/// True when a debugger is attached to this process.
bool hasWindowsDebugger() => _isDebuggerPresent() != 0;

/// The file names of the libraries in this process and of its program. Null when Windows
/// did not give the list.
List<String>? readWindowsLibraries() =>
    readWindowsLibraryPaths()?.map((path) => path.split(r'\').last).toList();

/// The paths of [readWindowsLibraries]. They can have the name of the user.
///
/// shortcut: a process with more than 8,192 libraries gives null. Ask again with more
/// memory when that is seen.
List<String>? readWindowsLibraryPaths() => withMemory((memory) {
      const size = _maxLibraries * 8;
      final libraries = memory<IntPtr>(size);
      final needed = memory<Uint32>(sizeOf<Uint32>());
      final answer = systemCall(
        'K32EnumProcessModulesEx',
        0,
        () => _listLibraries(currentProcess(), libraries, size, needed, _allLibraries),
      );
      if (answer == 0 || needed.value > size) return null;
      final path = memory<Uint16>(_maxPath * sizeOf<Uint16>());
      final paths = <String>[];
      for (var i = 0; i < needed.value ~/ sizeOf<IntPtr>(); i++) {
        final length = systemCall('GetModuleFileNameW', 0, () => _libraryPath(libraries[i], path, _maxPath));
        // A library can go away after the list.
        if (length > 0) paths.add(String.fromCharCodes(path.asTypedList(length)));
      }
      return paths.isEmpty ? null : paths;
    });

/// The path of this program as somebody started it. A link in it stays, and
/// `Platform.resolvedExecutable` follows it. Null for a failed read.
String? readWindowsProgramPath() => withMemory((memory) {
      final path = memory<Uint16>(_maxPath * sizeOf<Uint16>());
      final length = systemCall('GetModuleFileNameW', 0, () => _libraryPath(0, path, _maxPath));
      return length > 0 ? String.fromCharCodes(path.asTypedList(length)) : null;
    });

/// The names of the libraries in the memory of this process that Windows did not load, so
/// that [readWindowsLibraries] does not have them. A tool can copy its library into an app
/// this way. An empty text is one with no name. Null when Windows did not tell everything.
List<String>? readUnlistedWindowsLibraries() => withMemory((memory) {
      final info = memory<Uint8>(_infoSize);
      _systemInfo(info);
      final end = (info + 16).cast<IntPtr>().value; // lpMaximumApplicationAddress
      final read = ownMemoryReader(memory);
      final names = <String>[];
      var start = 0;
      var isReadable = false;
      for (var address = 0; address < end;) {
        if (systemCall('VirtualQuery', 0, () => _query(address, info, _infoSize)) == 0) return null;
        // `MEMORY_BASIC_INFORMATION` of a 64-bit program.
        final allocation = (info + 8).cast<IntPtr>().value;
        final size = (info + 24).cast<IntPtr>().value;
        final state = (info + 32).cast<Uint32>().value;
        final protection = (info + 36).cast<Uint32>().value;
        final type = (info + 40).cast<Uint32>().value;
        if (size <= 0) return null;
        final isCommitted = state == _committed && protection & (_noAccess | _guard) == 0;
        if (allocation == address) {
          start = allocation;
          isReadable = isCommitted;
        }
        if (isCommitted && isReadable && allocation == start && type != _image && protection & _executable != 0) {
          if (read(start, 2) == null) return null;
          final name = nameOfLibraryInMemory((offset, length) => read(start + offset, length));
          if (name != null) names.add(name);
          isReadable = false; // One answer for each block.
        }
        address += size;
      }
      return names;
    });

/// Gives a function that copies at most 256 bytes at an address of this process, or gives
/// null for a failed read. It works until the end of [memory].
///
/// A direct read ends the app when another thread frees the memory.
ByteData? Function(int address, int length) ownMemoryReader(WindowsMemory memory) {
  final block = memory<Uint8>(_maxRead);
  final done = memory<Size>(sizeOf<Size>());
  return (address, length) {
    final answer =
        systemCall('ReadProcessMemory', 0, () => _readMemory(currentProcess(), address, block, length, done));
    return answer == 0 ? null : ByteData.sublistView(Uint8List.fromList(block.asTypedList(length)));
  };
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

const int _infoSize = 48; // MEMORY_BASIC_INFORMATION and SYSTEM_INFO
const int _maxRead = 256;
const int _committed = 0x1000; // MEM_COMMIT
const int _image = 0x1000000; // MEM_IMAGE, a library that Windows loaded
const int _noAccess = 0x01; // PAGE_NOACCESS
const int _guard = 0x100; // PAGE_GUARD
const int _executable = 0xf0; // The four kinds of PAGE_EXECUTE

const int _maxLibraries = 8192;
const int _maxPath = 32768; // The longest path of Windows.
const int _allLibraries = 3; // LIST_MODULES_ALL

final _isDebuggerPresent = kernel32.lookupFunction<Int32 Function(), int Function()>('IsDebuggerPresent');

final _listLibraries = kernel32.lookupFunction<
    Int32 Function(IntPtr process, Pointer<IntPtr> libraries, Uint32 size, Pointer<Uint32> needed, Uint32 filter),
    int Function(int process, Pointer<IntPtr> libraries, int size, Pointer<Uint32> needed,
        int filter)>('K32EnumProcessModulesEx');

final _libraryPath = kernel32.lookupFunction<Uint32 Function(IntPtr library, Pointer<Uint16> path, Uint32 size),
    int Function(int library, Pointer<Uint16> path, int size)>('GetModuleFileNameW');

final _systemInfo =
    kernel32.lookupFunction<Void Function(Pointer<Uint8>), void Function(Pointer<Uint8>)>('GetSystemInfo');

final _query = kernel32.lookupFunction<Size Function(IntPtr address, Pointer<Uint8> info, Size size),
    int Function(int address, Pointer<Uint8> info, int size)>('VirtualQuery');

final _readMemory = kernel32.lookupFunction<
    Int32 Function(IntPtr process, IntPtr address, Pointer<Uint8> block, Size size, Pointer<Size> done),
    int Function(int process, int address, Pointer<Uint8> block, int size, Pointer<Size> done)>('ReadProcessMemory');
