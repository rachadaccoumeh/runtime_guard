import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'system_call.dart';
import 'windows_native.dart';
import 'windows_process.dart';

// Compares no bytes: Windows shares the code of a program file between processes, and a
// process gets its own copy of a page when somebody writes to it. No Flutter import, so that
// tool/soak can compile it.

/// The names of [files] whose code in the memory of this app was changed. A null in [files]
/// is the program itself. Null when Windows did not tell everything.
///
/// It does not see `app.so`: Dart puts that one into own memory.
List<String>? readChangedWindowsCode([List<String?> files = const [null, 'flutter_windows.dll']]) =>
    withMemory((memory) {
      final read = ownMemoryReader(memory);
      final entries = memory<_Page>(_pagesPerCall * sizeOf<_Page>());
      final changed = <String>[];
      for (final file in files) {
        final name = file == null ? nullptr : memory.wide(file);
        final start = systemCall('GetModuleHandleW', 0, () => _loadedLibrary(name));
        final pages = start == 0 ? null : codePagesOf((offset, length) => read(start + offset, length));
        if (pages == null) return null;
        final states = <int>[];
        for (var first = 0; first < pages.length; first += _pagesPerCall) {
          final part = pages.skip(first).take(_pagesPerCall).toList();
          var found = const <int>[];
          // Windows can take a page out of the memory between the read and the question.
          for (var i = 0; i < _maxTries && hasChangedPage(found) == null; i++) {
            for (final (index, page) in part.indexed) {
              // Windows tells the state only of a page that is in the memory.
              if (read(start + page, 1) == null) return null;
              entries[index].address = start + page;
            }
            final size = part.length * sizeOf<_Page>();
            if (systemCall('K32QueryWorkingSetEx', 0, () => _pageStates(currentProcess(), entries, size)) == 0) {
              return null;
            }
            found = [for (var i = 0; i < part.length; i++) entries[i].state];
          }
          states.addAll(found);
        }
        final isChanged = hasChangedPage(states);
        if (isChanged == null) return null;
        if (isChanged) changed.add(file ?? Platform.resolvedExecutable.split(r'\').last);
      }
      return changed;
    });

/// The distance of each code page from the start of a loaded program: the parts that run and
/// that nobody may write. [read] gives the bytes at a distance, or null. Null when it is no
/// such program.
List<int>? codePagesOf(ByteData? Function(int offset, int length) read) {
  final start = read(0, 64);
  if (start == null || start.getUint16(0, Endian.little) != 0x5a4d) return null; // MZ
  final offset = start.getUint32(60, Endian.little);
  final header = offset > 0xffff ? null : read(offset, 24);
  if (header == null || header.getUint32(0, Endian.little) != 0x4550) return null; // PE
  final sections = offset + 24 + header.getUint16(20, Endian.little);
  final pages = <int>[];
  for (var i = 0; i < header.getUint16(6, Endian.little); i++) {
    final section = read(sections + i * 40, 40); // IMAGE_SECTION_HEADER
    if (section == null) return null;
    if (section.getUint32(36, Endian.little) & (_runs | _writes) != _runs) continue;
    final first = section.getUint32(12, Endian.little);
    final end = first + section.getUint32(8, Endian.little);
    for (var page = first; page < end; page += _pageSize) {
      pages.add(page);
    }
  }
  return pages;
}

/// True when a page of [states] is a changed copy. Null when none is, and a page is not in the
/// memory: that one says nothing.
bool? hasChangedPage(Iterable<int> states) {
  if (states.any((state) => state & _valid != 0 && state & _shared == 0)) return true;
  return states.isEmpty || states.any((state) => state & _valid == 0) ? null : false;
}

/// `PSAPI_WORKING_SET_EX_INFORMATION`
final class _Page extends Struct {
  @IntPtr()
  external int address;
  @UintPtr()
  external int state;
}

const int _valid = 1;
const int _shared = 1 << 15;
const int _runs = 0x20000000; // IMAGE_SCN_MEM_EXECUTE
const int _writes = 0x80000000; // IMAGE_SCN_MEM_WRITE
const int _pageSize = 4096;
const int _pagesPerCall = 512;
const int _maxTries = 3;

final _loadedLibrary =
    kernel32.lookupFunction<IntPtr Function(Pointer<Uint16>), int Function(Pointer<Uint16>)>('GetModuleHandleW');

final _pageStates = kernel32.lookupFunction<Int32 Function(IntPtr process, Pointer<_Page> pages, Uint32 size),
    int Function(int process, Pointer<_Page> pages, int size)>('K32QueryWorkingSetEx');
