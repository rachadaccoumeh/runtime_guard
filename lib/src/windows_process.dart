import 'dart:ffi';

import 'system_call.dart';
import 'windows_native.dart';

// Reads the debugger state and the libraries of the running Windows app, never of
// another process. The rules are in windows_process_rules.dart. No Flutter import, so
// that tool/soak can compile it.

/// True when a debugger is attached to this process.
bool hasWindowsDebugger() => _isDebuggerPresent() != 0;

/// The file names of the libraries in this process and of its program. Null when Windows
/// did not give the list.
///
/// shortcut: a process with more than 8,192 libraries gives null. Ask again with more
/// memory when that is seen.
List<String>? readWindowsLibraries() => withMemory((memory) {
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
      final names = <String>[];
      for (var i = 0; i < needed.value ~/ sizeOf<IntPtr>(); i++) {
        final length = systemCall('GetModuleFileNameW', 0, () => _libraryPath(libraries[i], path, _maxPath));
        // A library can go away after the list.
        if (length > 0) names.add(String.fromCharCodes(path.asTypedList(length)).split(r'\').last);
      }
      return names.isEmpty ? null : names;
    });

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
