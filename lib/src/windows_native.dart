import 'dart:ffi';

import 'system_call.dart';

// What the Windows code needs for each native call: memory, texts and the
// libraries of the system.
//
// No answer of the package uses `GetLastError`: Dart does not keep it.

/// Memory with zeros that Windows can read and write. See [withMemory].
class WindowsMemory {
  WindowsMemory._();

  final List<Pointer<Void>> _blocks = [];

  /// Gives a new block of [bytes].
  Pointer<T> call<T extends NativeType>(int bytes) {
    final block = systemCall('LocalAlloc', nullptr, () => _localAlloc(_zeros, bytes));
    if (block == nullptr) throw const OutOfMemoryError();
    _blocks.add(block);
    return block.cast();
  }

  /// Gives [text] with a zero at its end, as the `W` functions want it.
  Pointer<Uint16> wide(String text) {
    final units = this<Uint16>((text.length + 1) * sizeOf<Uint16>());
    units.asTypedList(text.length).setAll(0, text.codeUnits);
    return units;
  }
}

/// Frees all memory of [action] at its end, so [action] must not be async.
T withMemory<T>(T Function(WindowsMemory memory) action) {
  final memory = WindowsMemory._();
  try {
    return action(memory);
  } finally {
    memory._blocks.forEach(localFree);
  }
}

/// Opens a library of Windows, for example `crypt32.dll`, by its full path.
///
/// With only a name, Windows can take a file with this name from the folder of
/// the app. Throws an [ArgumentError] when Windows does not have the library.
DynamicLibrary openSystemLibrary(String name) => DynamicLibrary.open('$windowsSystemFolder\\$name');

/// Always loaded in each process, so a name cannot open another file. It gives
/// the folder of all other libraries.
final DynamicLibrary kernel32 = DynamicLibrary.open('kernel32.dll');

/// The folder `System32`.
final String windowsSystemFolder = withMemory((memory) {
  const characters = 261; // MAX_PATH and the zero
  final path = memory<Uint16>(characters * sizeOf<Uint16>());
  final length = systemCall('GetSystemDirectoryW', 0, () => _getSystemDirectory(path, characters));
  // Zero is an error, and a larger number is the size that Windows needs.
  if (length == 0 || length >= characters) throw StateError('GetSystemDirectoryW gave $length');
  return String.fromCharCodes(path.asTypedList(length));
});

/// The text [name] in the key [path] of `HKEY_LOCAL_MACHINE`, or null when it is missing,
/// empty or not readable.
String? windowsRegistryText(String path, String name) => withMemory((memory) {
      const bytes = 1024;
      final text = memory<Uint16>(bytes);
      final size = memory<Uint32>(sizeOf<Uint32>())..value = bytes;
      final key = memory.wide(path);
      final value = memory.wide(name);
      final status = systemCall(
        'RegGetValueW',
        -1,
        () => _registryValue(_localMachine, key, value, _onlyText | _view64, nullptr, text, size),
      );
      if (status != 0) return null;
      final units = text.asTypedList(size.value ~/ sizeOf<Uint16>()).takeWhile((unit) => unit != 0);
      final answer = String.fromCharCodes(units).trim();
      return answer.isEmpty ? null : answer;
    });

/// The number [name] in the key [path] of `HKEY_LOCAL_MACHINE`. Gives [missing] when Windows
/// does not have it, and null when it is not readable.
int? windowsRegistryNumber(String path, String name, {int? missing}) => withMemory((memory) {
      final number = memory<Uint32>(sizeOf<Uint32>());
      final size = memory<Uint32>(sizeOf<Uint32>())..value = sizeOf<Uint32>();
      final key = memory.wide(path);
      final value = memory.wide(name);
      final status = systemCall(
        'RegGetValueW',
        -1,
        () => _registryValue(_localMachine, key, value, _onlyNumber | _view64, nullptr, number.cast(), size),
      );
      return switch (status) {
        0 => number.value,
        _notFound => missing,
        _ => null,
      };
    });

/// `HKEY_LOCAL_MACHINE`: a negative number of 32 bits, extended to a pointer.
const int _localMachine = -0x7ffffffe;
const int _onlyText = 2; // RRF_RT_REG_SZ
const int _onlyNumber = 0x10; // RRF_RT_REG_DWORD
const int _notFound = 2; // ERROR_FILE_NOT_FOUND
const int _view64 = 0x10000; // RRF_SUBKEY_WOW6464KEY
const int _zeros = 0x0040; // LPTR

final _getSystemDirectory = kernel32
    .lookupFunction<Uint32 Function(Pointer<Uint16>, Uint32), int Function(Pointer<Uint16>, int)>('GetSystemDirectoryW');

final _localAlloc =
    kernel32.lookupFunction<Pointer<Void> Function(Uint32, Size), Pointer<Void> Function(int, int)>('LocalAlloc');

/// Frees memory that Windows made for the caller.
final Pointer<Void> Function(Pointer<Void>) localFree = kernel32
    .lookupFunction<Pointer<Void> Function(Pointer<Void>), Pointer<Void> Function(Pointer<Void>)>('LocalFree');

/// Frees a memory block of the clipboard or of the proxy settings.
final Pointer<Void> Function(Pointer<Void>) globalFree = kernel32
    .lookupFunction<Pointer<Void> Function(Pointer<Void>), Pointer<Void> Function(Pointer<Void>)>('GlobalFree');

/// This process. It is not a real handle, so nothing closes it.
final int Function() currentProcess =
    kernel32.lookupFunction<IntPtr Function(), int Function()>('GetCurrentProcess');

/// Closes a handle that Windows gave to the caller.
final int Function(int handle) closeHandle =
    kernel32.lookupFunction<Int32 Function(IntPtr), int Function(int)>('CloseHandle');

/// Gives the family name of the MSIX package of the app, or [noPackage].
final int Function(Pointer<Uint32> size, Pointer<Uint16> name) packageFamilyName = kernel32.lookupFunction<
    Int32 Function(Pointer<Uint32>, Pointer<Uint16>),
    int Function(Pointer<Uint32>, Pointer<Uint16>)>('GetCurrentPackageFamilyName');

/// The answer for an app with no package.
const int noPackage = 15700; // APPMODEL_ERROR_NO_PACKAGE

final _registryValue = openSystemLibrary('advapi32.dll').lookupFunction<
    Int32 Function(IntPtr key, Pointer<Uint16> path, Pointer<Uint16> name, Uint32 flags, Pointer<Uint32> type,
        Pointer<Uint16> data, Pointer<Uint32> size),
    int Function(int key, Pointer<Uint16> path, Pointer<Uint16> name, int flags, Pointer<Uint32> type,
        Pointer<Uint16> data, Pointer<Uint32> size)>('RegGetValueW');
