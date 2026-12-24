import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'clock_file_device.dart';
import 'sha256.dart';
import 'system_call.dart';
import 'windows_native.dart';

/// The clocks of Windows.
///
/// The names and the types are from the Microsoft reference. `BOOL`, `LONG`
/// and `LSTATUS` have 32 bits, a handle has the size of a pointer.
class WindowsClockDevice extends ClockFileDevice {
  /// Counts the time in sleep and in hibernation.
  @override
  int tick() => _tickCount();

  /// A random value in a registry key that Windows keeps only in memory, so
  /// it goes away when the user signs out. A shut down with Fast Startup also
  /// removes it, but the tick goes on: a new value proves no restart.
  @override
  String bootId() => withMemory((memory) {
        final handle = memory<IntPtr>(sizeOf<IntPtr>());
        final path = memory.wide('Software\\runtime_guard_$appName');
        final opened = systemCall(
          'RegCreateKeyExW',
          _accessDenied,
          () => _createKey(_currentUser, path, 0, nullptr, _volatile, _queryAndSetValue, nullptr, handle, nullptr),
        );
        if (opened != 0) throw StateError('RegCreateKeyExW gave $opened');
        try {
          final name = memory.wide('session');
          final size = memory<Uint32>(sizeOf<Uint32>())..value = _sessionBytes;
          final data = memory<Uint8>(_sessionBytes);
          final read = systemCall(
            'RegQueryValueExW',
            _accessDenied,
            () => _queryValue(handle.value, name, nullptr, nullptr, data, size),
          );
          // Each other error must not replace a session that is there.
          if (read == _notFound || size.value != _sessionBytes) {
            data.asTypedList(_sessionBytes).setAll(0, randomHex().codeUnits);
            final saved = systemCall(
              'RegSetValueExW',
              _accessDenied,
              () => _setValue(handle.value, name, 0, _binary, data, _sessionBytes),
            );
            if (saved != 0) throw StateError('RegSetValueExW gave $saved');
          } else if (read != 0) {
            throw StateError('RegQueryValueExW gave $read');
          }
          return String.fromCharCodes(data.asTypedList(_sessionBytes));
        } finally {
          _closeKey(handle.value);
        }
      });

  /// The name of the computer. DPAPI also opens the file on another computer
  /// when the user has a roaming profile, and the tick there says nothing.
  @override
  String deviceId() => Platform.localHostname;

  @override
  String? get dataFolder => Platform.environment['LOCALAPPDATA'];

  /// The family name of an app from the store or from an MSIX file: its path
  /// changes with each update. Null for each other app.
  @override
  String? get appId => withMemory((memory) {
        const characters = 128;
        final size = memory<Uint32>(sizeOf<Uint32>())..value = characters;
        final name = memory<Uint16>(characters * sizeOf<Uint16>());
        if (systemCall('GetCurrentPackageFamilyName', _noPackage, () => _packageFamilyName(size, name)) != 0) return null;
        // The size includes the zero at the end.
        return String.fromCharCodes(name.asTypedList(size.value - 1));
      });

  @override
  Uint8List seal(Uint8List bytes) =>
      _convert(
        bytes,
        (input, output) => systemCall(
          'CryptProtectData',
          0,
          () => _protectData(input, nullptr, nullptr, nullptr, nullptr, _noWindow, output),
        ),
      ) ??
      (throw StateError('CryptProtectData failed'));

  @override
  Uint8List unseal(Uint8List bytes) =>
      _convert(
        bytes,
        (input, output) => systemCall(
          'CryptUnprotectData',
          0,
          () => _unprotectData(input, nullptr, nullptr, nullptr, nullptr, _noWindow, output),
        ),
      ) ??
      Uint8List(0);

  static Uint8List? _convert(Uint8List bytes, int Function(Pointer<_DataBlob>, Pointer<_DataBlob>) call) =>
      withMemory((memory) {
        final input = memory<_DataBlob>(sizeOf<_DataBlob>());
        final output = memory<_DataBlob>(sizeOf<_DataBlob>());
        input.ref
          ..size = bytes.length
          ..data = memory<Uint8>(bytes.length);
        input.ref.data.asTypedList(bytes.length).setAll(0, bytes);
        if (call(input, output) == 0) return null;
        final result = Uint8List.fromList(output.ref.data.asTypedList(output.ref.size));
        localFree(output.ref.data.cast());
        return result;
      });
}

/// `DATA_BLOB`
final class _DataBlob extends Struct {
  @Uint32()
  external int size;

  external Pointer<Uint8> data;
}

/// `HKEY_CURRENT_USER`: a negative number of 32 bits, extended to a pointer.
const int _currentUser = -0x7fffffff;
const int _volatile = 1; // REG_OPTION_VOLATILE
const int _queryAndSetValue = 0x0001 | 0x0002; // KEY_QUERY_VALUE | KEY_SET_VALUE
const int _binary = 3; // REG_BINARY
const int _sessionBytes = 32;
const int _notFound = 2; // ERROR_FILE_NOT_FOUND
const int _accessDenied = 5; // ERROR_ACCESS_DENIED
const int _noPackage = 15700; // APPMODEL_ERROR_NO_PACKAGE
const int _noWindow = 1; // CRYPTPROTECT_UI_FORBIDDEN

final DynamicLibrary _advapi32 = openSystemLibrary('advapi32.dll');
final DynamicLibrary _crypt32 = openSystemLibrary('crypt32.dll');

final _tickCount = kernel32.lookupFunction<Uint64 Function(), int Function()>('GetTickCount64');

final _packageFamilyName = kernel32.lookupFunction<Int32 Function(Pointer<Uint32>, Pointer<Uint16>),
    int Function(Pointer<Uint32>, Pointer<Uint16>)>('GetCurrentPackageFamilyName');

final _createKey = _advapi32.lookupFunction<
    Int32 Function(IntPtr key, Pointer<Uint16> path, Uint32 reserved, Pointer<Uint16> type, Uint32 options,
        Uint32 rights, Pointer<Void> security, Pointer<IntPtr> result, Pointer<Uint32> disposition),
    int Function(int key, Pointer<Uint16> path, int reserved, Pointer<Uint16> type, int options, int rights,
        Pointer<Void> security, Pointer<IntPtr> result, Pointer<Uint32> disposition)>('RegCreateKeyExW');

final _queryValue = _advapi32.lookupFunction<
    Int32 Function(IntPtr key, Pointer<Uint16> name, Pointer<Uint32> reserved, Pointer<Uint32> type,
        Pointer<Uint8> data, Pointer<Uint32> size),
    int Function(int key, Pointer<Uint16> name, Pointer<Uint32> reserved, Pointer<Uint32> type, Pointer<Uint8> data,
        Pointer<Uint32> size)>('RegQueryValueExW');

final _setValue = _advapi32.lookupFunction<
    Int32 Function(IntPtr key, Pointer<Uint16> name, Uint32 reserved, Uint32 type, Pointer<Uint8> data, Uint32 size),
    int Function(int key, Pointer<Uint16> name, int reserved, int type, Pointer<Uint8> data, int size)>(
  'RegSetValueExW',
);

final _closeKey = _advapi32.lookupFunction<Int32 Function(IntPtr), int Function(int)>('RegCloseKey');

typedef _ProtectData<I, U> = I Function(Pointer<_DataBlob> input, Pointer<Void> description, Pointer<_DataBlob> entropy,
    Pointer<Void> reserved, Pointer<Void> prompt, U flags, Pointer<_DataBlob> output);

final _protectData =
    _crypt32.lookupFunction<_ProtectData<Int32, Uint32>, _ProtectData<int, int>>('CryptProtectData');
final _unprotectData =
    _crypt32.lookupFunction<_ProtectData<Int32, Uint32>, _ProtectData<int, int>>('CryptUnprotectData');
