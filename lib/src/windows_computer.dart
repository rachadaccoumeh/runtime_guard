import 'dart:ffi';
import 'dart:io';

import 'system_call.dart';
import 'windows_native.dart';

// Reads the rights of the running app and the state of the Windows computer. The rules are
// in windows_computer_rules.dart. No Flutter import, so that tool/soak can compile it.

/// True when the app runs with administrator rights. Null for a failed read.
bool? isWindowsElevated() => _tokenFlag(20); // TokenElevation

/// True when the app runs in an AppContainer, as some MSIX apps. Null for a failed read.
bool? isInWindowsAppContainer() => _tokenFlag(29); // TokenIsAppContainer

bool? _tokenFlag(int kind) => withMemory((memory) {
      final value = memory<Uint32>(sizeOf<Uint32>());
      final size = memory<Uint32>(sizeOf<Uint32>());
      final answer = systemCall('GetTokenInformation', 0, () => _tokenValue(_ownToken, kind, value, 4, size));
      return answer == 0 || size.value != 4 ? null : value.value != 0;
    });

/// The bits of `SYSTEM_CODEINTEGRITY_INFORMATION`, or null for a failed read.
int? readWindowsBoot() => withMemory((memory) {
      const bytes = 8;
      // The size of the structure, then the bits.
      final state = memory<Uint32>(bytes)..value = bytes;
      final size = memory<Uint32>(sizeOf<Uint32>());
      final status =
          systemCall('NtQuerySystemInformation', -1, () => _systemValue(_codeIntegrity, state, bytes, size));
      return status == 0 && state.value == bytes && size.value == bytes ? state[1] : null;
    });

/// The names that the maker gave to the computer and its firmware. Null for a missing one.
typedef WindowsHardware = ({String? maker, String? product, String? firmware});

/// Reads the names of the hardware from the registry.
WindowsHardware readWindowsHardware() => (
      maker: _hardwareName('SystemManufacturer'),
      product: _hardwareName('SystemProductName'),
      firmware: _hardwareName('BIOSVendor'),
    );

String? _hardwareName(String name) => windowsRegistryText(r'HARDWARE\DESCRIPTION\System\BIOS', name);

/// The names of the own list that run now, or null for a failed read. [isContained] is
/// true in an AppContainer, where Windows does not show the other programs.
typedef WindowsPrograms = ({bool? isContained, List<String>? running});

/// Looks for the file names [watched] in the running programs of this user session and in
/// the services of Windows. **No other name leaves this function.**
WindowsPrograms readWindowsPrograms(List<String> watched) {
  final isContained = isInWindowsAppContainer();
  return (isContained: isContained, running: isContained == false ? _running(watched) : null);
}

List<String>? _running(List<String> watched) => withMemory((memory) {
      final list = systemCall('CreateToolhelp32Snapshot', _noHandle, () => _createList(_programs, 0));
      if (list == _noHandle) return null;
      try {
        final program = memory<_Program>(sizeOf<_Program>())..ref.size = sizeOf<_Program>();
        final names = <String>{};
        final session = memory<Uint32>(sizeOf<Uint32>());
        final own = _sessionOf(pid, session);
        var hasOwn = false;
        var hasNext = systemCall('Process32FirstW', 0, () => _firstProgram(list, program)) != 0;
        while (hasNext) {
          final name = program.ref.name;
          // Another person can use the same computer at the same time.
          if (isSessionSeen(_sessionOf(program.ref.id, session), own: own)) {
            names.add(String.fromCharCodes([for (var i = 0; i < _nameUnits && name[i] != 0; i++) name[i]]));
          }
          hasOwn = hasOwn || program.ref.id == pid;
          hasNext = systemCall('Process32NextW', 0, () => _nextProgram(list, program)) != 0;
        }
        // Windows does not tell the end of the list from an error. A full one has this app.
        return hasOwn ? watchedIn(watched, names) : null;
      } finally {
        _closeHandle(list);
      }
    });

/// The user session of a program, or null. Each person who is signed in has a session.
int? _sessionOf(int program, Pointer<Uint32> value) =>
    systemCall('ProcessIdToSessionId', 0, () => _programSession(program, value)) == 0 ? null : value.value;

/// True for a program of the [own] session and for a service, which has the session 0: some
/// remote tools run as a service. Also true when Windows does not tell the session.
bool isSessionSeen(int? session, {required int? own}) =>
    session == null || own == null || session == own || session == 0;

/// The names of [watched] that are in [running], with no look at the letter case.
List<String> watchedIn(List<String> watched, Iterable<String> running) {
  final names = {for (final name in running) name.toLowerCase()};
  return [
    for (final name in watched)
      if (names.contains(name.toLowerCase())) name,
  ];
}

/// The size of the structure, for a test.
int get windowsProgramSize => sizeOf<_Program>();

/// `PROCESSENTRY32W`
final class _Program extends Struct {
  @Uint32()
  external int size;
  @Uint32()
  external int uses;
  @Uint32()
  external int id;
  @UintPtr()
  external int heap;
  @Uint32()
  external int module;
  @Uint32()
  external int threads;
  @Uint32()
  external int parent;
  @Int32()
  external int priority;
  @Uint32()
  external int flags;
  @Array(_nameUnits)
  external Array<Uint16> name;
}

const int _nameUnits = 260; // MAX_PATH

/// The value of `GetCurrentProcessToken`. It is not a real handle, so nothing closes it.
const int _ownToken = -4;
const int _codeIntegrity = 103; // SystemCodeIntegrityInformation

const int _programs = 2; // TH32CS_SNAPPROCESS
const int _noHandle = -1; // INVALID_HANDLE_VALUE

final DynamicLibrary _advapi32 = openSystemLibrary('advapi32.dll');

final _tokenValue = _advapi32.lookupFunction<
    Int32 Function(IntPtr token, Int32 kind, Pointer<Uint32> value, Uint32 size, Pointer<Uint32> needed),
    int Function(int token, int kind, Pointer<Uint32> value, int size, Pointer<Uint32> needed)>('GetTokenInformation');

final _systemValue = openSystemLibrary('ntdll.dll').lookupFunction<
    Int32 Function(Int32 kind, Pointer<Uint32> value, Uint32 size, Pointer<Uint32> needed),
    int Function(int kind, Pointer<Uint32> value, int size, Pointer<Uint32> needed)>('NtQuerySystemInformation');

final _createList =
    kernel32.lookupFunction<IntPtr Function(Uint32, Uint32), int Function(int, int)>('CreateToolhelp32Snapshot');
final _firstProgram = kernel32
    .lookupFunction<Int32 Function(IntPtr, Pointer<_Program>), int Function(int, Pointer<_Program>)>('Process32FirstW');
final _nextProgram = kernel32
    .lookupFunction<Int32 Function(IntPtr, Pointer<_Program>), int Function(int, Pointer<_Program>)>('Process32NextW');
final _programSession = kernel32.lookupFunction<Int32 Function(Uint32, Pointer<Uint32>),
    int Function(int, Pointer<Uint32>)>('ProcessIdToSessionId');
final _closeHandle = kernel32.lookupFunction<Int32 Function(IntPtr), int Function(int)>('CloseHandle');
