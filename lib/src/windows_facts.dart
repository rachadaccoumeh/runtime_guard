import 'dart:ffi';
import 'dart:io';

import 'no_such_fact.dart';
import 'system_call.dart';
import 'system_fact.dart';
import 'tool_library.dart';
import 'windows_app_code.dart';
import 'windows_computer.dart';
import 'windows_native.dart';
import 'windows_process.dart';
import 'windows_protections.dart';

// Reads the facts of a Windows computer for `systemFacts()`. No call changes a setting. No
// Flutter import, so that tool/soak can compile it.

/// The reader of each fact that Windows has. Null is a failed read.
const Map<SystemFact, Object? Function()> windowsFacts = {
  SystemFact.secureBoot: _isSecureBootOn,
  SystemFact.memoryIntegrity: _isMemoryIntegrityOn,
  SystemFact.secureHardware: _hasTpm2,
  SystemFact.developerMode: _isDeveloperModeOn,
  SystemFact.antivirusActive: _isAntivirusActive,
  SystemFact.addedRootCertificates: _countUserRoots,
  SystemFact.remoteSession: _isRemoteSession,
  SystemFact.screenLocked: isWindowsLocked,
  SystemFact.emulatedProcessor: _isEmulated,
  SystemFact.sandbox: _sandbox,
  SystemFact.foreignLibraries: readForeignWindowsLibraries,
  SystemFact.appFolderWritable: _isAppFolderWritable,
  SystemFact.changedAppCode: readChangedWindowsCode,
};

/// A computer with an old BIOS does not have the value, so nobody knows it there.
bool? _isSecureBootOn() =>
    _isOn(windowsRegistryNumber(r'SYSTEM\CurrentControlSet\Control\SecureBoot\State', 'UEFISecureBootEnabled'));

/// Windows makes the value when somebody turns the mode on for the first time.
bool? _isDeveloperModeOn() => _isOn(windowsRegistryNumber(
      r'SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock',
      'AllowDevelopmentWithoutDevLicense',
      missing: 0,
    ));

bool? _isOn(int? value) => value == null ? null : value != 0;

bool? _isMemoryIntegrityOn() => switch (readWindowsBoot()) {
      final options? => options & 0x400 != 0,
      null => null,
    };

bool? _hasTpm2() => withMemory((memory) {
      const bytes = 16; // TPM_DEVICE_INFO: its version, the one of the chip, and two more values
      final info = memory<Uint32>(bytes);
      final status = systemCall('Tbsi_GetDeviceInfo', -1, () => _tpmInfo(bytes, info));
      return isWindowsTpm2(status, info[1]);
    });

/// True for a TPM 2.0, and false for an older one or for none.
bool? isWindowsTpm2(int status, int version) => switch ((status, version)) {
      (0, 2) => true,
      (0, 1) || (0x8028400f, _) => false, // TPM_VERSION_12, TBS_E_TPM_NOT_FOUND
      _ => null,
    };

bool? _isAntivirusActive() => withMemory((memory) {
      final DynamicLibrary library;
      try {
        library = openSystemLibrary('wscapi.dll');
      } on ArgumentError {
        throw const NoSuchFact();
      }
      final ask = library.lookupFunction<Int32 Function(Uint32 kind, Pointer<Int32> health),
          int Function(int kind, Pointer<Int32> health)>('WscGetSecurityProviderHealth');
      final health = memory<Int32>(sizeOf<Int32>());
      return isAntivirusGood(
        systemCall('WscGetSecurityProviderHealth', -1, () => ask(_antivirus, health)),
        health.value,
      );
    });

/// The status 1 means that the service does not run. Its [health] then always says "poor".
bool? isAntivirusGood(int status, int health) => switch ((status, health)) {
      (0, 0) => true,
      (0, 2) || (0, 3) => false, // poor, and a pause of the protection
      _ => null, // 1 is "not monitored"
    };

/// Only the list of this user: Windows keeps the ones of the computer with its own.
int? _countUserRoots() => withMemory((memory) {
      final name = memory.wide('Root');
      final store = systemCall('CertOpenStore', 0, () => _openStore(_registryStore, 0, 0, _userStoreToRead, name));
      if (store == 0) return null;
      try {
        var count = 0;
        // Each call frees the certificate of the call before. Windows does not tell the end
        // of the list from an error.
        for (var next = _nextCertificate(store, 0); next != 0; next = _nextCertificate(store, next)) {
          count++;
        }
        return count;
      } finally {
        _closeStore(store, 0);
      }
    });

/// The second number is a session that somebody watches or controls.
bool _isRemoteSession() => _metric(0x1000) != 0 || _metric(0x2001) != 0; // SM_REMOTESESSION, SM_REMOTECONTROL

bool? _isEmulated() => withMemory((memory) {
      final program = memory<Uint16>(sizeOf<Uint16>());
      final computer = memory<Uint16>(sizeOf<Uint16>());
      final answer = systemCall('IsWow64Process2', 0, () => _processorOf(currentProcess(), program, computer));
      // Windows tells the first number only for a program with 32 bits.
      return answer == 0 ? null : computer.value == _arm64 && Abi.current() == Abi.windowsX64;
    });

String? _sandbox() => switch (isInWindowsAppContainer()) {
      true => 'appcontainer',
      false => '',
      null => null,
    };

/// The names of the libraries in this app that are not from its folder, from Windows or from
/// a package of the store. Null for a failed read.
List<String>? readForeignWindowsLibraries() {
  final paths = readWindowsLibraryPaths();
  return paths == null
      ? null
      : foreignWindowsLibraries(
          paths,
          programs: [Platform.resolvedExecutable, ?readWindowsProgramPath()],
          windowsFolder: File(windowsSystemFolder).parent.path,
        );
}

/// Finds them in [paths]. [programs] are the paths of this program, with a link in them or
/// not. Null when none of them is in the list.
List<String>? foreignWindowsLibraries(
  List<String> paths, {
  required List<String> programs,
  required String windowsFolder,
}) {
  // Windows does not look at the letter case.
  String plain(String path) => path.toLowerCase().replaceFirst(r'\\?\', '');
  final own = {...programs.map(plain)};
  if (!paths.map(plain).any(own.contains)) return null;
  final windows = plain(windowsFolder);
  final drive = windows.split(r'\').first;
  // Each user can write in `Temp`, and can make a folder at the root of the drive of Windows.
  final permitted = RegExp(
    '^(${own.map((path) => RegExp.escape(path.substring(0, path.lastIndexOf(r'\') + 1))).join('|')}'
    '|${RegExp.escape('$windows\\')}(?!temp\\\\)'
    '|(?!${RegExp.escape('$drive\\windowsapps')})[a-z]:\\\\(program files\\\\)?windowsapps\\\\)',
  );
  return {
    for (final path in paths)
      if (!plain(path).startsWith(permitted)) path.split(r'\').last,
  }.take(maxNames).toList();
}

/// True when this user can add a file to the folder of the app. An administrator always can,
/// so that says nothing. It makes no file.
bool? _isAppFolderWritable() {
  if (isWindowsElevated() != false) return null;
  final folder = File(Platform.resolvedExecutable).parent;
  return withMemory((memory) {
    final path = memory.wide(folder.path);
    final handle = systemCall(
      'CreateFileW',
      _noHandle,
      () => _openFile(path, _addFile, _shareAll, nullptr, _openExisting, _openFolder, 0),
    );
    if (handle != _noHandle) {
      closeHandle(handle);
      return true;
    }
    return folder.existsSync() ? false : null;
  });
}

const int _antivirus = 4; // WSC_SECURITY_PROVIDER_ANTIVIRUS
const int _registryStore = 13; // CERT_STORE_PROV_SYSTEM_REGISTRY_W: no other list is added to it
const int _userStoreToRead = 0x10000 | 0x8000 | 0x4000; // of the user, only to read, and it must be there
const int _arm64 = 0xaa64; // IMAGE_FILE_MACHINE_ARM64
const int _noHandle = -1; // INVALID_HANDLE_VALUE
const int _addFile = 2; // FILE_ADD_FILE
const int _shareAll = 7;
const int _openExisting = 3;
const int _openFolder = 0x02000000; // FILE_FLAG_BACKUP_SEMANTICS

final _tpmInfo = openSystemLibrary('tbs.dll').lookupFunction<Uint32 Function(Uint32 size, Pointer<Uint32> info),
    int Function(int size, Pointer<Uint32> info)>('Tbsi_GetDeviceInfo');

final DynamicLibrary _crypt32 = openSystemLibrary('crypt32.dll');

final _openStore = _crypt32.lookupFunction<
    IntPtr Function(IntPtr kind, Uint32 encoding, IntPtr provider, Uint32 flags, Pointer<Uint16> name),
    int Function(int kind, int encoding, int provider, int flags, Pointer<Uint16> name)>('CertOpenStore');

final _nextCertificate = _crypt32.lookupFunction<IntPtr Function(IntPtr store, IntPtr before),
    int Function(int store, int before)>('CertEnumCertificatesInStore');

final _closeStore =
    _crypt32.lookupFunction<Int32 Function(IntPtr store, Uint32 flags), int Function(int store, int flags)>(
  'CertCloseStore',
);

final _metric =
    openSystemLibrary('user32.dll').lookupFunction<Int32 Function(Int32), int Function(int)>('GetSystemMetrics');

final _processorOf = kernel32.lookupFunction<
    Int32 Function(IntPtr process, Pointer<Uint16> program, Pointer<Uint16> computer),
    int Function(int process, Pointer<Uint16> program, Pointer<Uint16> computer)>('IsWow64Process2');

final _openFile = kernel32.lookupFunction<
    IntPtr Function(Pointer<Uint16> path, Uint32 rights, Uint32 share, Pointer<Void> security, Uint32 mode,
        Uint32 flags, IntPtr template),
    int Function(Pointer<Uint16> path, int rights, int share, Pointer<Void> security, int mode, int flags,
        int template)>('CreateFileW');
