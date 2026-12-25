import 'dart:ffi';
import 'dart:io';

import 'certificate_table.dart';
import 'system_call.dart';
import 'windows_native.dart';

// Reads the signature and the package of the running Windows app. The rules are in
// windows_signature_rules.dart. No Flutter import, so that tool/soak can compile it.
//
// Each read can take some time, so run it in the helper isolate. No call asks a server.
// The names and the types are from the Microsoft reference.

/// The MSIX package of the app.
typedef WindowsPackage = ({String fullName, String family, String folder});

/// The signature of a program file. [status] is the answer of `WinVerifyTrust` with 32
/// bits, or null when the file has no signature. [signer] is a text as
/// `CN=<name>; O=<organization>`. **It proves nothing when [status] is not 0.**
typedef WindowsSignature = ({int? status, String? signer});

/// The package of the app, or null when it has none.
WindowsPackage? readWindowsPackage() {
  final family = _packageText(
    (size, text) => systemCall('GetCurrentPackageFamilyName', _failed, () => packageFamilyName(size, text)),
  );
  if (family == null) return null;
  final fullName = _packageText(
    (size, text) => systemCall('GetCurrentPackageFullName', _failed, () => _packageFullName(size, text)),
  );
  final folder = _packageText(
    (size, text) => systemCall('GetCurrentPackagePath', _failed, () => _packagePath(size, text)),
  );
  return (
    fullName: fullName ?? (throw StateError('no full name')),
    family: family,
    folder: folder ?? (throw StateError('no folder')),
  );
}

/// The number that Windows has for the source of the package, or null for an app with no
/// package. Windows keeps it from the installation.
int? readWindowsOrigin() {
  final package = readWindowsPackage();
  if (package == null) return null;
  return withMemory((memory) {
    final origin = memory<Int32>(sizeOf<Int32>());
    final name = memory.wide(package.fullName);
    final status = systemCall('GetStagedPackageOrigin', _failed, () => _packageOrigin(name, origin));
    return status == 0 ? origin.value : throw StateError('GetStagedPackageOrigin gave $status');
  });
}

/// Reads the signature in the file [program]. A signature that is only in a catalog of
/// Windows does not count. Throws when the file cannot be read.
WindowsSignature readWindowsSignature(String program) {
  if (!hasCertificateTable(File(program))) return (status: null, signer: null);
  return withMemory((memory) {
    final file = memory<_TrustFile>(sizeOf<_TrustFile>());
    file.ref
      ..size = sizeOf<_TrustFile>()
      ..path = memory.wide(program);
    final data = memory<_TrustData>(sizeOf<_TrustData>());
    data.ref
      ..size = sizeOf<_TrustData>()
      ..window = _noWindow
      ..kind = _isFile
      ..file = file
      ..action = _open
      ..flags = _noRevocation | _noNetwork | _noOldHashes;
    final policy = memory<Uint8>(_policy.length)..asTypedList(_policy.length).setAll(0, _policy);
    try {
      final status = systemCall('WinVerifyTrust', _failed, () => _verify(_noParent, policy, data));
      // Dart reads the number with a sign, and each document of Windows has it without.
      return (status: status & 0xFFFFFFFF, signer: _signer(memory, data.ref.state));
    } finally {
      if (data.ref.state != nullptr) {
        data.ref.action = _close;
        _verify(_noParent, policy, data);
      }
    }
  });
}

/// The size of the structures, for a test.
({int file, int data}) get windowsSignatureSizes => (file: sizeOf<_TrustFile>(), data: sizeOf<_TrustData>());

String? _packageText(int Function(Pointer<Uint32> size, Pointer<Uint16> text) read) => withMemory((memory) {
      const characters = 1024;
      final size = memory<Uint32>(sizeOf<Uint32>())..value = characters;
      final text = memory<Uint16>(characters * sizeOf<Uint16>());
      final status = read(size, text);
      if (status == noPackage) return null;
      if (status != 0) throw StateError('no value of the package: $status');
      // The size includes the zero at the end.
      return String.fromCharCodes(text.asTypedList(size.value - 1));
    });

/// Null when Windows did not come as far as the certificate.
String? _signer(WindowsMemory memory, Pointer<Void> state) {
  if (state == nullptr) return null;
  final data = systemCall('WTHelperProvDataFromStateData', nullptr, () => _dataOf(state));
  if (data == nullptr) return null;
  final signer = systemCall('WTHelperGetProvSignerFromChain', nullptr, () => _signerOf(data, 0, 0, 0));
  if (signer == nullptr) return null;
  final certificate = systemCall('WTHelperGetProvCertFromChain', nullptr, () => _certificateOf(signer, 0));
  if (certificate == nullptr) return null;
  final context = certificate.ref.context;
  final name = _nameOf(memory, context, '2.5.4.3');
  final organization = _nameOf(memory, context, '2.5.4.10');
  if (name == null) return null;
  return organization == null ? 'CN=$name' : 'CN=$name; O=$organization';
}

/// One part of the name of the owner. [part] is its number in the X.500 standard.
String? _nameOf(WindowsMemory memory, Pointer<Void> certificate, String part) {
  final number = memory<Uint8>(part.length + 1)..asTypedList(part.length).setAll(0, part.codeUnits);
  int read(Pointer<Uint16> text, int size) => systemCall(
        'CertGetNameStringW',
        1,
        () => _certificateName(certificate, _nameByNumber, 0, number, text, size),
      );
  // The size includes the zero at the end, so 1 is an empty text.
  final size = read(nullptr, 0);
  if (size <= 1) return null;
  final text = memory<Uint16>(size * sizeOf<Uint16>());
  return read(text, size) == size ? String.fromCharCodes(text.asTypedList(size - 1)) : null;
}

/// `WINTRUST_FILE_INFO`
final class _TrustFile extends Struct {
  @Uint32()
  external int size;
  external Pointer<Uint16> path;
  external Pointer<Void> handle;
  external Pointer<Void> subject;
}

/// `WINTRUST_DATA`
final class _TrustData extends Struct {
  @Uint32()
  external int size;
  external Pointer<Void> policyData;
  external Pointer<Void> fileData;
  @Uint32()
  external int window;
  @Uint32()
  external int revocation;
  @Uint32()
  external int kind;
  external Pointer<_TrustFile> file;
  @Uint32()
  external int action;
  external Pointer<Void> state;
  external Pointer<Uint16> address;
  @Uint32()
  external int flags;
  @Uint32()
  external int context;
  external Pointer<Void> settings;
}

/// The start of `CRYPT_PROVIDER_CERT`.
final class _TrustCertificate extends Struct {
  @Uint32()
  external int size;
  external Pointer<Void> context;
}

/// No status of these functions has this number.
const int _failed = -1;
const int _noParent = -1; // INVALID_HANDLE_VALUE
const int _noWindow = 2; // WTD_UI_NONE
const int _isFile = 1; // WTD_CHOICE_FILE
const int _open = 1; // WTD_STATEACTION_VERIFY
const int _close = 2; // WTD_STATEACTION_CLOSE
const int _noRevocation = 0x10; // WTD_REVOCATION_CHECK_NONE
const int _noNetwork = 0x1000; // WTD_CACHE_ONLY_URL_RETRIEVAL
const int _noOldHashes = 0x2000; // WTD_DISABLE_MD2_MD4
const int _nameByNumber = 3; // CERT_NAME_ATTR_TYPE

/// `WINTRUST_ACTION_GENERIC_VERIFY_V2`, {00AAC56B-CD44-11D0-8CC2-00C04FC295EE}.
const List<int> _policy = [
  0x6B, 0xC5, 0xAA, 0x00, 0x44, 0xCD, 0xD0, 0x11, 0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE, //
];

final DynamicLibrary _wintrust = openSystemLibrary('wintrust.dll');

final _packageFullName = kernel32.lookupFunction<Int32 Function(Pointer<Uint32>, Pointer<Uint16>),
    int Function(Pointer<Uint32>, Pointer<Uint16>)>('GetCurrentPackageFullName');

final _packagePath = kernel32.lookupFunction<Int32 Function(Pointer<Uint32>, Pointer<Uint16>),
    int Function(Pointer<Uint32>, Pointer<Uint16>)>('GetCurrentPackagePath');

final _packageOrigin = openSystemLibrary('kernelbase.dll').lookupFunction<
    Int32 Function(Pointer<Uint16>, Pointer<Int32>),
    int Function(Pointer<Uint16>, Pointer<Int32>)>('GetStagedPackageOrigin');

final _verify = _wintrust.lookupFunction<Int32 Function(IntPtr window, Pointer<Uint8> policy, Pointer<_TrustData> data),
    int Function(int window, Pointer<Uint8> policy, Pointer<_TrustData> data)>('WinVerifyTrust');

final _dataOf = _wintrust.lookupFunction<Pointer<Void> Function(Pointer<Void>), Pointer<Void> Function(Pointer<Void>)>(
  'WTHelperProvDataFromStateData',
);

final _signerOf = _wintrust.lookupFunction<
    Pointer<Void> Function(Pointer<Void> data, Uint32 signer, Int32 isCounter, Uint32 counter),
    Pointer<Void> Function(Pointer<Void> data, int signer, int isCounter, int counter)>(
  'WTHelperGetProvSignerFromChain',
);

final _certificateOf = _wintrust.lookupFunction<Pointer<_TrustCertificate> Function(Pointer<Void> signer, Uint32 index),
    Pointer<_TrustCertificate> Function(Pointer<Void> signer, int index)>('WTHelperGetProvCertFromChain');

final _certificateName = openSystemLibrary('crypt32.dll').lookupFunction<
    Uint32 Function(Pointer<Void> certificate, Uint32 type, Uint32 flags, Pointer<Uint8> part, Pointer<Uint16> text,
        Uint32 size),
    int Function(Pointer<Void> certificate, int type, int flags, Pointer<Uint8> part, Pointer<Uint16> text,
        int size)>('CertGetNameStringW');
