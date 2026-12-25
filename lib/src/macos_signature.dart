import 'dart:ffi';

import 'macos_native.dart';
import 'system_call.dart';

// Reads the signature of the running macOS app. The rules are in
// macos_signature_rules.dart. No Flutter import, so that tool/soak can compile it.
//
// Each read can take some time, so run it in the helper isolate. No call asks a server.

/// A question to macOS about the signature. Its text is a code requirement of Apple.
enum MacRequirement {
  /// Apple gave the certificate.
  apple,

  /// One of the permitted teams and identifiers, in a form for users.
  permitted,

  /// The same with a certificate for development.
  permittedDevelopment,

  /// From the App Store.
  appStore,

  /// From TestFlight.
  testFlight,

  /// A Developer ID certificate.
  developerId,

  /// A certificate for development.
  development,

  /// Apple notarized the app.
  notarized,
}

/// What the signature says about the app. [team] is null when it has none, as an ad
/// hoc signature.
typedef MacSigningInfo = ({String? team, int flags, bool allowsDebugger, bool allowsLibraries});

/// The signature of the running app. [validity] is the status with no requirement, or
/// null when macOS gave no code object. Only a valid signature has the other values.
/// [info] is null when it could not be read.
typedef MacSignature = ({int? validity, Map<MacRequirement, int> answers, MacSigningInfo? info});

/// Where the app comes from.
typedef MacOrigin = ({MacSignature signature, bool isQuarantined, bool isTranslated});

/// The seal of the app files. [control] is the status of the program with no look at its
/// files, [framework] the one of `App.framework`. [isAltered] is true when macOS names a
/// changed or a missing file.
typedef MacSeal = ({int control, int framework, bool isAltered});

/// Asks each question of [requirements] about the running app.
MacSignature readMacSignature(Map<MacRequirement, String> requirements) => _withPool((memory) {
      final code = _ownCode(memory);
      if (code == nullptr) return (validity: null, answers: const {}, info: null);
      int check(Pointer<Void> requirement) =>
          systemCall('SecCodeCheckValidity', _failed, () => _checkCode(code, _noNetwork, requirement));
      final validity = check(nullptr);
      if (validity != 0) return (validity: validity, answers: const {}, info: null);
      return (
        validity: 0,
        answers: {
          for (final MapEntry(:key, :value) in requirements.entries) key: check(_requirement(memory, value)),
        },
        info: _signingInfo(memory, code),
      );
    });

/// The status word that macOS keeps for the running app, or null when it could not be read.
int? readMacCodeStatus() => _withPool(
      (memory) => switch (_ownCode(memory)) {
        final code when code != nullptr =>
          macNumber(macValue(_information(memory, code, _dynamicInformation), _constant('kSecCodeInfoStatus'))),
        _ => null,
      },
    );

/// The code object of the running app, or a null pointer.
Pointer<Void> _ownCode(MacMemory memory) {
  final result = memory<Pointer<Void>>(sizeOf<Pointer<Void>>());
  final status = systemCall('SecCodeCopySelf', _failed, () => _copySelf(0, result));
  final code = memory.own(result.value);
  return status == 0 ? code : nullptr;
}

/// The dictionary with the [wanted] information about [code], or a null pointer.
Pointer<Void> _information(MacMemory memory, Pointer<Void> code, int wanted) {
  final result = memory<Pointer<Void>>(sizeOf<Pointer<Void>>());
  final status = systemCall('SecCodeCopySigningInformation', _failed, () => _copyInformation(code, wanted, result));
  final info = memory.own(result.value);
  return status == 0 ? info : nullptr;
}

/// Asks where the running app comes from. [bundle] is its folder.
MacOrigin readMacOrigin(String bundle, Map<MacRequirement, String> requirements) => (
      signature: readMacSignature(requirements),
      isQuarantined: isQuarantined(bundle),
      // Only a program for Intel can run with Rosetta. An old system does not have the value.
      isTranslated: Abi.current() == Abi.macosX64 && _isTranslated(),
    );

/// The folder of the app whose main program is [program]. For a program with no app, it
/// is [program].
String macBundleOf(String program) => RegExp(r'^(.+\.app)/Contents/MacOS/[^/]+$').firstMatch(program)?[1] ?? program;

/// True when macOS keeps the mark of a download at [path]. False also when it is not
/// readable.
bool isQuarantined(String path) => withMacMemory(
      (memory) =>
          systemCall(
            'getxattr',
            -1,
            () => _attribute(memory.cText(path), memory.cText('com.apple.quarantine'), nullptr, 0, 0, 0),
          ) >=
          0,
    );

/// Compares `App.framework` of the app in the folder [bundle] with its seal. The signer
/// must meet [requirement].
MacSeal readMacSeal(String bundle, String requirement) => _withPool((memory) {
      final rule = _requirement(memory, requirement);
      final control = _checkFiles(memory, bundle, _noNetwork | _noResources, rule);
      final framework =
          _checkFiles(memory, '$bundle/Contents/Frameworks/App.framework', _noNetwork | _allArchitectures, rule);
      return (control: control.status, framework: framework.status, isAltered: framework.isAltered);
    });

({int status, bool isAltered}) _checkFiles(MacMemory memory, String path, int flags, Pointer<Void> requirement) {
  final url = memory.own(
    systemCall('CFURLCreateWithFileSystemPath', nullptr, () => _url(nullptr, memory.text(path), _posixPath, 1)),
  );
  if (url == nullptr) throw StateError('CFURLCreateWithFileSystemPath failed');
  final result = memory<Pointer<Void>>(sizeOf<Pointer<Void>>());
  final created = systemCall('SecStaticCodeCreateWithPath', _failed, () => _staticCode(url, 0, result));
  final code = memory.own(result.value);
  if (created != 0 || code == nullptr) return (status: created == 0 ? _failed : created, isAltered: false);
  final error = memory<Pointer<Void>>(sizeOf<Pointer<Void>>());
  final status = systemCall(
    'SecStaticCodeCheckValidityWithErrors',
    _failed,
    () => _checkStaticCode(code, flags, requirement, error),
  );
  final failure = memory.own(error.value);
  if (failure == nullptr) return (status: status, isAltered: false);
  final details = memory.own(systemCall('CFErrorCopyUserInfo', nullptr, () => _errorDetails(failure)));
  return (
    status: status,
    isAltered: const ['kSecCFErrorResourceAltered', 'kSecCFErrorResourceMissing']
        .any((name) => macValue(details, _constant(name)) != nullptr),
  );
}

Pointer<Void> _requirement(MacMemory memory, String text) {
  final result = memory<Pointer<Void>>(sizeOf<Pointer<Void>>());
  final status = systemCall(
    'SecRequirementCreateWithString',
    _failed,
    () => _createRequirement(memory.text(text), 0, result),
  );
  final requirement = memory.own(result.value);
  // With a null pointer, macOS would check no requirement.
  if (status != 0 || requirement == nullptr) throw StateError('SecRequirementCreateWithString gave $status');
  return requirement;
}

MacSigningInfo? _signingInfo(MacMemory memory, Pointer<Void> code) {
  final info = _information(memory, code, _signingInformation);
  final flags = macNumber(macValue(info, _constant('kSecCodeInfoFlags')));
  if (flags == null) return null;
  // An app with no entitlements does not have this value.
  final rights = macValue(info, _constant('kSecCodeInfoEntitlementsDict'));
  return (
    team: macText(macValue(info, _constant('kSecCodeInfoTeamIdentifier'))),
    flags: flags,
    allowsDebugger: macBool(macValue(rights, 'com.apple.security.get-task-allow')) ?? false,
    allowsLibraries: macBool(macValue(rights, 'com.apple.security.cs.disable-library-validation')) ?? false,
  );
}

bool _isTranslated() {
  try {
    return macSystemValue('sysctl.proc_translated').first == 1;
  } on StateError {
    return false;
  }
}

/// The text of a constant of the framework.
String _constant(String name) =>
    macText(_security.lookup<Pointer<Void>>(name).value) ?? (throw StateError('$name is not readable'));

T _withPool<T>(T Function(MacMemory memory) action) => withAutoreleasePool(() => withMacMemory(action));

/// No status of macOS has this number.
const int _failed = -1;
const int _noNetwork = 1 << 29; // kSecCSNoNetworkAccess
const int _allArchitectures = 1; // kSecCSCheckAllArchitectures
const int _noResources = 1 << 2; // kSecCSDoNotValidateResources
const int _signingInformation = 1 << 1; // kSecCSSigningInformation
const int _dynamicInformation = 1 << 3; // kSecCSDynamicInformation
const int _posixPath = 0; // kCFURLPOSIXPathStyle

final DynamicLibrary _security = openFramework('Security');

final _copySelf = _security.lookupFunction<Int32 Function(Uint32 flags, Pointer<Pointer<Void>> code),
    int Function(int flags, Pointer<Pointer<Void>> code)>('SecCodeCopySelf');

final _checkCode = _security.lookupFunction<Int32 Function(Pointer<Void> code, Uint32 flags, Pointer<Void> requirement),
    int Function(Pointer<Void> code, int flags, Pointer<Void> requirement)>('SecCodeCheckValidity');

final _createRequirement = _security.lookupFunction<
    Int32 Function(Pointer<Void> text, Uint32 flags, Pointer<Pointer<Void>> requirement),
    int Function(Pointer<Void> text, int flags, Pointer<Pointer<Void>> requirement)>('SecRequirementCreateWithString');

final _copyInformation = _security.lookupFunction<
    Int32 Function(Pointer<Void> code, Uint32 flags, Pointer<Pointer<Void>> information),
    int Function(Pointer<Void> code, int flags, Pointer<Pointer<Void>> information)>('SecCodeCopySigningInformation');

final _staticCode = _security.lookupFunction<
    Int32 Function(Pointer<Void> url, Uint32 flags, Pointer<Pointer<Void>> code),
    int Function(Pointer<Void> url, int flags, Pointer<Pointer<Void>> code)>('SecStaticCodeCreateWithPath');

final _checkStaticCode = _security.lookupFunction<
    Int32 Function(Pointer<Void> code, Uint32 flags, Pointer<Void> requirement, Pointer<Pointer<Void>> error),
    int Function(Pointer<Void> code, int flags, Pointer<Void> requirement,
        Pointer<Pointer<Void>> error)>('SecStaticCodeCheckValidityWithErrors');

@Native<Pointer<Void> Function(Pointer<Void>, Pointer<Void>, Long, Uint8)>(symbol: 'CFURLCreateWithFileSystemPath')
external Pointer<Void> _url(Pointer<Void> allocator, Pointer<Void> path, int style, int isFolder);

@Native<Pointer<Void> Function(Pointer<Void>)>(symbol: 'CFErrorCopyUserInfo')
external Pointer<Void> _errorDetails(Pointer<Void> error);

@Native<IntPtr Function(Pointer<Uint8>, Pointer<Uint8>, Pointer<Void>, Size, Uint32, Int)>(symbol: 'getxattr')
external int _attribute(
    Pointer<Uint8> path, Pointer<Uint8> name, Pointer<Void> value, int size, int position, int options);
