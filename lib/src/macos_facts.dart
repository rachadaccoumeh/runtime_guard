import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'macos_native.dart';
import 'macos_process.dart';
import 'no_such_fact.dart';
import 'system_call.dart';
import 'system_fact.dart';
import 'tool_library.dart';

// Reads the facts of a Mac for `systemFacts()`. No call shows a prompt or changes a setting.
// No Flutter import, so that tool/soak can compile it.

/// The reader of each fact that macOS has. Null is a failed read.
const Map<SystemFact, Object? Function()> macosFacts = {
  SystemFact.secureHardware: _hasSecureEnclave,
  SystemFact.addedRootCertificates: _countAddedRoots,
  SystemFact.remoteSession: _isSessionAway,
  SystemFact.microphoneInUse: _isMicrophoneInUse,
  SystemFact.emulatedProcessor: _isTranslated,
  SystemFact.sandbox: readMacSandbox,
  SystemFact.foreignLibraries: _foreignLibraries,
};

/// The name of the sandbox. A program that a sandboxed app starts is in its sandbox too.
String readMacSandbox([Map<String, String>? environment]) =>
    ((environment ?? Platform.environment)['APP_SANDBOX_CONTAINER_ID'] ?? '').isEmpty ? '' : 'app_sandbox';

List<String>? _foreignLibraries() {
  final paths = readMacCode()?.paths;
  final foreign = paths == null ? null : foreignMacPaths(paths, macFileName(Platform.resolvedExecutable));
  return foreign?.map(macFileName).toSet().take(maxNames).toList();
}

bool _isTranslated() =>
    ByteData.sublistView(macSystemValue('sysctl.proc_translated')).getInt32(0, Endian.host) != 0;

/// macOS gives the same answer for "none" and for "refused", so a service that each Mac has
/// must be there too.
bool? _hasSecureEnclave() => _hasService('AppleSEPManager')
    ? true
    : _hasService('IOPlatformExpertDevice')
        ? false
        : null;

bool _hasService(String name) => withMacMemory((memory) {
      final rule = systemCall('IOServiceMatching', nullptr, () => _matching(memory.cText(name)));
      if (rule == nullptr) throw StateError('IOServiceMatching failed');
      // This call releases the rule.
      final service = systemCall('IOServiceGetMatchingService', 0, () => _service(0, rule));
      if (service != 0) _releaseService(service);
      return service != 0;
    });

/// The session of this user is not on the screen of the Mac.
bool? _isSessionAway() => withMacMemory((memory) {
      final session = memory.own(systemCall('CGSessionCopyCurrentDictionary', nullptr, () => _session()));
      final isOnScreen = macBool(macValue(session, 'kCGSSessionOnConsoleKey'));
      return isOnScreen == null ? null : !isOnScreen;
    });

bool _isMicrophoneInUse() {
  final microphone = _audioValue(_audioSystem, _defaultInput);
  if (microphone == 0) throw const NoSuchFact();
  return _audioValue(microphone, _isRunningSomewhere) != 0;
}

int _audioValue(int object, int selector) => withMacMemory((memory) {
      final address = memory<Uint32>(3 * sizeOf<Uint32>());
      address.asTypedList(3).setAll(0, [selector, _globalScope, 0]);
      final size = memory<Uint32>(sizeOf<Uint32>())..value = sizeOf<Uint32>();
      final value = memory<Uint32>(sizeOf<Uint32>());
      final status =
          systemCall('AudioObjectGetPropertyData', -1, () => _audio(object, address, 0, nullptr, size, value));
      if (status != 0 || size.value != sizeOf<Uint32>()) throw StateError('AudioObjectGetPropertyData gave $status');
      return value.value;
    });

/// The certificates that the user (0) and an administrator (1) added. The third list of
/// macOS is the one of Apple.
int? _countAddedRoots() => withMacMemory((memory) {
      final result = memory<Pointer<Void>>(sizeOf<Pointer<Void>>());
      var count = 0;
      for (final owner in const [0, 1]) {
        result.value = nullptr;
        final status =
            systemCall('SecTrustSettingsCopyCertificates', _failed, () => _trustedCertificates(owner, result));
        final certificates = memory.own(result.value);
        if (status == _noSettings) continue;
        final size = macCount(certificates);
        if (status != 0 || size == null) return null;
        for (var i = 0; i < size; i++) {
          result.value = nullptr;
          final certificate = macItem(certificates, i);
          if (certificate == nullptr) return null;
          final status =
              systemCall('SecTrustSettingsCopyTrustSettings', _failed, () => _trustSettings(certificate, owner, result));
          final isTrusted = status == 0 ? _isTrusted(memory.own(result.value)) : null;
          if (isTrusted == null) return null;
          if (isTrusted) count++;
        }
      }
      return count;
    });

/// An empty list means "always trust". Null when [settings] is not a list.
bool? _isTrusted(Pointer<Void> settings) {
  final size = macCount(settings);
  if (size == null) return null;
  if (size == 0) return true;
  for (var i = 0; i < size; i++) {
    if (isTrustResult(macNumber(macValue(macItem(settings, i), 'kSecTrustSettingsResult')))) return true;
  }
  return false;
}

/// True for "trusted", also when macOS left out the [result] because it is the normal one.
/// 3 is "never trust", and 4 leaves the decision to the normal rules.
bool isTrustResult(int? result) => result == null || result == 1 || result == 2;

/// No status of macOS has this number.
const int _failed = -1;
const int _noSettings = -25263; // errSecNoTrustSettings
const int _audioSystem = 1; // kAudioObjectSystemObject
const int _defaultInput = 0x64496e20; // 'dIn '
const int _isRunningSomewhere = 0x676f6e65; // 'gone'
const int _globalScope = 0x676c6f62; // 'glob'

final DynamicLibrary _kit = openFramework('IOKit');

final _matching = _kit.lookupFunction<Pointer<Void> Function(Pointer<Uint8> name),
    Pointer<Void> Function(Pointer<Uint8> name)>('IOServiceMatching');

final _service = _kit.lookupFunction<Uint32 Function(Uint32 port, Pointer<Void> rule),
    int Function(int port, Pointer<Void> rule)>('IOServiceGetMatchingService');

final _releaseService = _kit.lookupFunction<Int32 Function(Uint32), int Function(int)>('IOObjectRelease');

final _session = openFramework('CoreGraphics')
    .lookupFunction<Pointer<Void> Function(), Pointer<Void> Function()>('CGSessionCopyCurrentDictionary');

final _audio = openFramework('CoreAudio').lookupFunction<
    Int32 Function(Uint32 object, Pointer<Uint32> address, Uint32 extraSize, Pointer<Void> extra, Pointer<Uint32> size,
        Pointer<Uint32> value),
    int Function(int object, Pointer<Uint32> address, int extraSize, Pointer<Void> extra, Pointer<Uint32> size,
        Pointer<Uint32> value)>('AudioObjectGetPropertyData');

final DynamicLibrary _security = openFramework('Security');

final _trustedCertificates = _security.lookupFunction<Int32 Function(Uint32 owner, Pointer<Pointer<Void>> list),
    int Function(int owner, Pointer<Pointer<Void>> list)>('SecTrustSettingsCopyCertificates');

final _trustSettings = _security.lookupFunction<
    Int32 Function(Pointer<Void> certificate, Uint32 owner, Pointer<Pointer<Void>> settings),
    int Function(Pointer<Void> certificate, int owner,
        Pointer<Pointer<Void>> settings)>('SecTrustSettingsCopyTrustSettings');
