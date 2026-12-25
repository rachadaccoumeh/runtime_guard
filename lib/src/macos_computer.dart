import 'dart:ffi';
import 'dart:typed_data';

import 'macos_native.dart';
import 'system_call.dart';

// Reads the rights of the running app and the state of the Mac. The rules are in
// macos_computer_rules.dart. No Flutter import, so that tool/soak can compile it.

/// If the app runs as root, the arguments that the user gave to the start of macOS, and
/// the state of System Integrity Protection. Null for a failed read. [protection] is
/// also null in a build with no `RUNTIME_GUARD_SIP`.
typedef MacPrivileges = ({bool isRoot, String? bootArguments, int? protection});

/// Reads the rights of the app and the protection of macOS.
MacPrivileges readMacPrivileges() => (
      isRoot: _user() == 0,
      bootArguments: _systemValue(
        'kern.bootargs',
        (value) => String.fromCharCodes(value.takeWhile((byte) => byte != 0)),
      ),
      // A constant, so another build does not have the name of the function.
      protection: const bool.fromEnvironment('RUNTIME_GUARD_SIP') ? _readProtection() : null,
    );

int? _readProtection() => withMacMemory((memory) {
      final bits = memory<Uint32>(sizeOf<Uint32>());
      return systemCall('csr_get_active_config', -1, () => _protection(bits)) == 0 ? bits.value : null;
    });

/// True when macOS runs in a virtual machine. Null for a failed read.
bool? isMacVirtualMachine() => _systemValue(
      'kern.hv_vmm_present',
      (value) => value.length == 4 ? ByteData.sublistView(value).getInt32(0, Endian.host) != 0 : null,
    );

T? _systemValue<T>(String name, T? Function(Uint8List value) convert) {
  try {
    return convert(macSystemValue(name, bytes: 1024));
  } on StateError {
    return null;
  }
}

/// The bundle identifiers of [watched] that run now, or null for a failed read. It asks
/// for one identifier at a time, so it never sees the name of another program.
List<String>? readMacPrograms(List<String> watched) => _withObjects((memory) {
      openFramework('AppKit');
      final running = <String>[];
      for (final id in watched) {
        final programs = macSend(
          macClass('NSRunningApplication'),
          macSelector('runningApplicationsWithBundleIdentifier:'),
          memory.text(id),
        );
        // An `NSArray` is also a `CFArray`.
        final count = macCount(programs);
        if (count == null) return null;
        if (count > 0) running.add(id);
      }
      return running;
    });

/// Asks if the user can confirm with a password, with no prompt. 0 means yes, and each
/// other number is the code of the error. Null for a failed read.
int? readMacPassword() => _withObjects((memory) {
      openFramework('LocalAuthentication');
      final context = memory.own(macGet(macClass('LAContext'), macSelector('new')));
      if (context == nullptr) return null;
      final result = memory<Pointer<Void>>(sizeOf<Pointer<Void>>());
      final canConfirm = systemCall(
        'objc_msgSend',
        0,
        () => _sendPolicy(context, macSelector('canEvaluatePolicy:error:'), _deviceOwner, result),
      );
      if (canConfirm != 0) return 0;
      final error = result.value;
      // 0 would mean yes.
      final code = error == nullptr ? 0 : macGetNumber(error, macSelector('code'));
      return code == 0 ? null : code;
    });

/// The pool ends first, because its objects can use the ones of the memory.
T _withObjects<T>(T Function(MacMemory memory) action) =>
    withMacMemory((memory) => withAutoreleasePool(() => action(memory)));

const int _deviceOwner = 2; // LAPolicyDeviceOwnerAuthentication

@Native<Uint32 Function()>(symbol: 'geteuid', isLeaf: true)
external int _user();

// Not a public function of Apple, so only a build with RUNTIME_GUARD_SIP has it.
@Native<Int Function(Pointer<Uint32>)>(symbol: 'csr_get_active_config')
external int _protection(Pointer<Uint32> bits);

@Native<Uint8 Function(Pointer<Void>, Pointer<Void>, Long, Pointer<Pointer<Void>>)>(symbol: 'objc_msgSend')
external int _sendPolicy(Pointer<Void> object, Pointer<Void> selector, int policy, Pointer<Pointer<Void>> error);
