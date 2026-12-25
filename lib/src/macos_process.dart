import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'macos_native.dart';
import 'macos_signature.dart';
import 'system_call.dart';

// Reads the debugger state and the code in the memory of the running macOS app, never of
// another process. The rules are in macos_process_rules.dart. No Flutter import, so that
// tool/soak can compile it.

/// If a debugger is attached now, and if one was attached since the start. Null for a
/// failed read.
typedef MacDebugger = ({bool? isTraced, bool? wasDebugged});

/// Reads the debugger state of this process.
MacDebugger readMacDebugger() {
  final status = readMacCodeStatus();
  return (isTraced: _isTraced(), wasDebugged: status == null ? null : status & _wasDebugged != 0);
}

bool? _isTraced() => withMacMemory((memory) {
      final names = memory<Int32>(4 * sizeOf<Int32>());
      names.asTypedList(4).setAll(0, [1, 14, 1, pid]); // CTL_KERN, KERN_PROC, KERN_PROC_PID
      final answer = memory<Uint8>(_processSize);
      final size = memory<Size>(sizeOf<Size>())..value = _processSize;
      if (systemCall('sysctl', -1, () => _systemValue(names, 4, answer.cast(), size, nullptr, 0)) != 0) return null;
      return isTracedIn(answer.asTypedList(_processSize), size.value, pid);
    });

/// The mark `P_TRACED` in [answer], a `struct kinfo_proc` of which macOS filled [size]
/// bytes. Null when it is not the answer for the process [id]: for a missing process
/// macOS gives no error and the size 0.
bool? isTracedIn(Uint8List answer, int size, int id) {
  final data = ByteData.sublistView(answer);
  if (size != _processSize || data.getInt32(40, Endian.host) != id) return null;
  return data.getInt32(32, Endian.host) & 0x800 != 0;
}

/// The files with code in the memory of the app, each one time in the order of the
/// memory. [hasUnnamed] is true for code that belongs to no file.
typedef MacCode = ({List<String> paths, bool hasUnnamed});

/// Reads the code in the memory of this process. Null when macOS gave no full list.
MacCode? readMacCode() => withMacMemory((memory) {
      final region = memory<Uint8>(_regionSize);
      final bytes = region.asTypedList(_regionSize);
      return collectMacCode((address) {
        final size =
            systemCall('proc_pidinfo', 0, () => _processInfo(pid, _regionPath, address, region.cast(), _regionSize));
        return size == _regionSize ? bytes : null;
      });
    });

/// Goes through the memory. [read] gives the first region that ends after an address, a
/// `struct proc_regionwithpathinfo`, or null behind the last one.
MacCode? collectMacCode(Uint8List? Function(int address) read) {
  final paths = <String>{};
  var hasUnnamed = false;
  var address = 0;
  // Other threads change the memory during the loop, so it needs an end.
  for (var i = 0; i < _maxRegions; i++) {
    final region = read(address);
    if (region == null) return paths.isEmpty ? null : (paths: [...paths], hasUnnamed: hasUnnamed);
    final data = ByteData.sublistView(region);
    if (data.getUint32(0, Endian.host) & _execute != 0) {
      final path = utf8.decode(region.sublist(248).takeWhile((byte) => byte != 0).toList(), allowMalformed: true);
      path.isEmpty ? hasUnnamed = true : paths.add(path);
    }
    final next = data.getUint64(80, Endian.host) + data.getUint64(88, Endian.host);
    if (next <= address) return null;
    address = next;
  }
  return null;
}

const int _wasDebugged = 0x10000000; // kSecCodeStatusDebugged
const int _processSize = 648; // struct kinfo_proc
const int _regionPath = 8; // PROC_PIDREGIONPATHINFO
const int _regionSize = 1272; // struct proc_regionwithpathinfo
const int _execute = 4; // VM_PROT_EXECUTE
const int _maxRegions = 100000;

@Native<Int Function(Pointer<Int32>, UnsignedInt, Pointer<Void>, Pointer<Size>, Pointer<Void>, Size)>(symbol: 'sysctl')
external int _systemValue(
    Pointer<Int32> names, int count, Pointer<Void> value, Pointer<Size> size, Pointer<Void> next, int nextSize);

@Native<Int Function(Int, Int, Uint64, Pointer<Void>, Int)>(symbol: 'proc_pidinfo')
external int _processInfo(int process, int kind, int address, Pointer<Void> buffer, int size);
