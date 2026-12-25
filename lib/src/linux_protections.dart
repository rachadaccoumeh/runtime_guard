import 'dart:ffi';

import 'system_call.dart';

// The protections of Linux. No Flutter import, so that tool/soak can compile it.

/// Asks Linux to keep no memory image of this process after a crash. True when
/// the limit is set. The programs that this process starts get it too.
///
/// The value is 1 and not 0: Linux gives the image to a crash program also with
/// 0, and stops only with 1. A file is not written below one memory page.
bool limitLinuxCoreFile() {
  final limit = Struct.create<_Limit>();
  if (systemCall('getrlimit', -1, () => _getLimit(_coreFile, limit.address)) != 0) return false;
  // The highest limit stays, so the app can undo it. Linux refuses 1 when that
  // one is 0.
  limit.soft = 1;
  return systemCall('setrlimit', -1, () => _setLimit(_coreFile, limit.address)) == 0;
}

const int _coreFile = 4; // RLIMIT_CORE

/// `struct rlimit`
final class _Limit extends Struct {
  @UnsignedLong()
  external int soft;

  @UnsignedLong()
  external int hard;
}

@Native<Int Function(Int, Pointer<_Limit>)>(symbol: 'getrlimit', isLeaf: true)
external int _getLimit(int resource, Pointer<_Limit> limit);

@Native<Int Function(Int, Pointer<_Limit>)>(symbol: 'setrlimit', isLeaf: true)
external int _setLimit(int resource, Pointer<_Limit> limit);
