import 'dart:ffi';

import 'linux_macos_native.dart';
import 'system_call.dart';

// No Flutter import, so that tool/soak can compile it.

const int _size = 2168; // struct statfs
const int _flags = 64; // the place of f_flags
const int _ignoresOwners = 0x200000; // MNT_IGNORE_OWNERSHIP

/// 1 when the disk of [path] uses the owner of each file, and 0 when it does not or for an
/// error. macOS ignores the owners on most external disks and disk images.
int hasMacFileOwners(Pointer<Uint8> path) {
  final info = systemCall('calloc', nullptr, () => allocateZeros(1, _size)).cast<Uint8>();
  if (info == nullptr) return 0;
  try {
    // On an Intel Mac, the name with no ending is an old form with other places.
    final result = Abi.current() == Abi.macosX64
        ? systemCall(r'statfs$INODE64', -1, () => _diskOnIntel(path, info))
        : systemCall('statfs', -1, () => _disk(path, info));
    if (result != 0) return 0;
    return (info + _flags).cast<Uint32>().value & _ignoresOwners == 0 ? 1 : 0;
  } finally {
    freeMemory(info.cast());
  }
}

// Not a leaf call, because it can wait for a network folder.
@Native<Int Function(Pointer<Uint8>, Pointer<Uint8>)>(symbol: 'statfs')
external int _disk(Pointer<Uint8> path, Pointer<Uint8> info);

@Native<Int Function(Pointer<Uint8>, Pointer<Uint8>)>(symbol: r'statfs$INODE64')
external int _diskOnIntel(Pointer<Uint8> path, Pointer<Uint8> info);
