import 'dart:ffi';

import 'system_call.dart';

// No Flutter import, so that tool/soak can compile it.

const int _extended = 0x100; // ACL_TYPE_EXTENDED

/// Removes the access control list of the file at [path], which can give other users of a
/// Mac a right that the mode does not show. A new file gets it from its folder.
bool removeMacAccessList(Pointer<Uint8> path) {
  final list = systemCall('acl_get_file', nullptr, () => _listOf(path, _extended));
  // The same answer for a file with no list and for a disk that has no lists.
  if (list == nullptr) return true;
  _free(list);
  final empty = systemCall('acl_init', nullptr, () => _newList(1));
  if (empty == nullptr) return false;
  final result = systemCall('acl_set_file', -1, () => _setList(path, _extended, empty));
  _free(empty);
  return result == 0;
}

@Native<Pointer<Void> Function(Pointer<Uint8>, Int)>(symbol: 'acl_get_file')
external Pointer<Void> _listOf(Pointer<Uint8> path, int type);

@Native<Pointer<Void> Function(Int)>(symbol: 'acl_init')
external Pointer<Void> _newList(int count);

@Native<Int Function(Pointer<Uint8>, Int, Pointer<Void>)>(symbol: 'acl_set_file')
external int _setList(Pointer<Uint8> path, int type, Pointer<Void> list);

@Native<Int Function(Pointer<Void>)>(symbol: 'acl_free')
external int _free(Pointer<Void> list);
