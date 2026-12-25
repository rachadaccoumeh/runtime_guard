import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'package:runtime_guard/runtime_guard.dart';
// ignore_for_file: implementation_imports
import 'package:runtime_guard/src/windows_app_code.dart';
import 'package:runtime_guard/src/windows_native.dart';

import 'own_copy.dart';

/// Prints each fact of `systemFacts()`, and the names of the facts that are not in the
/// answer. The scripts `facts_*` in this folder change a setting and compare the lines with
/// the answer of a tool of the system:
///
/// - `START_APP_LIBRARY`: a library that the app opens first.
/// - `START_APP_REMOVE` (Linux): the app first removes its own program file, as an update does.
/// - `START_APP_CHANGE` (Windows): the app first writes one byte of the code of
///   `flutter_windows.dll` again, with the same value.
Future<bool> readsFacts(void Function(String name, Object? value) print) async {
  if (settings['START_APP_LIBRARY'] case final path?) DynamicLibrary.open(path);
  if (settings['START_APP_REMOVE'] != null) File(Platform.resolvedExecutable).deleteSync();
  if (settings['START_APP_CHANGE'] != null) _writesOwnCode();
  final wanted = SystemFact.values.toSet();
  final watch = Stopwatch()..start();
  final facts = await RuntimeGuard.instance.systemFacts(wanted);
  print('milliseconds', watch.elapsedMilliseconds);
  for (final MapEntry(:key, :value) in facts.entries) {
    print(key.name, value);
  }
  print('no_such_fact', [for (final fact in wanted.difference(facts.keys.toSet())) fact.name]);
  return facts.isNotEmpty;
}

void _writesOwnCode() => withMemory((memory) {
      final start = kernel32.lookupFunction<Pointer<Uint8> Function(Pointer<Uint16>),
          Pointer<Uint8> Function(Pointer<Uint16>)>('GetModuleHandleW')(memory.wide('flutter_windows.dll'));
      final protect = kernel32.lookupFunction<Int32 Function(Pointer<Uint8>, Size, Uint32, Pointer<Uint32>),
          int Function(Pointer<Uint8>, int, int, Pointer<Uint32>)>('VirtualProtect');
      final pages = codePagesOf((offset, length) => ByteData.sublistView((start + offset).asTypedList(length)))!;
      final code = start + pages.first;
      final rights = memory<Uint32>(sizeOf<Uint32>());
      if (protect(code, 1, 0x40, rights) == 0) throw StateError('VirtualProtect failed');
      code.value = code.value;
      if (protect(code, 1, rights.value, rights) == 0) throw StateError('VirtualProtect failed');
    });
