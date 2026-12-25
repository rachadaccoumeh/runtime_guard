import 'dart:convert';
import 'dart:ffi';
import 'dart:typed_data';

import 'linux_macos_native.dart';
import 'system_call.dart';

// What the macOS code needs for each native call: memory, frameworks, and the
// values of CoreFoundation and Objective-C.
//
// A null pointer or a value of another type in a call of CoreFoundation ends
// the app, and Dart cannot catch that. So read each value only with the
// functions of this file: they test the pointer and the type first, and give
// null when the value cannot be read.

const int _utf8 = 0x08000100;
const int _int64 = 4; // kCFNumberSInt64Type

/// Memory with zeros and the objects that this code owns. See [withMacMemory].
class MacMemory {
  MacMemory._();

  final List<Pointer<Void>> _blocks = [];
  final List<Pointer<Void>> _objects = [];

  /// True when nothing waits for its end. For tests.
  bool get isEmpty => _blocks.isEmpty && _objects.isEmpty;

  /// Gives a new block of [bytes].
  Pointer<T> call<T extends NativeType>(int bytes) {
    final block = systemCall('calloc', nullptr, () => allocateZeros(1, bytes));
    if (block == nullptr) throw const OutOfMemoryError();
    _blocks.add(block);
    return block.cast();
  }

  /// Releases [object] at the end. Use it for each object of a function with
  /// `Create` or `Copy` in its name, and for no other one.
  Pointer<Void> own(Pointer<Void> object) {
    if (object != nullptr) _objects.add(object);
    return object;
  }

  /// Gives [text] with a zero at its end.
  Pointer<Uint8> cText(String text) {
    final bytes = utf8.encode(text);
    final block = this<Uint8>(bytes.length + 1);
    block.asTypedList(bytes.length).setAll(0, bytes);
    return block;
  }

  /// Gives [text] as a `CFString`.
  Pointer<Void> text(String text) {
    final object =
        own(systemCall('CFStringCreateWithCString', nullptr, () => _createText(nullptr, cText(text), _utf8)));
    if (object == nullptr) throw StateError('CFStringCreateWithCString failed');
    return object;
  }

  void _end() {
    _objects.forEach(_release);
    _objects.clear();
    _blocks.forEach(freeMemory);
    _blocks.clear();
  }
}

/// Frees all memory and all own objects of [action] at its end, so [action]
/// must not be async.
T withMacMemory<T>(T Function(MacMemory memory) action) {
  final memory = MacMemory._();
  try {
    return action(memory);
  } finally {
    memory._end();
  }
}

/// Opens a framework of macOS, for example `Security`, by its full path. Keep
/// it in one final variable. Throws an [ArgumentError] when macOS does not have it.
DynamicLibrary openFramework(String name) =>
    DynamicLibrary.open('/System/Library/Frameworks/$name.framework/$name');

/// The text of a `CFString`, or null.
String? macText(Pointer<Void> object) {
  if (!_hasType(object, _textType)) return null;
  final length = _textLength(object);
  return withMacMemory((memory) {
    // One unit of UTF-16 has at most 3 bytes in UTF-8.
    final size = length * 3 + 1;
    final bytes = memory<Uint8>(size);
    if (systemCall('CFStringGetCString', 0, () => _textBytes(object, bytes, size, _utf8)) == 0) return null;
    var end = 0;
    while (bytes[end] != 0) {
      end++;
    }
    final text = utf8.decode(bytes.asTypedList(end), allowMalformed: true);
    // A text with a zero inside must not look like a shorter one.
    return text.length == length ? text : null;
  });
}

/// The whole number of a `CFNumber`, or null.
int? macNumber(Pointer<Void> object) => !_hasType(object, _numberType)
    ? null
    : withMacMemory((memory) {
        final value = memory<Int64>(sizeOf<Int64>());
        return systemCall('CFNumberGetValue', 0, () => _numberValue(object, _int64, value)) == 0 ? null : value.value;
      });

/// The value of a `CFBoolean`, or null.
bool? macBool(Pointer<Void> object) => _hasType(object, _boolType) ? _boolValue(object) != 0 : null;

/// The size of a `CFArray`, or null.
int? macCount(Pointer<Void> object) => _hasType(object, _arrayType) ? _arrayCount(object) : null;

/// The object at [index] of a `CFArray`, which must be below its size. The array owns it.
Pointer<Void> macItem(Pointer<Void> array, int index) =>
    systemCall('CFArrayGetValueAtIndex', nullptr, () => _arrayItem(array, index));

/// The value of [key] in a `CFDictionary`, or a null pointer. The dictionary
/// owns it, so do not release it and do not use it after the dictionary.
Pointer<Void> macValue(Pointer<Void> dictionary, String key) => _hasType(dictionary, _dictionaryType)
    ? withMacMemory(
        (memory) =>
            systemCall('CFDictionaryGetValue', nullptr, () => _dictionaryValue(dictionary, memory.text(key))),
      )
    : nullptr;

/// The number of values in a `CFDictionary`. 0 also for another type.
int macEntryCount(Pointer<Void> object) => _hasType(object, _dictionaryType)
    ? systemCall('CFDictionaryGetCount', 0, () => _dictionaryCount(object))
    : 0;

/// The value of the system with this [name], at most [bytes] long. Throws a [StateError]
/// when macOS does not have it.
Uint8List macSystemValue(String name, {int bytes = 64}) {
  final value = Uint8List(bytes);
  final size = Uint64List(1)..[0] = value.length;
  final key = Uint8List.fromList([...ascii.encode(name), 0]);
  final error = systemCall('sysctlbyname', -1, () => _sysctl(key.address, value.address, size.address, nullptr, 0));
  if (error != 0) throw StateError('$name failed');
  return Uint8List.sublistView(value, 0, size[0]);
}

/// The Objective-C class with this name, or a null pointer. Open its framework first.
Pointer<Void> macClass(String name) =>
    withMacMemory((memory) => systemCall('objc_getClass', nullptr, () => _class(memory.cText(name))));

/// The Objective-C selector with this name.
Pointer<Void> macSelector(String name) => withMacMemory((memory) => _selector(memory.cText(name)));

/// Calls a function of an Objective-C object that gives an object. A null pointer for a
/// failure or when [object] is one.
Pointer<Void> macGet(Pointer<Void> object, Pointer<Void> selector) =>
    object == nullptr ? nullptr : systemCall('objc_msgSend', nullptr, () => _getObject(object, selector));

/// As [macGet], with an object as the argument.
Pointer<Void> macSend(Pointer<Void> object, Pointer<Void> selector, Pointer<Void> value) =>
    object == nullptr ? nullptr : systemCall('objc_msgSend', nullptr, () => _sendObject(object, selector, value));

/// Calls a function of [object] that gives a number. [object] must not be a null pointer:
/// Objective-C then gives 0, which looks like an answer.
int macGetNumber(Pointer<Void> object, Pointer<Void> selector) => _getNumber(object, selector);

/// Releases the objects that Objective-C made in [action] and gave to nobody.
/// The pool belongs to the thread, so [action] must not be async.
T withAutoreleasePool<T>(T Function() action) {
  final pool = _pushPool();
  try {
    return action();
  } finally {
    _popPool(pool);
  }
}

/// True when this code runs on the main thread of the app. Window and
/// clipboard calls are permitted only there. An app can move Dart to another thread.
bool isMacMainThread() => _isMainThread() == 1;

bool _hasType(Pointer<Void> object, int Function() type) => object != nullptr && _typeOf(object) == type();

@Native<Void Function(Pointer<Void>)>(symbol: 'CFRelease')
external void _release(Pointer<Void> object);

@Native<UnsignedLong Function(Pointer<Void>)>(symbol: 'CFGetTypeID')
external int _typeOf(Pointer<Void> object);

@Native<UnsignedLong Function()>(symbol: 'CFStringGetTypeID')
external int _textType();

@Native<UnsignedLong Function()>(symbol: 'CFNumberGetTypeID')
external int _numberType();

@Native<UnsignedLong Function()>(symbol: 'CFBooleanGetTypeID')
external int _boolType();

@Native<UnsignedLong Function()>(symbol: 'CFArrayGetTypeID')
external int _arrayType();

@Native<UnsignedLong Function()>(symbol: 'CFDictionaryGetTypeID')
external int _dictionaryType();

@Native<Pointer<Void> Function(Pointer<Void>, Pointer<Uint8>, Uint32)>(symbol: 'CFStringCreateWithCString')
external Pointer<Void> _createText(Pointer<Void> allocator, Pointer<Uint8> text, int encoding);

@Native<Long Function(Pointer<Void>)>(symbol: 'CFStringGetLength')
external int _textLength(Pointer<Void> text);

@Native<Uint8 Function(Pointer<Void>, Pointer<Uint8>, Long, Uint32)>(symbol: 'CFStringGetCString')
external int _textBytes(Pointer<Void> text, Pointer<Uint8> buffer, int size, int encoding);

@Native<Uint8 Function(Pointer<Void>, Long, Pointer<Int64>)>(symbol: 'CFNumberGetValue')
external int _numberValue(Pointer<Void> number, int type, Pointer<Int64> value);

@Native<Uint8 Function(Pointer<Void>)>(symbol: 'CFBooleanGetValue')
external int _boolValue(Pointer<Void> value);

@Native<Long Function(Pointer<Void>)>(symbol: 'CFArrayGetCount')
external int _arrayCount(Pointer<Void> array);

@Native<Pointer<Void> Function(Pointer<Void>, Long)>(symbol: 'CFArrayGetValueAtIndex')
external Pointer<Void> _arrayItem(Pointer<Void> array, int index);

@Native<Pointer<Void> Function(Pointer<Void>, Pointer<Void>)>(symbol: 'CFDictionaryGetValue')
external Pointer<Void> _dictionaryValue(Pointer<Void> dictionary, Pointer<Void> key);

@Native<Long Function(Pointer<Void>)>(symbol: 'CFDictionaryGetCount')
external int _dictionaryCount(Pointer<Void> dictionary);

@Native<Pointer<Void> Function(Pointer<Uint8>)>(symbol: 'objc_getClass')
external Pointer<Void> _class(Pointer<Uint8> name);

@Native<Pointer<Void> Function(Pointer<Uint8>)>(symbol: 'sel_registerName')
external Pointer<Void> _selector(Pointer<Uint8> name);

// `objc_msgSend` has the types of the function that it calls, so each form is a binding of its own.

@Native<Pointer<Void> Function(Pointer<Void>, Pointer<Void>)>(symbol: 'objc_msgSend')
external Pointer<Void> _getObject(Pointer<Void> object, Pointer<Void> selector);

@Native<Long Function(Pointer<Void>, Pointer<Void>)>(symbol: 'objc_msgSend')
external int _getNumber(Pointer<Void> object, Pointer<Void> selector);

@Native<Pointer<Void> Function(Pointer<Void>, Pointer<Void>, Pointer<Void>)>(symbol: 'objc_msgSend')
external Pointer<Void> _sendObject(Pointer<Void> object, Pointer<Void> selector, Pointer<Void> value);

@Native<Pointer<Void> Function()>(symbol: 'objc_autoreleasePoolPush')
external Pointer<Void> _pushPool();

@Native<Void Function(Pointer<Void>)>(symbol: 'objc_autoreleasePoolPop')
external void _popPool(Pointer<Void> pool);

@Native<Int Function(Pointer<Uint8>, Pointer<Uint8>, Pointer<Uint64>, Pointer<Void>, Size)>(
  symbol: 'sysctlbyname',
  isLeaf: true,
)
external int _sysctl(Pointer<Uint8> name, Pointer<Uint8> value, Pointer<Uint64> size, Pointer<Void> next, int nextSize);

@Native<Int Function()>(symbol: 'pthread_main_np')
external int _isMainThread();
