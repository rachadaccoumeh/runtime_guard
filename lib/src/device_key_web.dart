import 'dart:async';
import 'dart:js_interop';

import 'package:flutter/services.dart';

import 'device_key.dart';
import 'page_storage_web.dart';

/// Opens the key [name] of this app or makes it. See `RuntimeGuard.deviceKey`.
Future<DeviceKey?> openPageKey(String name) => _guarded(() async {
      if (!_canKeepKeys) return null;
      var pair = await _read(name);
      var isNew = false;
      if (pair == null) {
        // Before the transaction: it ends when it waits for something else.
        final made = await _subtle!.generateKey(_algorithm, false, ['sign'.toJS, 'verify'.toJS].toJS).toDart;
        final added = await _add(name, made);
        if (added == null) return null;
        isNew = added;
        // Another tab was faster, or the record is there and not readable.
        pair = isNew ? made : await _read(name) ?? (throw StateError('the record is not readable'));
      }
      final key = _PageKey(name, pair.privateKey, await _publicJwk(pair.publicKey), isNew: isNew);
      // A damaged record can have two parts that do not belong together.
      final signature = await key.sign(Uint8List(0));
      final isRight = await _subtle!.verify(_algorithm, pair.publicKey, signature.toJS, Uint8List(0).toJS).toDart;
      return isRight.toDart ? key : throw StateError('the two parts of the key are different');
    });

/// Deletes the key [name] of this app. It does nothing when the page can have none.
Future<void> deletePageKey(String name) => _guarded(() async {
      if (_canKeepKeys) await _use('readwrite', (store) => store.delete(name));
    });

class _PageKey implements DeviceKey {
  _PageKey(this._name, this._privateKey, this.publicJwk, {required this.isNew});

  final String _name;
  final JSObject _privateKey;

  @override
  final Map<String, String> publicJwk;

  @override
  final bool isNew;

  @override
  Future<Uint8List> sign(Uint8List bytes) async {
    try {
      final signature = await _subtle!.sign(_algorithm, _privateKey, bytes.toJS).toDart;
      return signature.toDart.asUint8List();
    } on Object catch (error) {
      throw _failure(error);
    }
  }

  @override
  Future<void> delete() => deletePageKey(_name);
}

const Duration _limit = Duration(seconds: 10);
const String _keys = 'keys';

final _algorithm = _Algorithm(name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256');

/// Chromium gives the same error for a storage that is off and for a disk that failed. So
/// this looks before.
bool get _canKeepKeys => _subtle != null && !isPageStorageOff && _databases != null;

/// Null when the browser says that it never keeps such a key. Each other error goes to the
/// app: with a new key in its place, the old one would be lost.
Future<T?> _guarded<T>(Future<T?> Function() action) async {
  try {
    return await action();
  } on Object catch (error) {
    // No storage for this page.
    if (_hasName(error, 'SecurityError')) return null;
    throw error is PlatformException ? error : _failure(error);
  }
}

PlatformException _failure(Object error) => PlatformException(code: 'device_key', message: '$error');

/// The JavaScript and the WebAssembly build have different types for an error of the
/// browser. Its text starts with the name in both.
bool _hasName(Object error, String name) => '$error'.contains(name);

Future<Map<String, String>> _publicJwk(JSObject key) async {
  final jwk = await _subtle!.exportKey('jwk', key).toDart;
  return Map.unmodifiable({'kty': jwk.kty, 'crv': jwk.crv, 'x': jwk.x, 'y': jwk.y});
}

Future<_KeyPair?> _read(String name) async => await _use('readonly', (store) => store.get(name)) as _KeyPair?;

/// False when the name already has a record. `put` would replace it. Null when the browser
/// cannot keep such a key. The same error from a read is about a key that is there.
Future<bool?> _add(String name, _KeyPair pair) async {
  try {
    await _use('readwrite', (store) => store.add(pair, name));
    return true;
  } on Object catch (error) {
    if (_hasName(error, 'ConstraintError')) return false;
    if (_hasName(error, 'DataCloneError')) return null;
    rethrow;
  }
}

/// Runs one transaction, and gives the result when the browser saved it. After the time
/// limit a slow browser can still save a new key: the next call then finds it.
Future<JSAny?> _use(String mode, _Request Function(_Store store) call) => _run(mode, call).timeout(_limit);

Future<JSAny?> _run(String mode, _Request Function(_Store store) call) async {
  final database = await _open();
  try {
    final transaction = database.transaction(_keys, mode);
    final end = Completer<void>();
    transaction
      ..oncomplete = (() => end.complete()).toJS
      ..onabort = (() => end.completeError(transaction.error ?? 'aborted')).toJS;
    final request = call(transaction.objectStore(_keys));
    await end.future;
    return request.result;
  } finally {
    database.close();
  }
}

Future<_Database> _open() {
  final end = Completer<_Database>();
  final request = _databases!.open(pageKey(_keys), 1);
  request
    ..onupgradeneeded = (() {
      (request.result! as _Database).createObjectStore(_keys);
    }).toJS
    ..onsuccess = (() => end.complete(request.result! as _Database)).toJS
    ..onerror = (() => end.completeError(request.error ?? 'not opened')).toJS;
  return end.future;
}

@JS('crypto.subtle')
external _Subtle? get _subtle;

@JS('indexedDB')
external _Databases? get _databases;

extension type _Algorithm._(JSObject _) implements JSObject {
  external factory _Algorithm({String name, String namedCurve, String hash});
}

extension type _Subtle(JSObject _) implements JSObject {
  external JSPromise<_KeyPair> generateKey(_Algorithm algorithm, bool extractable, JSArray<JSString> usages);
  external JSPromise<_Jwk> exportKey(String format, JSObject key);
  external JSPromise<JSArrayBuffer> sign(_Algorithm algorithm, JSObject key, JSUint8Array data);
  external JSPromise<JSBoolean> verify(_Algorithm algorithm, JSObject key, JSUint8Array signature, JSUint8Array data);
}

extension type _KeyPair(JSObject _) implements JSObject {
  external JSObject get privateKey;
  external JSObject get publicKey;
}

extension type _Jwk(JSObject _) implements JSObject {
  external String get kty;
  external String get crv;
  external String get x;
  external String get y;
}

extension type _Databases(JSObject _) implements JSObject {
  external _Request open(String name, int version);
}

extension type _Request(JSObject _) implements JSObject {
  external JSAny? get result;
  external JSObject? get error;
  external set onupgradeneeded(JSFunction callback);
  external set onsuccess(JSFunction callback);
  external set onerror(JSFunction callback);
}

extension type _Database(JSObject _) implements JSObject {
  external JSObject createObjectStore(String name);
  external _Transaction transaction(String store, String mode);
  external void close();
}

extension type _Transaction(JSObject _) implements JSObject {
  external _Store objectStore(String name);
  external JSObject? get error;
  external set oncomplete(JSFunction callback);
  external set onabort(JSFunction callback);
}

extension type _Store(JSObject _) implements JSObject {
  external _Request get(String key);
  external _Request add(JSObject value, String key);
  external _Request delete(String key);
}
