import 'dart:convert';
import 'dart:js_interop';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/runtime_guard.dart';

@JS('eval')
external JSAny? _run(String code);

/// Runs the body of an async JavaScript function.
Future<Object?> _wait(String body) async =>
    (await (_run('(async () => { $body })()')! as JSPromise<JSAny?>).toDart)?.dartify();

/// Opens the database of the app as `db`, and the only store as `store`.
const _open = "const folder = new URL('.', document.baseURI).pathname;"
    "const db = await new Promise((yes, no) => { const r = indexedDB.open('runtime_guard_keys:' + folder);"
    'r.onsuccess = () => yes(r.result); r.onerror = () => no(r.error); });'
    'const done = (r) => new Promise((yes, no) => { r.onsuccess = () => yes(r.result); r.onerror = () => no(r.error); });'
    "const store = db.transaction('keys', 'readwrite').objectStore('keys');";

/// Replaces the property [name] of [owner] by the getter [body], for one test.
void _replace(String owner, String name, String body) {
  _run("(() => { const before = Object.getOwnPropertyDescriptor($owner, '$name');"
      "window.undoReplace = () => before ? Object.defineProperty($owner, '$name', before) : delete $owner['$name'];"
      "Object.defineProperty($owner, '$name', {configurable: true, get() { $body }}); })()");
  addTearDown(() => _run('window.undoReplace()'));
}

String _text(Uint8List bytes) => base64Url.encode(bytes).replaceAll('=', '');

final Matcher _throwsKeyError = throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'device_key'));

void main() {
  final guard = RuntimeGuard.instance;
  final bytes = utf8.encode('pay-7');

  Future<DeviceKey> open([String name = 'session']) async => (await guard.deviceKey(name))!;

  /// The browser itself verifies the signature with only the public text.
  Future<Object?> verify(DeviceKey key, Uint8List signature, Uint8List signed) => _wait(
      "const text = (t) => Uint8Array.from(atob(t.replaceAll('-', '+').replaceAll('_', '/')), (c) => c.charCodeAt(0));"
      "const key = await crypto.subtle.importKey('jwk', ${jsonEncode(key.publicJwk)}, "
      "{name: 'ECDSA', namedCurve: 'P-256'}, false, ['verify']);"
      "return crypto.subtle.verify({name: 'ECDSA', hash: 'SHA-256'}, key, "
      "text('${_text(signature)}'), text('${_text(signed)}'));");

  tearDown(() async {
    for (final name in ['session', 'other']) {
      await guard.deleteDeviceKey(name);
    }
  });

  test('a key signs, and its public text has only the 4 values', () async {
    final key = await open();
    expect(key.isNew, isTrue);
    expect(key.publicJwk.keys, ['kty', 'crv', 'x', 'y']);
    expect((key.publicJwk['kty'], key.publicJwk['crv']), ('EC', 'P-256'));
    final signature = await key.sign(bytes);
    expect(signature, hasLength(64));
    expect(await verify(key, signature, bytes), isTrue);
    expect(await verify(key, signature, utf8.encode('pay-8')), isFalse);
    // A view of a larger buffer, and no bytes at all.
    final view = Uint8List.sublistView(Uint8List.fromList([9, ...bytes, 9]), 1, bytes.length + 1);
    expect(await verify(key, await key.sign(view), bytes), isTrue);
    expect(await verify(key, await key.sign(Uint8List(0)), Uint8List(0)), isTrue);
  });

  test('the same name gives the same key, and another name another key', () async {
    final first = await open();
    final again = await open();
    expect(again.isNew, isFalse);
    expect(again.publicJwk, first.publicJwk);
    expect(await verify(first, await again.sign(bytes), bytes), isTrue);
    expect((await open('other')).publicJwk, isNot(first.publicJwk));
  });

  test('two calls at the same time make one key', () async {
    for (var i = 0; i < 10; i++) {
      final keys = await Future.wait([for (var i = 0; i < 4; i++) open()]);
      expect(keys.where((key) => key.isNew), hasLength(1));
      expect({for (final key in keys) key.publicJwk['x']}, hasLength(1));
      expect(await verify(keys.first, await keys.last.sign(bytes), bytes), isTrue);
      await keys.first.delete();
    }
  });

  test('delete removes only its key', () async {
    final first = await open();
    final other = await open('other');
    await first.delete();
    await first.delete();
    expect((await open('other')).publicJwk, other.publicJwk);
    final second = await open();
    expect(second.isNew, isTrue);
    expect(second.publicJwk, isNot(first.publicJwk));
  });

  test('the browser does not give the private key', () async {
    await open();
    expect(
      await _wait("$_open const pair = await done(store.get('session')); db.close();"
          "return Promise.all(['jwk', 'pkcs8'].map((form) => crypto.subtle.exportKey(form, pair.privateKey)"
          ".then(() => 'exported', (error) => error.name))).then((all) => all.join());"),
      'InvalidAccessError,InvalidAccessError',
    );
  });

  test('a damaged record is an error and stays, until delete', () async {
    for (final record in [
      'null',
      "'text'",
      '{}',
      '{publicKey: pair.publicKey}',
      '{privateKey: pair.privateKey}',
      '{privateKey: pair.publicKey, publicKey: pair.publicKey}',
      '{privateKey: pair.privateKey, publicKey: other.publicKey}',
    ]) {
      await open();
      await open('other');
      await _wait("$_open const pair = await done(store.get('session')), other = await done(store.get('other'));"
          "await done(store.put($record, 'session')); db.close();");
      for (var i = 0; i < 2; i++) {
        await expectLater(guard.deviceKey('session'), _throwsKeyError, reason: record);
      }
      await guard.deleteDeviceKey('session');
      expect((await open()).isNew, isTrue, reason: record);
    }
  });

  test('a read or a write that fails now is an error and never a new key', () async {
    final first = await open();
    const failed = "(() => { const r = {error: new DOMException('disk', 'UnknownError')};"
        'setTimeout(() => r.onerror?.(), 0); return r; })()';
    for (final factory in [failed, "(() => { throw new DOMException('disk', 'UnknownError'); })()"]) {
      _replace('window', 'indexedDB', 'return {open: () => $factory};');
      await expectLater(guard.deviceKey('session'), _throwsKeyError);
      await expectLater(guard.deleteDeviceKey('session'), _throwsKeyError);
      _run('window.undoReplace()');
    }
    for (final method in ['get', 'add']) {
      _replace('IDBObjectStore.prototype', method, "return () => { throw new DOMException('disk', 'UnknownError'); };");
      await expectLater(guard.deviceKey(method == 'get' ? 'session' : 'other'), _throwsKeyError);
      _run('window.undoReplace()');
    }
    expect((await open()).publicJwk, first.publicJwk);
    expect((await open()).isNew, isFalse);
  });

  test('a saved key that the browser cannot read back is an error and stays', () async {
    final first = await open();
    _replace('IDBObjectStore.prototype', 'get', "return () => { throw new DOMException('no', 'DataCloneError'); };");
    await expectLater(guard.deviceKey('session'), _throwsKeyError);
    _run('window.undoReplace()');
    expect((await open()).publicJwk, first.publicJwk);
  });

  test('a full storage is an error and leaves no key', () async {
    _replace('IDBObjectStore.prototype', 'add',
        "return function() { this.transaction.abort(); return {}; };");
    await expectLater(guard.deviceKey('session'), _throwsKeyError);
    _run('window.undoReplace()');
    expect((await open()).isNew, isTrue);
  });

  test('a browser that does not answer is an error', () async {
    _replace('window', 'indexedDB', 'return {open: () => ({})};');
    await expectLater(guard.deviceKey('session'), _throwsKeyError);
  });

  test('a page with no https, and storage that is off or cannot keep a key, give null', () async {
    const off = "throw new DOMException('off', 'SecurityError');";
    for (final (owner, name, body) in [
      ('crypto', 'subtle', 'return undefined;'),
      ('window', 'localStorage', off),
      ('window', 'indexedDB', off),
      ('window', 'indexedDB', 'return undefined;'),
      ('window', 'indexedDB', 'return {open() { $off }};'),
      ('IDBObjectStore.prototype', 'add', "return () => { throw new DOMException('no', 'DataCloneError'); };"),
    ]) {
      _replace(owner, name, body);
      expect(await guard.deviceKey('session'), isNull, reason: '$name $body');
      await guard.deleteDeviceKey('session');
      _run('window.undoReplace()');
    }
  });
}
