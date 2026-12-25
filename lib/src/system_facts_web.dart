import 'dart:async';
import 'dart:js_interop';

import 'no_such_fact.dart';
import 'page_rules_web.dart';
import 'system_fact.dart';

/// Null when [read] throws. JavaScript throws objects that are no [Exception].
T? orNull<T>(T Function() read) {
  try {
    return read();
  } on Object {
    return null;
  }
}

const Duration _limit = Duration(seconds: 2);

/// Reads each [wanted] fact of a page on its own. Null is a failed read.
Future<Map<SystemFact, Object?>> readPageFacts(Set<SystemFact> wanted) async {
  final facts = <SystemFact, Object?>{};
  for (final fact in wanted) {
    try {
      facts[fact] = await _read(fact);
    } on NoSuchFact {
      continue;
    } on Object {
      facts[fact] = null;
    }
  }
  return facts;
}

FutureOr<Object?> _read(SystemFact fact) => switch (fact) {
      SystemFact.secureContext => _isSecure,
      SystemFact.crossOriginIsolated => _isIsolated,
      SystemFact.installedAsApp => _isInstalled(),
      SystemFact.storagePersistent => _answer(_isPersisted()),
      SystemFact.passkeyDevice => _answer(_hasPasskeyDevice()),
      SystemFact.timeZone => _dateTimeFormat().resolvedOptions().timeZone,
      SystemFact.serviceWorker => _serviceWorkers.controller?.scriptURL ?? '',
      SystemFact.contactedHosts => _contactedHosts(),
      SystemFact.inlineScriptBlocked => _isInlineScriptBlocked(),
      SystemFact.evalBlocked => orNull(() => _compile('')) == null,
      SystemFact.trustedTypesRequired => _requiresTrustedTypes(),
      _ => throw const NoSuchFact(),
    };

Future<bool> _answer(JSPromise<JSBoolean> promise) async => (await promise.toDart.timeout(_limit)).toDart;

/// A normal page in full screen also has the mode `fullscreen`, so it is not here.
bool _isInstalled() =>
    (_isStandalone ?? false) ||
    _matchMedia('(display-mode: standalone), (display-mode: minimal-ui), (display-mode: window-controls-overlay)')
        .matches;

/// With no path, because that can have personal data.
List<String> _contactedHosts() => {
      for (final entry in _entriesOfType('resource').toDart) ?originOf(entry.name),
    }.toList();

/// The script writes its own name when it runs. The browser runs it at once or never.
/// Trusted Types refuse the text, and this throws: they do not stop a script that is
/// already in the HTML, so that is no answer.
bool _isInlineScriptBlocked() {
  final script = _createElement('script')..textContent = "document.currentScript.id='ran'";
  _head.append(script);
  script.remove();
  return script.id != 'ran';
}

/// A default policy of the page can accept the text, so then nobody knows it.
bool? _requiresTrustedTypes() {
  if (orNull(() => _createElement('div').innerHTML = 'x') == null) return true;
  return _trustedTypes?.defaultPolicy == null ? false : null;
}

@JS('trustedTypes')
external _TrustedTypes? get _trustedTypes;

@JS('isSecureContext')
external bool? get _isSecure;

@JS('crossOriginIsolated')
external bool? get _isIsolated;

@JS('navigator.standalone')
external bool? get _isStandalone;

@JS('matchMedia')
external _MediaQuery _matchMedia(String query);

@JS('navigator.storage.persisted')
external JSPromise<JSBoolean> _isPersisted();

@JS('PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable')
external JSPromise<JSBoolean> _hasPasskeyDevice();

@JS('Intl.DateTimeFormat')
external _DateTimeFormat _dateTimeFormat();

@JS('navigator.serviceWorker')
external _ServiceWorkers get _serviceWorkers;

@JS('performance.getEntriesByType')
external JSArray<_Entry> _entriesOfType(String type);

@JS('Function')
external JSAny _compile(String code);

@JS('document.createElement')
external _Element _createElement(String tag);

@JS('document.head')
external _Element get _head;

extension type _TrustedTypes(JSObject _) implements JSObject {
  external JSObject? get defaultPolicy;
}

extension type _MediaQuery(JSObject _) implements JSObject {
  external bool get matches;
}

extension type _DateTimeFormat(JSObject _) implements JSObject {
  external _TimeOptions resolvedOptions();
}

extension type _TimeOptions(JSObject _) implements JSObject {
  external String get timeZone;
}

extension type _ServiceWorkers(JSObject _) implements JSObject {
  external _ServiceWorker? get controller;
}

extension type _ServiceWorker(JSObject _) implements JSObject {
  external String get scriptURL;
}

extension type _Entry(JSObject _) implements JSObject {
  external String get name;
}

extension type _Element(JSObject _) implements JSObject {
  external String get id;
  external set innerHTML(String text);
  external set textContent(String text);
  external void append(_Element child);
  external void remove();
}
