// The browser sample of doc/desktop-and-web.md. guide_doc_test.dart compares it with the page.

import 'dart:js_interop';

@JS('BroadcastChannel')
extension type _Channel._(JSObject _) implements JSObject {
  external _Channel(String name);
  external void postMessage(JSAny? message);
  external set onmessage(JSFunction? listener);
}

final _channel = _Channel('session');

/// Calls [onSignOut] when another tab signs out. Call it one time at the start.
void listenForSignOut(void Function() onSignOut) => _channel.onmessage = ((JSAny _) => onSignOut()).toJS;

/// Tells the other tabs. Call it after the server ended the session.
void tellSignOut() => _channel.postMessage('sign-out'.toJS);
