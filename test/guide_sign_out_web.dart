import 'dart:async';
import 'dart:js_interop';

import 'package:flutter_test/flutter_test.dart';

import 'guide_samples_web.dart';

/// The channel of another tab. A channel never gets its own messages.
@JS('BroadcastChannel')
extension type _OtherTab._(JSObject _) implements JSObject {
  external _OtherTab(String name);
  external void postMessage(JSAny? message);
  external set onmessage(JSFunction? listener);
  external void close();
}

void main() {
  test('a sign-out goes to the other tabs, and one of another tab comes here', () async {
    final other = _OtherTab('session');
    addTearDown(() => other.close());
    final sent = Completer<void>();
    other.onmessage = ((JSAny _) => sent.complete()).toJS;
    var signOuts = 0;
    final received = Completer<void>();
    listenForSignOut(() {
      signOuts++;
      received.complete();
    });

    tellSignOut();
    await sent.future.timeout(const Duration(seconds: 5));
    expect(signOuts, 0, reason: 'this tab signs out itself');

    other.postMessage('sign-out'.toJS);
    await received.future.timeout(const Duration(seconds: 5));
    expect(signOuts, 1);
  });
}
