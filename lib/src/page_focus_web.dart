import 'dart:js_interop';

/// True when a frame inside the page has the keyboard focus, for example a payment
/// form or a map. The browser then tells the page that it lost the focus, and the
/// user still reads it.
bool get isFrameFocused => _activeElement?.tagName.toUpperCase() == 'IFRAME';

@JS('document.activeElement')
external _Element? get _activeElement;

extension type _Element(JSObject _) implements JSObject {
  external String get tagName;
}
