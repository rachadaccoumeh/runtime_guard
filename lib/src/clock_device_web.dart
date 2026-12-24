import 'dart:js_interop';

import 'clock_record_store.dart';
import 'sha256.dart';

/// The clocks of this browser page.
ClockDevice? systemClockDevice() => const WebClockDevice();

/// The clocks of a browser page. A page has no clock that lives longer than
/// the page itself.
class WebClockDevice extends ClockDevice {
  /// Creates the device.
  const WebClockDevice();

  static final String _page = randomHex();

  /// Two apps can be in two folders of one web site. `Uri.base` is the
  /// address of the open page, which can change with each page of the app.
  static String get _key => 'runtime_guard_clock:${Uri.parse(_baseAddress).resolve('.').path}';

  /// Only browsers on Windows seem to count the time in sleep.
  @override
  bool get countsSleep => false;

  @override
  int tick() => _now().round();

  @override
  String bootId() => _page;

  /// The tick counts only inside one page, so another page is like another device.
  @override
  String deviceId() => _page;

  /// A browser with the storage turned off throws. It then has no record.
  @override
  String? read() {
    try {
      return _storage.getItem(_key);
    } on Object {
      return null;
    }
  }

  @override
  void write(String text) => _storage.setItem(_key, text);
}

@JS('performance.now')
external double _now();

/// The `<base href>` of the app as a full address.
@JS('document.baseURI')
external String get _baseAddress;

@JS('localStorage')
external _Storage get _storage;

extension type _Storage(JSObject _) implements JSObject {
  external String? getItem(String key);
  external void setItem(String key, String value);
}
