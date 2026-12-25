import 'dart:js_interop';

import 'clock_record_store.dart';
import 'page_storage_web.dart';
import 'sha256.dart';

/// The clocks of this browser page.
ClockDevice? systemClockDevice() => const WebClockDevice();

/// The clocks of a browser page. A page has no clock that lives longer than
/// the page itself.
class WebClockDevice extends ClockDevice {
  /// Creates the device.
  const WebClockDevice();

  static final String _page = randomHex();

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

  /// A browser with the storage turned off has no record.
  @override
  String? read() => readPageValue('clock');

  @override
  void write(String text) => writePageValue('clock', text);
}

@JS('performance.now')
external double _now();
