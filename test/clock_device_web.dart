import 'dart:js_interop';

import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/src/clock_device_web.dart';
import 'package:runtime_guard/src/clock_record_store.dart';
import 'package:runtime_guard/src/clock_rule.dart';

@JS('eval')
external void _run(String code);

int get _now => DateTime.now().millisecondsSinceEpoch;

/// The same browser storage, read by another page.
class _OtherPage extends WebClockDevice {
  @override
  String bootId() => 'other';

  @override
  String deviceId() => 'other';
}

void main() {
  setUp(() => _run('localStorage.clear()'));

  ClockRecordStore page() => ClockRecordStore(const WebClockDevice());
  Future<String?> reason(ClockRecordStore store) async => (await store.check(300000))?.reason;

  test('a page has an answer after the trusted time, another page has a lower limit', () async {
    expect(await page().check(300000), isNull);
    await page().setTrustedTime(_now);
    expect((await page().check(300000))?.state, ClockState.clean);
    expect(await reason(ClockRecordStore(_OtherPage())), 'not_verified_since_reboot');

    await page().setTrustedTime(_now + 172800000);
    expect(await reason(page()), 'clock_behind');
    expect(await reason(ClockRecordStore(_OtherPage())), 'clock_behind');

    await page().setTrustedTime(_now - 172800000);
    expect(await reason(page()), 'clock_ahead_not_proved');
  });

  test('the record stays when the user opens another page of the app', () async {
    final address = Uri.base;
    _run("document.head.insertAdjacentHTML('afterbegin', '<base id=\"app\" href=\"/app/\">')");
    addTearDown(() => _run("document.getElementById('app').remove(); history.replaceState(null, '', '$address')"));
    await page().setTrustedTime(_now);
    _run("history.replaceState(null, '', '/app/orders/5')");
    expect((await page().check(300000))?.state, ClockState.clean);
  });

  test('a browser with no storage never throws', () async {
    _run("window.storageBefore = Object.getOwnPropertyDescriptor(window, 'localStorage');"
        "Object.defineProperty(window, 'localStorage', "
        "{configurable: true, get() { throw new DOMException('off', 'SecurityError'); }})");
    addTearDown(() => _run("Object.defineProperty(window, 'localStorage', window.storageBefore)"));
    expect(await page().check(300000), isNull);
    final own = page();
    await own.setTrustedTime(_now);
    expect((await own.check(300000))?.state, ClockState.clean);
  });
}
