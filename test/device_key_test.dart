import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/runtime_guard.dart';
import 'package:runtime_guard/src/device_key.dart' show checkKeyName;
import 'package:runtime_guard/src/fake_host.dart';
import 'package:runtime_guard/src/system_checks.dart';
import 'package:runtime_guard/src/unsupported_host.dart';

import 'device_key_io.dart' if (dart.library.js_interop) 'device_key_web.dart' as system;

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test('a name has 1 to 64 characters of a small set', () {
    for (final name in ['a', 'session', 'user-7_A.b', 'a' * 64]) {
      expect(checkKeyName(name), name);
    }
    for (final name in ['', 'a' * 65, 'a b', 'a/b', 'a@b.example', 'é', 'a\n']) {
      expect(() => checkKeyName(name), throwsArgumentError, reason: name);
    }
  });

  test('a phone and a system with no such key give null, also with nothing to delete', () async {
    for (final host in [FakeHost(), const UnsupportedHost(calls: SystemCalls())]) {
      final guard = RuntimeGuard.withHost(host);
      expect(await guard.deviceKey('session'), isNull);
      await guard.deleteDeviceKey('session');
      await expectLater(guard.deviceKey('a b'), throwsArgumentError);
      await expectLater(guard.deleteDeviceKey('a b'), throwsArgumentError);
    }
  });

  system.main();
}
