import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:runtime_guard/runtime_guard.dart';

/// Set to true when the device has a private DNS server with a fixed name:
/// `adb shell settings put global private_dns_specifier dns.google` and
/// `adb shell settings put global private_dns_mode hostname`.
const _hasPrivateDns = bool.fromEnvironment('HAS_PRIVATE_DNS');

/// An app that the manifest of the package makes visible, for example
/// `io.appium.settings`. Empty when the device has none.
const _installedApp = String.fromEnvironment('INSTALLED_APP');

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('a fixed private DNS server is a weak proxy reason', (tester) async {
    final result = await _check(Threat.proxy);

    expect(result.reasons.contains('private_dns_server'), _hasPrivateDns);
  }, skip: !Platform.isAndroid);

  testWidgets('a watched app is reported and is not a threat', (tester) async {
    final result = await _check(
      Threat.malware,
      android: const AndroidGuardConfig(watchedPackageNames: [_installedApp]),
    );

    expect(result.reasons, ['watched_app:$_installedApp']);
    expect(result.isThreat, isFalse);
  }, skip: !Platform.isAndroid || _installedApp.isEmpty);
}

Future<ThreatResult> _check(Threat threat, {AndroidGuardConfig android = const AndroidGuardConfig()}) async {
  final guard = RuntimeGuard.instance;
  final results = await guard.start(
    RuntimeGuardConfig(enforce: false, checks: {threat: ThreatAction.report}, android: android),
  );
  await guard.stop();
  final result = results.single;
  // ignore: avoid_print
  print('RESULT ${threat.name}: ${result.state.name} ${result.reasons} threat=${result.isThreat}');
  return result;
}
