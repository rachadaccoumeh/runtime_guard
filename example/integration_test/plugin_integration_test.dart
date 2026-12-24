import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:runtime_guard/runtime_guard.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('each selected check returns one result from the platform', (tester) async {
    final guard = RuntimeGuard.instance;
    final results = await guard.start(
      RuntimeGuardConfig(
        enforce: false,
        checks: {for (final threat in Threat.values) threat: ThreatAction.report},
      ),
    );
    await guard.stop();
    for (final result in results) {
      // The printed list is the device report of this run.
      // ignore: avoid_print
      print('RESULT ${result.threat.name}: ${result.state.name} ${result.reasons}');
    }

    // Screenshot, recording and call come from live listeners, not a scan.
    const liveOnly = {Threat.screenshot, Threat.screenRecording, Threat.ongoingCall};
    expect(
      results.map((result) => result.threat).toSet(),
      Threat.values.toSet().difference(liveOnly),
    );
  });

  testWidgets('the platform answers the install source call with no started guard', (tester) async {
    final source = await RuntimeGuard.instance.installSource();
    // ignore: avoid_print
    print('INSTALL_SOURCE ${source.kind.name}: ${source.installer} ${source.signals}');

    expect(source.signals, isNot(contains('platform_error')));
    expect(source.signals, isNot(contains('native_side_missing')));
  });

  testWidgets('the platform gives the same device id on each call', (tester) async {
    final guard = RuntimeGuard.instance;
    final first = await guard.deviceId();
    final second = await guard.deviceId(existingId: 'an-id-of-the-app');
    // ignore: avoid_print
    print('DEVICE_ID ${first.kind.name}: ${first.value} ${first.signals}');

    expect(first.kind, isNot(DeviceIdKind.unknown));
    expect(first.value, isNotEmpty);
    expect(second.value, first.value);
    expect(second.isNew, isFalse);
    expect(second.signals, contains('existing_id_differs'));
  });

  testWidgets('app data without the device key is a threat until a reset', (tester) async {
    final guard = RuntimeGuard.instance;
    await guard.start(
      const RuntimeGuardConfig(
        enforce: false,
        checks: {Threat.deviceBinding: ThreatAction.report},
      ),
    );
    // The state after a restore on a different device: the marker file
    // is present and the device key is absent.
    await guard.resetDeviceBinding();
    final marker = _deviceMarkerFile();
    await marker.create(recursive: true);
    await marker.writeAsString('value-from-a-different-device');
    final moved = await guard.scan();
    await guard.resetDeviceBinding();
    final accepted = await guard.scan();
    await guard.stop();
    // ignore: avoid_print
    print('BINDING moved data: ${moved.single.state.name} ${moved.single.reasons}');
    // ignore: avoid_print
    print('BINDING after reset: ${accepted.single.state.name} ${accepted.single.reasons}');

    expect(moved.single.state, CheckState.detected);
    expect(moved.single.reasons, ['device_key_missing']);
    expect(accepted.single.state, CheckState.clean);
  });

  testWidgets('a blocked app that is installed is reported', (tester) async {
    final guard = RuntimeGuard.instance;
    // The system settings app is on each Android device.
    const settingsApp = 'com.android.settings';
    final results = await guard.start(
      const RuntimeGuardConfig(
        enforce: false,
        checks: {Threat.malware: ThreatAction.report},
        android: AndroidGuardConfig(blockedPackageNames: [settingsApp]),
      ),
    );
    await guard.stop();
    // ignore: avoid_print
    print('BLOCKED APP: ${results.single.state.name} ${results.single.reasons}');

    expect(results.single.state, CheckState.detected);
    expect(results.single.reasons, ['blocked_app:$settingsApp']);
  }, skip: !Platform.isAndroid);
}

/// The marker file that the device binding check of each platform writes.
File _deviceMarkerFile() {
  final appData = Directory.systemTemp.parent.path;
  return File(
    Platform.isIOS
        ? '$appData/Library/Application Support/runtime_guard/device_marker'
        : '$appData/no_backup/runtime_guard_device_key.marker',
  );
}
