import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:runtime_guard/runtime_guard.dart';
import 'package:runtime_guard_example/example_location.dart';

/// A manual test. Give the app a location permission and a mock location
/// from outside while it runs. It prints what the check reports:
/// a scan at the start, then 30 seconds of live events only, then a scan
/// at the end. Each line has the seconds since the start.
void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('prints the location spoofing results of this device', (tester) async {
    final guard = RuntimeGuard.instance;
    final watch = Stopwatch()..start();
    void report(String source, ThreatResult result) {
      // The printed list is the location report of this device.
      // ignore: avoid_print
      print('LOCATION +${watch.elapsed.inSeconds}s $source: ${result.state.name} ${result.reasons}');
    }

    final subscription = guard.results.listen((result) => report('event', result));
    if (Platform.isIOS) _printDeveloperImageProbe();
    // Time to give the permission from outside.
    await Future<void>.delayed(const Duration(seconds: 20));
    // The app reads one location, as an app with a check-in does.
    final location = await readExampleLocation().timeout(const Duration(seconds: 20), onTimeout: () => 'no reply');
    // ignore: avoid_print
    print('LOCATION +${watch.elapsed.inSeconds}s app read: $location');
    final atStart = await guard.start(
      const RuntimeGuardConfig(
        enforce: false,
        rescanOnResume: false,
        checks: {Threat.locationSpoofing: ThreatAction.report},
      ),
    );
    report('scan at start', atStart.single);
    // No scan runs in this time: an event here comes from the live listener.
    await Future<void>.delayed(const Duration(seconds: 30));
    report('scan at end', (await guard.scan()).single);
    await guard.stop();
    await subscription.cancel();
  }, timeout: const Timeout(Duration(minutes: 3)));
}

/// Research for a later signal: computer tools that change the iPhone
/// location need the developer image. This prints if the app can see the
/// folders where that image is mounted. The package does not use it yet.
void _printDeveloperImageProbe() {
  const folders = ['/Developer', '/Developer/usr', '/Developer/Library', '/System/Developer', '/System/Developer/usr'];
  for (final folder in folders) {
    String entries;
    try {
      entries = '${Directory(folder).listSync().length} entries';
    } on FileSystemException catch (error) {
      entries = 'not readable (${error.osError?.message ?? 'no reason'})';
    }
    // ignore: avoid_print
    print('PROBE $folder: exists=${Directory(folder).existsSync()} $entries');
  }
}
