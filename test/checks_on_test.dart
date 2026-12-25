import 'package:flutter/foundation.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/runtime_guard.dart';
import 'package:runtime_guard/src/reason_table.dart';
import 'package:runtime_guard/testing.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  late List<String?> messages;
  setUp(() {
    messages = [];
    final original = debugPrint;
    debugPrint = (message, {wrapWidth}) => messages.add(message);
    addTearDown(() => debugPrint = original);
  });

  test('each system has its own checks', () {
    expect(checksOn('android'), containsAll([Threat.hooks, Threat.adbEnabled, Threat.obfuscationIssues]));
    expect(checksOn('android'), isNot(contains(Threat.appReinstalled)));
    expect(checksOn('ios'), containsAll([Threat.hooks, Threat.appReinstalled, Threat.obfuscationIssues]));
    expect(checksOn('ios'), isNot(contains(Threat.adbEnabled)));
    for (final desktop in ['windows', 'macos', 'linux']) {
      expect(checksOn(desktop), containsAll([Threat.obfuscationIssues, Threat.timeSpoofing]));
    }
    expect(checksOn('web'), {
      Threat.timeSpoofing, Threat.appIntegrity, Threat.automation, Threat.debug, Threat.obfuscationIssues, //
    });
    expect(checksOn('tvos'), {Threat.obfuscationIssues});
  });

  test('the debug line names the selected checks of this system and the other ones', () {
    debugPrintChecks([Threat.adbEnabled, Threat.timeSpoofing, Threat.obfuscationIssues], 'windows');
    debugPrintChecks([Threat.adbEnabled], 'web');
    debugPrintChecks([Threat.adbEnabled], 'android');
    debugPrintChecks([Threat.timeSpoofing, Threat.debug, Threat.hooks], 'linux', turnedOn: {Threat.hooks});
    debugPrintChecks([Threat.hooks], 'macos', turnedOn: {Threat.hooks, Threat.debug});

    expect(messages, [
      startsWith('runtime_guard: your checks on windows: timeSpoofing, obfuscationIssues. Not available here: adbEnabled. '),
      startsWith('runtime_guard: your checks on web: none. Not available here: adbEnabled. '),
      startsWith('runtime_guard: your checks on android: adbEnabled. What '),
      startsWith('runtime_guard: your checks on linux: timeSpoofing, hooks. '
          'Not turned on in the `checks` of the configuration for linux: debug. What '),
      startsWith('runtime_guard: your checks on macos: hooks. '
          'Only in the configuration for macos and not in `RuntimeGuardConfig.checks`, so not checked: debug. What '),
    ]);
  });

  test('the guard of the app prints one line for each start, and a guard of a test prints none', () async {
    const config = RuntimeGuardConfig(checks: {Threat.timeSpoofing: ThreatAction.report}, enforce: false);
    final fake = FakeRuntimeGuard();
    await fake.start(config);
    await fake.stop();
    expect(messages, isEmpty);

    await RuntimeGuard.instance.start(config);
    await RuntimeGuard.instance.scan();
    await RuntimeGuard.instance.stop();
    expect(messages, [startsWith('runtime_guard: your checks on ${kIsWeb ? 'web' : 'android'}: timeSpoofing. ')]);
  });
}
