import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/runtime_guard.dart';
import 'package:runtime_guard/src/messages.g.dart';
import 'package:runtime_guard/src/system_checks.dart';
import 'package:runtime_guard/src/unsupported_host.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  late RuntimeGuard guard;

  setUp(() => guard = RuntimeGuard.withHost(const UnsupportedHost()));
  tearDown(() => guard.stop());

  test('only Android and iOS use the platform side', () {
    addTearDown(() => debugDefaultTargetPlatformOverride = null);
    for (final platform in TargetPlatform.values) {
      debugDefaultTargetPlatformOverride = platform;
      final isMobile = platform == TargetPlatform.android || platform == TargetPlatform.iOS;
      expect(platformHost() is UnsupportedHost, kIsWeb || !isMobile, reason: '$platform');
    }
  });

  test('a system that only looks like Android or iOS does not use the platform side', () {
    addTearDown(() => debugDefaultTargetPlatformOverride = null);
    for (final platform in [TargetPlatform.android, TargetPlatform.iOS]) {
      debugDefaultTargetPlatformOverride = platform;
      for (final system in ['tvos', 'watchos', 'tizen', 'webos', 'ohos', 'linux', 'macos', 'windows', 'web', '']) {
        expect(platformHost(system: system), isA<UnsupportedHost>(), reason: '$system as $platform');
      }
    }
    expect(platformHost(system: 'android'), isNot(isA<UnsupportedHost>()));
    expect(platformHost(system: 'ios'), isNot(isA<UnsupportedHost>()));
  });

  test('the list of signers is missing only on a platform with checks', () {
    addTearDown(() => debugDefaultTargetPlatformOverride = null);
    const android = AndroidGuardConfig();
    const ios = IosGuardConfig();
    for (final platform in [TargetPlatform.android, TargetPlatform.iOS]) {
      debugDefaultTargetPlatformOverride = platform;
      expect(isSignerListMissing(android, ios), !kIsWeb);
      for (final system in ['tvos', 'watchos', 'web']) {
        expect(isSignerListMissing(android, ios, system: system), isFalse, reason: '$system as $platform');
      }
    }
    expect(isSignerListMissing(const AndroidGuardConfig(signingCertificateHashes: ['a']), ios, system: 'android'), isFalse);
    expect(isSignerListMissing(android, const IosGuardConfig(teamIds: ['a']), system: 'ios'), isFalse);
  });

  test('a test of an app can still replace the platform channel', () async {
    final messenger = TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    const channel = 'dev.flutter.pigeon.runtime_guard.RuntimeGuardHostApi.appSigners';
    messenger.setMockMessageHandler(
      channel,
      (_) async => RuntimeGuardHostApi.pigeonChannelCodec.encodeMessage([
        ['ABCDE12345'],
      ]),
    );
    addTearDown(() => messenger.setMockMessageHandler(channel, null));

    expect(await RuntimeGuard.instance.appSigners(), ['ABCDE12345']);
  }, skip: kIsWeb);

  test('no check blocks the app, also when unknown is a threat', () async {
    final checks = {
      for (final threat in Threat.values)
        // Dart checks its own obfuscation, and a test build has none.
        if (threat != Threat.obfuscationIssues) threat: ThreatAction.close,
    };
    await guard.start(
      RuntimeGuardConfig(checks: checks, enforce: true, unknownIsThreat: Threat.values.toSet()),
    );

    expect(guard.latestResults.keys.toSet(), checks.keys.toSet());
    for (final result in guard.latestResults.values) {
      expect(result.state, CheckState.notSupported, reason: '${result.threat}');
      expect(result.reasons, [platformNotSupported]);
    }
    expect(guard.blockingThreats.value, isEmpty);
  });

  test('the other calls answer and do not throw', () async {
    await guard.setTrustedTime(DateTime.now());
    expect(await guard.updateTrustedTime(() => throw StateError('no request without a time check')), isFalse);
    expect((await guard.trustedNow()).earliest, isNull);
    await guard.resetDeviceBinding();
    expect((await guard.installSource()).signals, [platformNotSupported]);
    expect((await guard.deviceId()).signals, [platformNotSupported]);
    expect(await guard.appSigners(), isEmpty);
    expect(await guard.installedApp('com.example'), isNull);
    expect(await guard.setScreenCaptureBlocked(true), isFalse);
  });

  test('a sensitive copy answers false and does not copy the text', () async {
    final calls = <String>[];
    final messenger = TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(SystemChannels.platform, (call) async {
      calls.add(call.method);
      return null;
    });
    addTearDown(() => messenger.setMockMethodCallHandler(SystemChannels.platform, null));

    expect(await guard.copySensitive('1234'), isFalse);
    expect(calls, isEmpty);
    expect(await guard.clearSensitiveCopy(), isFalse);
  });

  test('a system with no such function limits nothing and protects no file', () async {
    expect(await guard.hardenProcess(), isFalse);
    expect(await guard.protectFile('a'), isFalse);
    expect(await guard.isSystemLocked(), isNull);
  });

  test('the tool check of the hidden values is not clean', () async {
    RuntimeGuardSecrets.debugReleaseMode = true;
    addTearDown(() => RuntimeGuardSecrets.debugReleaseMode = kReleaseMode);
    final secrets = await RuntimeGuardSecrets.load(
      toolCheck: SecretsCheck.enforce,
      bundle: _EmptyBundle(),
      guard: guard,
    );

    expect(secrets.status.tools, CheckState.notSupported);
  });
}

class _EmptyBundle extends CachingAssetBundle {
  @override
  Future<ByteData> load(String key) => throw FlutterError('missing');
}
