import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/runtime_guard.dart';
import 'package:runtime_guard/src/fake_host.dart';
import 'package:runtime_guard/src/secrets_file.dart';

import 'raw_host.dart';

class _Bundle extends CachingAssetBundle {
  _Bundle(this.files);

  final Map<String, Uint8List> files;

  @override
  Future<ByteData> load(String key) async {
    final file = files[key];
    if (file == null) throw FlutterError('Unable to load asset: "$key".');
    return ByteData.sublistView(file);
  }
}

void main() {
  late FakeHost host;
  late RuntimeGuard guard;
  final bundle = _Bundle({'secrets.env': sealSecrets(const {'MAPS_KEY': 'abc'})});
  final android = AndroidGuardConfig(signingCertificateHashes: ['aa' * 32]);
  const ios = IosGuardConfig(teamIds: ['ABCDE12345']);

  setUp(() {
    host = FakeHost()..appSignersAnswer = ['bb' * 32];
    guard = RuntimeGuard.withHost(host);
    RuntimeGuardSecrets.debugReleaseMode = true;
  });
  tearDown(() => RuntimeGuardSecrets.debugReleaseMode = false);

  Future<RuntimeGuardSecrets> load(
    SecretsCheck binding, {
    SecretsCheck toolCheck = SecretsCheck.off,
    Map<String, ReasonStrength> reasonStrengths = const {},
  }) =>
      RuntimeGuardSecrets.load(
        binding: binding,
        toolCheck: toolCheck,
        reasonStrengths: reasonStrengths,
        android: android,
        ios: ios,
        bundle: bundle,
        guard: guard,
      );

  test('with the binding off, the values open and no check runs', () async {
    final secrets = await load(SecretsCheck.off);

    expect(secrets.read('MAPS_KEY'), 'abc');
    expect(secrets.status.reasons, ['binding_off']);
    expect(host.scans, isEmpty);
  });

  test('a binding with no list of signers is an error in a debug build', () async {
    Future<RuntimeGuardSecrets> loadWithNoList(SecretsCheck binding) =>
        RuntimeGuardSecrets.load(binding: binding, bundle: bundle, guard: guard);

    await loadWithNoList(SecretsCheck.off);
    await expectLater(
      loadWithNoList(SecretsCheck.report),
      kIsWeb ? completes : throwsAssertionError,
    );
  });

  test('enforce: an other signer gets no value', () async {
    host.states[Threat.appIntegrity] = CheckState.detected;

    final secrets = await load(SecretsCheck.enforce);

    expect(secrets.status.isOpen, isFalse);
    expect(secrets.status.binding, CheckState.detected);
    expect(secrets.status.appSigners, ['bb' * 32]);
    expect(secrets.read('MAPS_KEY'), isNull);
    expect(host.lastConfig?.androidSigningCertificateHashes, ['aa' * 32]);
    expect(host.lastConfig?.iosTeamIds, ['ABCDE12345']);
  });

  test('enforce: a permitted signer gets the values', () async {
    final secrets = await load(SecretsCheck.enforce);

    expect(secrets.status.binding, CheckState.clean);
    expect(secrets.read('MAPS_KEY'), 'abc');
  });

  test('report: an other signer is shown, but the values open', () async {
    host.states[Threat.appIntegrity] = CheckState.detected;

    final secrets = await load(SecretsCheck.report);

    expect(secrets.status.binding, CheckState.detected);
    expect(secrets.read('MAPS_KEY'), 'abc');
  });

  test('enforce: an unknown result never closes the values', () async {
    host.scanError = Exception('platform');

    final secrets = await load(SecretsCheck.enforce);

    expect(secrets.status.binding, CheckState.unknown);
    expect(secrets.read('MAPS_KEY'), 'abc');
  });

  test('enforce: a weak sign is shown, but the values open', () async {
    host.states[Threat.appIntegrity] = CheckState.detected;
    host.reasons[Threat.appIntegrity] = ['app_file_in_data_folder'];

    final secrets = await load(SecretsCheck.enforce);

    expect(secrets.status.binding, CheckState.detected);
    expect(secrets.status.reasons, ['app_file_in_data_folder']);
    expect(secrets.read('MAPS_KEY'), 'abc');
  });

  test('enforce: a strong sign next to a weak one closes the values', () async {
    host.states[Threat.appIntegrity] = CheckState.detected;
    host.reasons[Threat.appIntegrity] = ['app_file_in_data_folder', 'signing_certificate'];

    final secrets = await load(SecretsCheck.enforce);

    expect(secrets.status.isOpen, isFalse);
  });

  test('enforce: reasonStrengths changes the strength of a binding reason', () async {
    host.states[Threat.appIntegrity] = CheckState.detected;

    final weak = await load(
      SecretsCheck.enforce,
      reasonStrengths: const {'test_signal': ReasonStrength.weak},
    );
    host.reasons[Threat.appIntegrity] = ['app_file_in_data_folder'];
    final strong = await load(
      SecretsCheck.enforce,
      reasonStrengths: const {'app_file_in_data_folder': ReasonStrength.strong},
    );

    expect(weak.status.isOpen, isTrue);
    expect(strong.status.isOpen, isFalse);
  });

  test('a debug build skips the binding', () async {
    RuntimeGuardSecrets.debugReleaseMode = false;
    host.states[Threat.appIntegrity] = CheckState.detected;

    final secrets = await load(SecretsCheck.enforce);

    expect(secrets.status.reasons, ['not_release']);
    expect(secrets.read('MAPS_KEY'), 'abc');
    expect(host.scans, isEmpty);
  });

  test('a missing or wrong file gives no value and never throws', () async {
    final missing = await RuntimeGuardSecrets.load(asset: 'other.env', bundle: bundle, guard: guard);
    final wrong = await RuntimeGuardSecrets.load(
      bundle: _Bundle({'secrets.env': Uint8List.fromList('MAPS_KEY=abc'.codeUnits)}),
      guard: guard,
    );

    expect(missing.status.reasons, contains('asset_missing'));
    expect(wrong.status.reasons, contains('asset_unreadable'));
    expect(wrong.read('MAPS_KEY'), isNull);
  });

  test('the tool check is off by default', () async {
    final secrets = await load(SecretsCheck.off);

    expect(secrets.status.tools, CheckState.unknown);
    expect(secrets.status.toolReasons, ['tool_check_off']);
    expect(host.scans, isEmpty);
  });

  test('tool check enforce: a strong sign of a hook tool closes the values', () async {
    host.states[Threat.hooks] = CheckState.detected;

    final secrets = await load(SecretsCheck.off, toolCheck: SecretsCheck.enforce);

    expect(secrets.status.isOpen, isFalse);
    expect(secrets.status.tools, CheckState.detected);
    expect(secrets.status.toolReasons, ['test_signal']);
    expect(secrets.read('MAPS_KEY'), isNull);
    expect(host.scans, [
      [Threat.hooks],
      [Threat.debug],
    ]);
  });

  test('tool check enforce: a weak sign does not close the values', () async {
    host.states[Threat.debug] = CheckState.detected;

    final secrets = await load(
      SecretsCheck.off,
      toolCheck: SecretsCheck.enforce,
      reasonStrengths: const {'test_signal': ReasonStrength.weak},
    );

    expect(secrets.status.tools, CheckState.detected);
    expect(secrets.read('MAPS_KEY'), 'abc');
  });

  test('tool check report: a sign is shown, but the values open', () async {
    host.states[Threat.debug] = CheckState.detected;

    final secrets = await load(SecretsCheck.off, toolCheck: SecretsCheck.report);

    expect(secrets.status.tools, CheckState.detected);
    expect(secrets.read('MAPS_KEY'), 'abc');
  });

  test('tool check enforce: an unknown result never closes the values', () async {
    host.scanError = Exception('platform');

    final secrets = await load(SecretsCheck.off, toolCheck: SecretsCheck.enforce);

    expect(secrets.status.tools, CheckState.unknown);
    expect(secrets.read('MAPS_KEY'), 'abc');
  });

  test('enforce: an answer that cannot be read is unknown and never closes the values', () async {
    for (final answer in ['text', <Object?>['text'], <Object?>[<Object?>[1]]]) {
      guard = RuntimeGuard.withHost(rawHost(answer));

      final secrets = await load(SecretsCheck.enforce, toolCheck: SecretsCheck.enforce);

      expect(secrets.status.binding, CheckState.unknown);
      expect(secrets.status.reasons, ['platform_error']);
      expect(secrets.status.appSigners, isEmpty);
      expect(secrets.status.tools, CheckState.unknown);
      expect(secrets.status.toolReasons, ['platform_error', 'platform_error']);
      expect(secrets.read('MAPS_KEY'), 'abc');
    }
  }, skip: kIsWeb);

  test('a check from an isolate with no messenger still throws', () async {
    guard = RuntimeGuard.withHost(rawHost(StateError('no messenger')));

    await expectLater(load(SecretsCheck.enforce), throwsStateError);
  }, skip: kIsWeb);

  test('a debug build skips the tool check', () async {
    RuntimeGuardSecrets.debugReleaseMode = false;
    host.states[Threat.hooks] = CheckState.detected;

    final secrets = await load(SecretsCheck.off, toolCheck: SecretsCheck.enforce);

    expect(secrets.status.toolReasons, ['not_release']);
    expect(secrets.read('MAPS_KEY'), 'abc');
    expect(host.scans, isEmpty);
  });

  test('a key that is not in the file is an error in a debug build', () async {
    final secrets = await load(SecretsCheck.off);

    expect(() => secrets.read('OTHER'), throwsAssertionError);
  });
}
