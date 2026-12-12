import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/runtime_guard.dart';
import 'package:runtime_guard/src/secrets_file.dart';

import 'fake_host.dart';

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

  Future<RuntimeGuardSecrets> load(SecretsBinding binding) => RuntimeGuardSecrets.load(
        binding: binding,
        android: android,
        ios: ios,
        bundle: bundle,
        guard: guard,
      );

  test('with the binding off, the values open and no check runs', () async {
    final secrets = await load(SecretsBinding.off);

    expect(secrets.read('MAPS_KEY'), 'abc');
    expect(secrets.status.reasons, ['binding_off']);
    expect(host.scans, isEmpty);
  });

  test('enforce: an other signer gets no value', () async {
    host.states[Threat.appIntegrity] = CheckState.detected;

    final secrets = await load(SecretsBinding.enforce);

    expect(secrets.status.isOpen, isFalse);
    expect(secrets.status.binding, CheckState.detected);
    expect(secrets.status.appSigners, ['bb' * 32]);
    expect(secrets.read('MAPS_KEY'), isNull);
    expect(host.lastConfig?.androidSigningCertificateHashes, ['aa' * 32]);
    expect(host.lastConfig?.iosTeamIds, ['ABCDE12345']);
  });

  test('enforce: a permitted signer gets the values', () async {
    final secrets = await load(SecretsBinding.enforce);

    expect(secrets.status.binding, CheckState.clean);
    expect(secrets.read('MAPS_KEY'), 'abc');
  });

  test('report: an other signer is shown, but the values open', () async {
    host.states[Threat.appIntegrity] = CheckState.detected;

    final secrets = await load(SecretsBinding.report);

    expect(secrets.status.binding, CheckState.detected);
    expect(secrets.read('MAPS_KEY'), 'abc');
  });

  test('enforce: an unknown result never closes the values', () async {
    host.scanError = Exception('platform');

    final secrets = await load(SecretsBinding.enforce);

    expect(secrets.status.binding, CheckState.unknown);
    expect(secrets.read('MAPS_KEY'), 'abc');
  });

  test('a debug build skips the binding', () async {
    RuntimeGuardSecrets.debugReleaseMode = false;
    host.states[Threat.appIntegrity] = CheckState.detected;

    final secrets = await load(SecretsBinding.enforce);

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

  test('a key that is not in the file is an error in a debug build', () async {
    final secrets = await load(SecretsBinding.off);

    expect(() => secrets.read('OTHER'), throwsAssertionError);
  });
}
