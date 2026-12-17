import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:runtime_guard/runtime_guard.dart';

/// The SHA-256 hash of the certificate that signs this test build:
/// `--dart-define=CERT_SHA256=<64 hex characters>`.
const _certificateHash = String.fromEnvironment('CERT_SHA256');

Future<ThreatResult> _integrity(List<String> hashes) async {
  final guard = RuntimeGuard.instance;
  final results = await guard.start(
    RuntimeGuardConfig(
      enforce: false,
      checks: const {Threat.appIntegrity: ThreatAction.report},
      android: AndroidGuardConfig(signingCertificateHashes: hashes),
    ),
  );
  await guard.stop();
  // ignore: avoid_print
  print('INTEGRITY ${results.single.state.name} ${results.single.reasons}');
  return results.single;
}

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('the real certificate is accepted by the 2 reads', (tester) async {
    expect(_certificateHash, isNotEmpty, reason: 'give CERT_SHA256');

    expect((await _integrity([_certificateHash])).state, CheckState.clean);
  });

  testWidgets('a normal install gives no sign for the path of the app file', (tester) async {
    // With no expected values, only the path sign can make a result.
    final result = await _integrity([]);

    expect(result.state, CheckState.unknown);
    expect(result.reasons, ['not_configured']);
  });

  testWidgets('a different certificate is reported by the 2 reads', (tester) async {
    final result = await _integrity(['00' * 32]);

    expect(result.state, CheckState.detected);
    expect(result.reasons, ['signing_certificate', 'app_file_certificate']);
  });
}
