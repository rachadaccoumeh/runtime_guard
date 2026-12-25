import 'dart:typed_data';

import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/runtime_guard.dart';
import 'package:runtime_guard/testing.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  late FakeRuntimeGuard guard;

  setUp(() => guard = FakeRuntimeGuard());
  tearDown(() => guard.stop());

  Future<ThreatResult> firstResult(Threat threat, {Set<Threat> unknownIsThreat = const {}}) async {
    final results = await guard.start(RuntimeGuardConfig(
      checks: {threat: ThreatAction.close},
      enforce: true,
      unknownIsThreat: unknownIsThreat,
    ));
    return results.single;
  }

  test('a check is clean until the test sets a result', () async {
    expect((await firstResult(Threat.hooks)).state, CheckState.clean);
    expect(guard.closeCalls, 0);
  });

  test('a detected result is a threat, and its action runs', () async {
    guard.setResult(Threat.hooks, CheckState.detected);

    expect((await firstResult(Threat.hooks)).isThreat, isTrue);
    expect(guard.closeCalls, 1);
  });

  test('a weak reason is not a threat', () async {
    guard.setResult(Threat.privilegedAccess, CheckState.detected, reasons: ['url_scheme:sileo']);

    final result = await firstResult(Threat.privilegedAccess);

    expect(result.reasons, ['url_scheme:sileo']);
    expect(result.isThreat, isFalse);
  });

  test('an unknown result has its reasons and follows the configuration', () async {
    guard.setResult(Threat.hooks, CheckState.unknown, reasons: ['scan_timeout']);

    expect((await firstResult(Threat.hooks)).isThreat, isFalse);
    final strict = await firstResult(Threat.hooks, unknownIsThreat: {Threat.hooks});

    expect(strict.reasons, ['scan_timeout']);
    expect(strict.isThreat, isTrue);
  });

  test('a clean result has the reasons that the test sets', () async {
    guard.setResult(Threat.unofficialStore, CheckState.clean, reasons: ['testflight']);

    expect((await firstResult(Threat.unofficialStore)).reasons, ['testflight']);
  });

  test('a live result goes to the app at once', () async {
    expect(guard.sendLiveResult(Threat.screenshot, CheckState.detected), isNull);
    await guard.start(const RuntimeGuardConfig(
      checks: {Threat.screenshot: ThreatAction.report},
      enforce: true,
    ));
    final next = guard.results.first;

    guard.sendLiveResult(Threat.screenshot, CheckState.detected, reasons: ['screenshot_taken']);

    expect((await next).reasons, ['screenshot_taken']);
  });

  test('a server report has the results that the test sets', () async {
    await expectLater(guard.serverReport('0123456789abcdef'), throwsStateError);
    guard.setResult(Threat.hooks, CheckState.unknown, reasons: ['scan_timeout']);
    await firstResult(Threat.hooks);

    expect(
      await guard.serverReport('0123456789abcdef'),
      contains('{"threat":"hooks","state":"unknown","isThreat":false,"reasons":["scan_timeout"]}'),
    );
  });

  test('a sensitive copy can be removed one time', () async {
    expect(await guard.clearSensitiveCopy(), isFalse);
    expect(await guard.copySensitive('1234'), isTrue);
    expect(await guard.clearSensitiveCopy(), isTrue);
    expect(await guard.clearSensitiveCopy(), isFalse);
  });

  test('the protection calls can answer as a system with no protection', () async {
    expect(await guard.setScreenCaptureBlocked(true), isTrue);
    expect(await guard.hardenProcess(), isTrue);
    expect(await guard.protectFile('/missing'), isTrue);
    expect(await guard.setPrintHidden(true), isTrue);
    guard.appliesProtections = false;
    expect(await guard.hardenProcess(), isFalse);
    expect(await guard.protectFile('/missing'), isFalse);
    expect(await guard.setPrintHidden(true), isFalse);
    expect(await guard.setScreenCaptureBlocked(true), isFalse);
    expect(await guard.copySensitive('1234'), isFalse);
    expect(await guard.clearSensitiveCopy(), isFalse);
  });

  test('the facts are the ones that the test sets', () async {
    expect(await guard.systemFacts({SystemFact.timeZone}), isEmpty);
    guard.facts = {SystemFact.timeZone: 'Asia/Beirut', SystemFact.passkeyDevice: null};
    expect(await guard.systemFacts({SystemFact.passkeyDevice, SystemFact.secureContext}), {SystemFact.passkeyDevice: null});
  });

  test('a device key is there only when the test wants it', () async {
    expect(await guard.deviceKey('session'), isNull);
    await expectLater(guard.deviceKey('a b'), throwsArgumentError);
    guard.hasDeviceKeys = true;

    final key = (await guard.deviceKey('session'))!;

    expect(key.isNew, isTrue);
    expect(key.publicJwk.keys, ['kty', 'crv', 'x', 'y']);
    expect(await key.sign(Uint8List(3)), hasLength(64));
    expect((await guard.deviceKey('session'))!.isNew, isFalse);
    await key.delete();
    expect((await guard.deviceKey('session'))!.isNew, isTrue);
  });

  test('the trusted time follows what the test sets', () async {
    expect(await guard.updateTrustedTime(() async => DateTime.now()), isTrue);
    expect((await guard.trustedNow()).earliest, isNull);

    guard.acceptsTrustedTime = false;
    guard.trustedRange = TrustedTimeRange(earliest: DateTime.utc(2027));

    expect(await guard.updateTrustedTime(() async => DateTime.now()), isFalse);
    await expectLater(guard.updateTrustedTime(() async => throw StateError('offline')), throwsStateError);
    expect((await guard.trustedNow()).earliest, DateTime.utc(2027));
    expect((await guard.trustedNow()).isProved, isFalse);
  });

  testWidgets('works in a widget test, also with setUp and tearDown', (tester) async {
    guard.setResult(Threat.systemVPN, CheckState.detected);
    await guard.start(const RuntimeGuardConfig(
      checks: {Threat.systemVPN: ThreatAction.blockScreen},
      enforce: true,
    ));
    await tester.pumpWidget(Directionality(
      textDirection: TextDirection.ltr,
      child: RuntimeGuardScope(guard: guard, child: const Text('app content')),
    ));

    expect(find.byType(RuntimeGuardBlockScreen), findsOneWidget);

    guard.setResult(Threat.systemVPN, CheckState.clean);
    await guard.scan();
    await tester.pump();

    expect(find.text('app content'), findsOneWidget);
  });
}
