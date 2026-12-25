import 'dart:convert';
import 'dart:js_interop';

import 'package:flutter/foundation.dart';
import 'package:flutter/widgets.dart';
import 'package:runtime_guard/runtime_guard.dart';

/// Starts the package in a real browser and sends one JSON text to the server of
/// `drive.dart`, which compares it. The address selects the case:
///
/// - with no `origins`: the strictest configuration for phones, and none for web.
/// - `origins`, `frames`: the lists of `WebGuardConfig`, with `,` between two values.
/// - `raise`: one reason key that is strong. Then `close` is the `closeAddress`.
/// - `facts`: the names of the facts to read.
/// - `print`: hides the app on a printed page.
Future<void> main() async {
  final query = Uri.base.queryParameters;
  List<String>? list(String name) => query[name]?.split(',').where((value) => value.isNotEmpty).toList();

  runApp(
    const RuntimeGuardScope(
      child: Center(child: Text('start_web', textDirection: TextDirection.ltr)),
    ),
  );
  try {
    final guard = RuntimeGuard.instance;
    final all = Threat.values.toSet();
    final origins = list('origins');
    await guard.start(
      RuntimeGuardConfig(
        checks: {for (final threat in all) threat: ThreatAction.close},
        enforce: true,
        unknownIsThreat: all,
        strictThreats: all,
        reasonStrengths: {for (final key in list('raise') ?? const <String>[]) key: ReasonStrength.strong},
        web: origins == null
            ? null
            : WebGuardConfig(
                checks: all,
                allowedOrigins: origins,
                allowedFrameOrigins: list('frames'),
                closeAddress: query['close'],
              ),
        beforeClose: (_) async => _send({'event': 'beforeClose'}),
      ),
    );
    final facts = await guard.systemFacts({for (final name in list('facts') ?? const <String>[]) SystemFact.values.byName(name)});
    _send({
      'event': 'result',
      'isWasm': kIsWasm,
      'results': {
        for (final result in guard.latestResults.values)
          result.threat.name: [result.state.name, ...result.reasons],
      },
      'blocking': [for (final result in guard.blockingThreats.value) result.threat.name],
      'facts': {for (final MapEntry(:key, :value) in facts.entries) key.name: value},
      if (query.containsKey('print')) 'print': await guard.setPrintHidden(true),
    });
  } on Object catch (error) {
    _send({'event': 'result', 'error': '$error'});
  }
}

/// It also arrives when the page goes away, and from a frame with a sandbox.
void _send(Map<String, Object?> message) =>
    _sendBeacon('/start_web', jsonEncode({'case': Uri.base.queryParameters['case'], ...message}));

@JS('navigator.sendBeacon')
external bool _sendBeacon(String address, String text);
