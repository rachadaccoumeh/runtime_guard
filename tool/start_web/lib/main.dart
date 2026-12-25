import 'dart:async';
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
/// - `key`: does nothing but open the device key of this name, sign with it, and try to
///   export it. `delete` then deletes it.
/// - `race`: opens as many keys as this number, each at the same time as a second page with
///   the same address.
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
    if (query.containsKey('key') || query.containsKey('race')) {
      return _send({'event': 'result', 'isWasm': kIsWasm, ...await _keys(guard, query)});
    }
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

Future<Map<String, Object?>> _keys(RuntimeGuard guard, Map<String, String> query) async {
  if (query['race'] case final count?) {
    final keys = <DeviceKey>[];
    for (var i = 0; i < int.parse(count); i++) {
      await _otherPage(i);
      keys.add((await guard.deviceKey('race$i'))!);
    }
    return {
      'x': [for (final key in keys) key.publicJwk['x']],
      'made': [for (final key in keys) key.isNew],
    };
  }
  final key = await guard.deviceKey(query['key']!);
  if (key == null) return {'key': null, 'isSecure': _isSecure};
  final signature = await key.sign(utf8.encode('bytes of start_web'));
  final exported = (await _exportKey(query['key']!).toDart).toDart;
  if (query.containsKey('delete')) await key.delete();
  return {'key': key.publicJwk, 'isNew': key.isNew, 'signature': base64Encode(signature), 'export': exported};
}

/// Completes in both pages at almost the same time, one time for each [round].
Future<void> _otherPage(int round) {
  final channel = _Channel('start_web $round');
  final here = Completer<void>();
  channel.onmessage = (() {
    if (here.isCompleted) return;
    channel.postMessage('here');
    here.complete();
  }).toJS;
  channel.postMessage('here');
  return here.future;
}

@JS('isSecureContext')
external bool get _isSecure;

/// Gives the name of the error. It is in `drive.dart`.
@JS('exportKey')
external JSPromise<JSString> _exportKey(String name);

@JS('BroadcastChannel')
extension type _Channel._(JSObject _) implements JSObject {
  external _Channel(String name);
  external set onmessage(JSFunction callback);
  external void postMessage(String text);
}

/// It also arrives when the page goes away, and from a frame with a sandbox.
void _send(Map<String, Object?> message) =>
    _sendBeacon('/start_web', jsonEncode({'case': Uri.base.queryParameters['case'], ...message}));

@JS('navigator.sendBeacon')
external bool _sendBeacon(String address, String text);
