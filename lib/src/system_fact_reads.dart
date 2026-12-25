import 'dart:async';

import 'no_such_fact.dart';
import 'slow_reads.dart';
import 'system_fact.dart';

// No Flutter import, so that tool/soak can compile the readers of the facts.

/// Reads the [wanted] facts that [reads] has, each one on its own: a read that fails or that
/// needs more than [limit] gives null, and one that throws [NoSuchFact] gives no key.
///
/// The functions run in a helper isolate, so they are static or top-level ones. The facts in
/// [inMain] need the thread of the window.
Future<Map<SystemFact, Object?>> readFacts(
  Set<SystemFact> wanted,
  Map<SystemFact, Object? Function()> reads, {
  Set<SystemFact> inMain = const {},
  Duration limit = const Duration(seconds: 15),
}) async {
  const none = NoSuchFact();
  Future<Object?> valueOf(SystemFact fact, Object? Function() read) async {
    try {
      return inMain.contains(fact) ? read() : await SlowReads.shared.run(read, read, limit: limit);
    } on NoSuchFact {
      return none;
    } on Object {
      return null;
    }
  }

  // The queue runs them one at a time.
  final values = await Future.wait([
    for (final fact in wanted)
      if (reads[fact] case final read?) valueOf(fact, read).then((value) => MapEntry(fact, value)),
  ]);
  return Map.fromEntries(values.where((entry) => entry.value != none));
}
