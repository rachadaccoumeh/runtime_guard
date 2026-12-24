import 'dart:math';

import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/src/clock_record_store.dart';
import 'package:runtime_guard/src/clock_rule.dart';

const _inputs = 200000;
const _t = 1800000000000;
const _tolerance = 300000;

/// Values at the ends of the permitted range, and texts that a parser can read wrongly.
const _parts = [
  '', ' ', '-', '-1', '-0', '0', '1', 'END', 'true', 'null', 'NaN', '1e9', '0x10', '+5', '１', '\u0000', '\ufffd', '😀', //
  '8640000000000000', '-8640000000000000', '8640000000000001', '9223372036854775807', '9223372036854775808',
];

final String _seedText = ClockRecordStore.encode(
  ClockRecord(
    trusted: _t,
    error: 60000,
    trustedTick: 36000000,
    lastTick: 36000000,
    isExact: true,
    boot: 'a' * 64,
    device: 'b' * 64,
    salt: 'c' * 32,
    counter: 1000,
    counterFloor: _t - 60000,
  ),
);

/// Changes one to four places of the record of a user.
String _changed(Random random) {
  var text = _seedText;
  for (var i = random.nextInt(4); i >= 0; i--) {
    final at = random.nextInt(text.length + 1);
    final end = min(text.length, at + random.nextInt(4));
    final words = text.split(' ');
    text = switch (random.nextInt(7)) {
      0 => text.substring(0, at),
      1 => text.replaceRange(at, end, ''),
      2 => text.replaceRange(at, end, String.fromCharCode(random.nextInt(256))),
      3 => text.replaceRange(at, at, _parts[random.nextInt(_parts.length)]),
      4 => text + text.substring(at),
      5 => text.replaceRange(at, at, '9' * random.nextInt(400)),
      _ => (words..[random.nextInt(words.length)] = _parts[random.nextInt(_parts.length)]).join(' '),
    };
  }
  return text;
}

void main() {
  // The second seed finds new inputs with each run. Its name is in the log.
  for (final seed in [20261224, Random().nextInt(1 << 31)]) {
    test('$_inputs changed records with the seed $seed give no error and need less than 1 second each', () {
      final random = Random(seed);
      final watch = Stopwatch()..start();
      var records = 0;
      for (var i = 0; i < _inputs; i++) {
        final text = _changed(random);
        watch.reset();
        try {
          final record = ClockRecordStore.decode(text);
          if (record != null) {
            records++;
            _use(record, random);
          }
        } on Object catch (error) {
          fail('$error for "$text"');
        }
        if (watch.elapsedMilliseconds >= 1000) fail('${watch.elapsed} for "$text"');
      }
      // With only broken texts, the rule did not run.
      expect(records, greaterThan(_inputs ~/ 20));
    });
  }
}

/// What a check does with the record of the file.
void _use(ClockRecord record, Random random) {
  final text = ClockRecordStore.encode(record);
  if (ClockRecordStore.encode(ClockRecordStore.decode(text)!) != text) throw StateError('the record changed');
  final now = ClockReading(
    tick: random.nextInt(1 << 31),
    wall: _t,
    boot: random.nextBool() ? record.boot : '',
    device: random.nextBool() ? record.device : 'other',
    isSameProcess: false,
    counter: random.nextBool() ? random.nextInt(1 << 31) : null,
  );
  final next = assessClock(record, now, _tolerance).record!;
  rangeOf(next, now);
  ClockRecordStore.encode(next);
}
