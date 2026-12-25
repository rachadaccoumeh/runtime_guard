import 'dart:convert';
import 'dart:ui';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/testing.dart';

import 'guide_samples.dart';

/// A store of the system and a marker, as `doc/desktop-and-web.md` describes them.
class _Computer {
  String? saved;
  bool marker = false;
  final List<String> writes = [];

  /// The failures of real stores: each one is null for a store that works.
  Object? readError;
  Object? writeError;
  Object? markerError;
  bool losesValues = false;

  Future<String> open() => openDataKey(
        readKey: () async {
          if (readError case final error?) throw error;
          return saved;
        },
        writeKey: (key) async {
          writes.add(key);
          if (writeError case final error?) throw error;
          if (!losesValues) saved = key;
        },
        hasMarker: () async {
          if (markerError case final error?) throw error;
          return marker;
        },
        setMarker: () async => marker = true,
      );
}

void main() {
  group('the storage rule', () {
    test('the first start makes one key of 32 bytes in base64, and each later start gives the same', () async {
      final computer = _Computer();
      final key = await computer.open();
      expect(base64Decode(key), hasLength(32));
      expect(computer.marker, isTrue);
      expect(await computer.open(), key);
      expect(computer.writes, [key]);
      expect(await _Computer().open(), isNot(key));
    });

    for (final empty in [null, '']) {
      test('a store that throws and then gives ${empty == null ? 'nothing' : 'an empty text'} gets no new key', () async {
        final computer = _Computer();
        final key = await computer.open();

        // The first start after the fault, as a locked keyring.
        computer.readError = StateError('KeyringLocked');
        await expectLater(computer.open(), throwsStateError);
        // The next one: the store deleted its file, or reads it as empty.
        computer
          ..readError = null
          ..saved = empty;
        await expectLater(computer.open(), throwsA(isA<MissingKeyException>()));
        expect(computer.writes, [key]);

        // The store works again.
        computer.saved = key;
        expect(await computer.open(), key);
      });
    }

    test('a store that throws at the first start gets no key', () async {
      final computer = _Computer()..readError = StateError('no service');
      await expectLater(computer.open(), throwsStateError);
      expect(computer.writes, isEmpty);
      expect(computer.marker, isFalse);
    });

    test('a marker that cannot be read stops the app too', () async {
      final computer = _Computer()..markerError = StateError('not readable');
      await expectLater(computer.open(), throwsStateError);
      expect(computer.writes, isEmpty);
    });

    test('a store that loses the value at once gives no key and no marker', () async {
      final computer = _Computer()..losesValues = true;
      await expectLater(computer.open(), throwsA(isA<MissingKeyException>()));
      expect(computer.marker, isFalse);

      final failing = _Computer()..writeError = StateError('full');
      await expectLater(failing.open(), throwsStateError);
      expect(failing.marker, isFalse);
    });

    test('an app that stopped before the marker, or an old version with no marker, keeps its key', () async {
      final computer = _Computer()..saved = 'old key';
      expect(await computer.open(), 'old key');
      expect(computer.marker, isTrue);
      expect(computer.writes, isEmpty);
    });
  });

  testWidgets('the copied secret is gone before the app closes', (tester) async {
    final guard = FakeRuntimeGuard();
    final listener = clearCopyAtExit(guard);
    addTearDown(listener.dispose);
    await guard.copySensitive('secret');

    final answer = await tester.binding.handleRequestAppExit();

    expect(answer, AppExitResponse.exit);
    expect(await guard.clearSensitiveCopy(), isFalse, reason: 'nothing is left');
  });

  testWidgets('each return to the app asks the server, and only a clear no signs out', (tester) async {
    final answers = <Future<bool> Function()>[
      () async => true,
      () async => throw StateError('no network'),
      () async => false,
    ];
    var signOuts = 0;
    var questions = 0;
    final listener = checkSessionAtReturn(hasSession: () => answers[questions++](), signOut: () => signOuts++);
    addTearDown(listener.dispose);

    for (final expected in [0, 0, 1]) {
      // A browser that keeps the page: the page goes away, then the back button shows it.
      for (final state in ['hidden', 'resumed']) {
        await tester.binding.defaultBinaryMessenger.handlePlatformMessage(
            'flutter/lifecycle', const StringCodec().encodeMessage('AppLifecycleState.$state'), (_) {});
      }
      await tester.pump();
      expect(signOuts, expected);
    }
    expect(questions, 3);
  });
}
