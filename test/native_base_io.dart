import 'dart:async';
import 'dart:ffi';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/src/macos_native.dart';
import 'package:runtime_guard/src/slow_reads.dart';
import 'package:runtime_guard/src/system_call.dart';
import 'package:runtime_guard/src/windows_native.dart';

const _limit = Duration(seconds: 20);

void main() {
  group('Windows', () {
    test('a system library opens from the system folder, and a missing name is an ArgumentError', () {
      expect(openSystemLibrary('crypt32.dll').providesSymbol('CryptProtectData'), isTrue);
      expect(() => openSystemLibrary('runtime_guard_missing.dll'), throwsArgumentError);
    });

    test('the text for a call ends with a zero', () {
      withMemory((memory) => expect(memory.wide('aé').asTypedList(3), [0x61, 0xe9, 0]));
    });
  }, skip: !Platform.isWindows);

  group('macOS', () {
    test('a value is read only when its type is correct', () {
      withMacMemory((memory) {
        final text = memory.text('Grüße 😀');
        final number = memory.own(_number(nullptr, 4, (memory<Int64>(8)..value = -5).cast()));
        final keys = memory<Pointer<Void>>(16)
          ..[0] = memory.text('text')
          ..[1] = memory.text('number');
        final values = memory<Pointer<Void>>(16)
          ..[0] = text
          ..[1] = number;
        final dictionary = memory.own(_dictionary(nullptr, keys, values, 2, _keyCalls, _valueCalls));

        expect(macText(macValue(dictionary, 'text')), 'Grüße 😀');
        expect(macNumber(macValue(dictionary, 'number')), -5);
        expect(macBool(_true.value), isTrue);
        expect(macCount(memory.own(_array(nullptr, values, 2, _arrayCalls))), 2);

        // A null pointer or a wrong type in a call of CoreFoundation ends the app.
        for (final wrong in [nullptr, number, macValue(dictionary, 'missing')]) {
          expect(macText(wrong), isNull);
          expect(macBool(wrong), isNull);
          expect(macCount(wrong), isNull);
          expect(macValue(wrong, 'text'), nullptr);
        }
        expect(macNumber(text), isNull);
        expect(macNumber(nullptr), isNull);

        addTearDown(() => failingSystemCall = null);
        failingSystemCall = 'CFDictionaryGetValue';
        expect(macValue(dictionary, 'text'), nullptr);
        failingSystemCall = 'CFNumberGetValue';
        expect(macNumber(number), isNull);
      });
    });

    test('a text with a zero inside is not read as a shorter text', () {
      withMacMemory((memory) {
        final units = memory<Uint16>(6)
          ..[0] = 0x61
          ..[2] = 0x62;
        expect(macText(memory.own(_characters(nullptr, units, 3))), isNull);
      });
    });

    test('the memory goes away after an error too', () {
      late MacMemory used;
      expect(
        () => withMacMemory((memory) {
          used = memory..text('a');
          throw StateError('planted');
        }),
        throwsStateError,
      );
      expect(used.isEmpty, isTrue);
    });

    test('a framework opens by its full path, and a missing one is an ArgumentError', () {
      expect(openFramework('Security').providesSymbol('SecCodeCopySelf'), isTrue);
      expect(() => openFramework('RuntimeGuardMissing'), throwsArgumentError);
    });

    test('Objective-C gives a class and a selector, and a missing class is null', () {
      withAutoreleasePool(() {
        expect(macClass('NSObject'), isNot(nullptr));
        expect(macClass('RuntimeGuardMissing'), nullptr);
        expect(macSelector('description'), macSelector('description'));
      });
      expect(isMacMainThread(), isA<bool>());
    });
  }, skip: !Platform.isMacOS);

  group('slow reads', () {
    late SlowReads reads;
    late Directory folder;

    setUp(() {
      reads = SlowReads();
      folder = Directory.systemTemp.createTempSync('runtime_guard_slow_reads');
    });
    tearDown(() => folder.deleteSync(recursive: true));

    test('a read that is too slow ends the wait and is not started again', () async {
      final read = _slowRead(folder.path, 'slow', 300);
      await expectLater(
        reads.run('slow', read, limit: const Duration(milliseconds: 50)),
        throwsA(isA<TimeoutException>()),
      );
      // The next scan waits for the read that still runs.
      final started = await reads.run('slow', read, limit: _limit);
      expect(folder.listSync(), hasLength(1));

      expect(await reads.run('slow', read, limit: _limit), greaterThan(started), reason: 'a new read after the end');
      expect(folder.listSync(), hasLength(2));
    });

    test('one read runs at a time', () async {
      final ends = <String>[];
      await Future.wait([
        reads.run('a', _slowRead(folder.path, 'a', 300), limit: _limit).then((_) => ends.add('a')),
        reads.run('b', _slowRead(folder.path, 'b', 0), limit: _limit).then((_) => ends.add('b')),
        reads.run('c', _slowRead(folder.path, 'c', 0), limit: _limit).then((_) => ends.add('c')),
      ]);
      expect(ends, ['a', 'b', 'c']);
    });

    test('an error goes to the caller and does not stop the next read', () async {
      final failed = reads.run('failed', _missingSymbol, limit: _limit);
      final next = reads.run('next', () => 2, limit: _limit);
      await expectLater(failed, throwsArgumentError);
      expect(await next, 2);
      expect(await reads.run('failed', () => 3, limit: _limit), 3);
    });

    test('a slow read does not stop the main isolate', () async {
      var ticks = 0;
      final timer = Timer.periodic(const Duration(milliseconds: 20), (_) => ticks++);
      await reads.run('slow', _slowRead(folder.path, 'slow', 500), limit: _limit);
      timer.cancel();
      expect(ticks, greaterThan(5));
    });
  });
}

/// A read that writes one file at its start, so a test can count the runs. A
/// closure of a test also holds the variables of the group, which cannot go to
/// another isolate.
int Function() _slowRead(String folder, String name, int milliseconds) => () {
      final start = DateTime.now().microsecondsSinceEpoch;
      File('$folder/$name.$start').createSync();
      sleep(Duration(milliseconds: milliseconds));
      return start;
    };

int _missingSymbol() =>
    DynamicLibrary.process().lookupFunction<Int Function(), int Function()>('runtime_guard_missing')();

// The functions that make the test objects.
final _process = DynamicLibrary.process();
final _number = _process.lookupFunction<Pointer<Void> Function(Pointer<Void>, Long, Pointer<Void>),
    Pointer<Void> Function(Pointer<Void>, int, Pointer<Void>)>('CFNumberCreate');
final _characters = _process.lookupFunction<Pointer<Void> Function(Pointer<Void>, Pointer<Uint16>, Long),
    Pointer<Void> Function(Pointer<Void>, Pointer<Uint16>, int)>('CFStringCreateWithCharacters');
final _array = _process.lookupFunction<
    Pointer<Void> Function(Pointer<Void>, Pointer<Pointer<Void>>, Long, Pointer<Void>),
    Pointer<Void> Function(Pointer<Void>, Pointer<Pointer<Void>>, int, Pointer<Void>)>('CFArrayCreate');
final _dictionary = _process.lookupFunction<
    Pointer<Void> Function(
        Pointer<Void>, Pointer<Pointer<Void>>, Pointer<Pointer<Void>>, Long, Pointer<Void>, Pointer<Void>),
    Pointer<Void> Function(Pointer<Void>, Pointer<Pointer<Void>>, Pointer<Pointer<Void>>, int, Pointer<Void>,
        Pointer<Void>)>('CFDictionaryCreate');
final _keyCalls = _process.lookup<Void>('kCFTypeDictionaryKeyCallBacks');
final _valueCalls = _process.lookup<Void>('kCFTypeDictionaryValueCallBacks');
final _arrayCalls = _process.lookup<Void>('kCFTypeArrayCallBacks');
final _true = _process.lookup<Pointer<Void>>('kCFBooleanTrue');
