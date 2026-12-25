import 'dart:async';
import 'dart:ffi';
import 'dart:io';
import 'dart:isolate';

import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/src/linux_macos_native.dart';
import 'package:runtime_guard/src/linux_protections.dart';
import 'package:runtime_guard/src/macos_file_owners.dart';
import 'package:runtime_guard/src/macos_native.dart';
import 'package:runtime_guard/src/macos_protections.dart';
import 'package:runtime_guard/src/slow_reads.dart';
import 'package:runtime_guard/src/system_call.dart';
import 'package:runtime_guard/src/windows_native.dart';
import 'package:runtime_guard/src/windows_protections.dart';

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

    test('the lock state of Windows is read, and a failed read is null', () {
      addTearDown(() => failingSystemCall = null);
      // A runner can have no user at its screen, so each answer is right.
      expect(isWindowsLocked, returnsNormally);
      failingSystemCall = 'WTSQuerySessionInformationW';
      expect(isWindowsLocked(), isNull);
    });

    test('the session is at byte 8 of the answer, so the lock state is at byte 16', () {
      final query = openSystemLibrary('wtsapi32.dll').lookupFunction<
          Int32 Function(IntPtr, Uint32, Int32, Pointer<Pointer<Uint32>>, Pointer<Uint32>),
          int Function(int, int, int, Pointer<Pointer<Uint32>>, Pointer<Uint32>)>('WTSQuerySessionInformationW');
      final sessionOf = kernel32.lookupFunction<Int32 Function(Uint32, Pointer<Uint32>),
          int Function(int, Pointer<Uint32>)>('ProcessIdToSessionId');
      withMemory((memory) {
        final session = memory<Uint32>(4);
        final answer = memory<Pointer<Uint32>>(8);
        expect(sessionOf(pid, session), isNot(0));
        expect(query(0, 0xffffffff, 25, answer, memory<Uint32>(4)), isNot(0));
        expect((answer.value[0], answer.value[2]), (1, session.value));
      });
    });

    // It cannot be undone, so it is the last test of this group.
    test('the limits of the process are there after the call, and a failure of one part gives false', () {
      addTearDown(() => failingSystemCall = null);
      for (final name in [
        'SetDefaultDllDirectories', 'SetProcessMitigationPolicy', 'GetProcessMitigationPolicy', 'WerSetFlags', //
        'WerGetFlags',
      ]) {
        failingSystemCall = name;
        expect(hardenWindowsProcess(), isFalse, reason: name);
      }
      failingSystemCall = null;
      expect(hardenWindowsProcess(), isTrue);
      expect(hardenWindowsProcess(), isTrue, reason: 'a second call');
      expect(openSystemLibrary('crypt32.dll').providesSymbol('CryptProtectData'), isTrue);
    });
  }, skip: !Platform.isWindows);

  test('Linux: the limit of the core file changes, and the highest limit stays', () {
    addTearDown(() => failingSystemCall = null);
    List<String> limits() => File('/proc/self/limits')
        .readAsLinesSync()
        .singleWhere((line) => line.startsWith('Max core file size'))
        .substring('Max core file size'.length)
        .trim()
        .split(RegExp(r'\s+'));
    final before = limits();
    for (final name in ['getrlimit', 'setrlimit']) {
      failingSystemCall = name;
      expect(limitLinuxCoreFile(), isFalse);
      expect(limits(), before);
    }
    failingSystemCall = null;
    // With 0 as the highest limit, Linux refuses 1.
    final canSet = before[1] != '0';
    expect(limitLinuxCoreFile(), canSet);
    expect(limits(), canSet ? ['1', ...before.skip(1)] : before);
  }, skip: !Platform.isLinux);

  group('protectFile on Linux and macOS', () {
    late Directory folder;
    setUp(() => folder = Directory.systemTemp.createTempSync('runtime_guard_protect_file'));
    tearDown(() => folder.deleteSync(recursive: true));
    int modeOf(String path) => FileStat.statSync(path).mode & 0x1ff;

    test('only the user can open the file or the folder', () async {
      final file = File('${folder.path}/Grüße')..writeAsStringSync('a');
      final open = Directory('${folder.path}/open')..createSync();
      expect(setFileMode(file.path, 0x1b6), isTrue); // 0666
      expect(setFileMode(open.path, 0x1ff), isTrue); // 0777
      final link = Link('${folder.path}/link')..createSync(file.path);

      expect(await protectFileOfUser(link.path), isTrue);
      expect(modeOf(file.path), 0x180); // 0600
      expect(await protectFileOfUser(open.path), isTrue);
      expect(modeOf(open.path), 0x1c0); // 0700
    });

    test('an access list from the folder goes away, for a file and for a folder', () async {
      String listOf(String path) => Process.runSync('ls', ['-lde', path]).stdout as String;
      const right = 'group:everyone allow read,search,list,file_inherit,directory_inherit';
      expect(Process.runSync('chmod', ['+a', right, folder.path]).exitCode, 0);
      final file = File('${folder.path}/a')..writeAsStringSync('a');
      final inner = Directory('${folder.path}/b')..createSync();
      for (final path in [file.path, inner.path]) {
        expect(listOf(path), contains('everyone'));
        failingSystemCall = 'acl_set_file';
        expect(setFileMode(path, 0x1c0), isFalse);
        failingSystemCall = null;
        expect(await protectFileOfUser(path), isTrue);
        expect(listOf(path), isNot(contains('everyone')));
      }
      expect(file.readAsStringSync(), 'a');
    }, skip: !Platform.isMacOS);

    test('a disk that ignores the owners of its files gives false', () async {
      final image = '${folder.path}/a.dmg';
      final disk = '${folder.path}/disk';
      ProcessResult tool(List<String> args) => Process.runSync('hdiutil', args);
      final made = tool(['create', '-size', '2m', '-fs', 'HFS+', '-volname', 'rg_test', image]);
      expect(made.exitCode, 0, reason: '${made.stderr}');
      for (final owners in ['off', 'on']) {
        final opened = tool(['attach', image, '-nobrowse', '-owners', owners, '-mountpoint', disk]);
        expect(opened.exitCode, 0, reason: '${opened.stderr}');
        try {
          final file = File('$disk/$owners')..writeAsStringSync('a');
          final answer = await protectFileOfUser(file.path);
          // Only an administrator can turn the owners on for some disks, so ask the system.
          final ignores = (Process.runSync('mount', []).stdout as String)
              .split('\n')
              .any((line) => line.contains('$disk ') && line.contains('noowners'));
          if (owners == 'off') expect(ignores, isTrue);
          expect(answer, !ignores);
        } finally {
          tool(['detach', disk, '-force']);
        }
      }
    }, skip: !Platform.isMacOS);

    test('a disk that gives no answer does not count as safe', () {
      addTearDown(() => failingSystemCall = null);
      expect(withPath(folder.path, hasMacFileOwners), 1);
      for (final name in ['calloc', 'statfs', r'statfs$INODE64']) {
        if (name.startsWith('statfs') && name.contains(r'$') != (Abi.current() == Abi.macosX64)) continue;
        failingSystemCall = name;
        expect(withPath(folder.path, hasMacFileOwners) ?? 0, 0, reason: name);
      }
    }, skip: !Platform.isMacOS);

    test('a missing file, a wrong path and a failed call give false', () async {
      addTearDown(() => failingSystemCall = null);
      final file = File('${folder.path}/a')..writeAsStringSync('a');
      expect(setFileMode(file.path, 0x1b6), isTrue);
      expect(await protectFileOfUser('${folder.path}/missing'), isFalse);
      expect(setFileMode('${file.path}\x00b', 0x180), isFalse, reason: 'the system would read only the first part');
      // A helper isolate does not get the failure.
      for (final name in ['calloc', 'chmod']) {
        failingSystemCall = name;
        expect(setFileMode(file.path, 0x180), isFalse, reason: name);
      }
      expect(modeOf(file.path), 0x1b6);
    });
  }, skip: Platform.isWindows);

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

    test('the protected keyboard turns on and off one time for each change', () {
      final isEnabled = openFramework('Carbon')
          .lookupFunction<Uint8 Function(), int Function()>('IsSecureEventInputEnabled');
      if (isEnabled() != 0) return markTestSkipped('Another app of this Mac has a password field open.');
      final keyboard = MacKeyboard();
      addTearDown(() => keyboard.set(isOn: false));
      addTearDown(() => failingSystemCall = null);

      failingSystemCall = 'EnableSecureEventInput';
      expect((keyboard.set(isOn: true), isEnabled()), (false, 0));
      failingSystemCall = null;
      expect((keyboard.set(isOn: true), isEnabled()), (true, 1));
      expect((keyboard.set(isOn: true), isEnabled()), (true, 1));
      failingSystemCall = 'DisableSecureEventInput';
      expect((keyboard.set(isOn: false), isEnabled()), (false, 1));
      failingSystemCall = null;
      expect((keyboard.set(isOn: false), isEnabled()), (true, 0));
      expect((keyboard.set(isOn: false), isEnabled()), (true, 0));
    });

    group('the sensitive copy', () {
      const expiry = Duration(milliseconds: 300);
      const text = 'public.utf8-plain-text';
      const mark = 'org.nspasteboard.ConcealedType';
      // The clipboard of the developer stays as it is.
      final clipboard = _TestClipboard();
      tearDownAll(clipboard.release);
      tearDown(() => failingSystemCall = null);

      test('has the mark, and goes away after its time', () async {
        expect(await clipboard.copy('Grüße 😀', expiry), isTrue);
        expect((clipboard.read(text), clipboard.read(mark)), ('Grüße 😀', ''));
        await Future<void>.delayed(expiry * 2);
        expect(clipboard.read(text), isNull);
        expect(await clipboard.clear(), isFalse);
      });

      test('a later copy stays', () async {
        await clipboard.copy('a', expiry);
        MacClipboard(name: clipboard.name).write('b');
        expect(await clipboard.clear(), isFalse);
        await Future<void>.delayed(expiry * 2);
        expect(clipboard.read(text), 'b');
      });

      test('clear() removes the text at once', () async {
        await clipboard.copy('a', expiry);
        expect(await clipboard.clear(), isTrue);
        expect(clipboard.read(text), isNull);
      });

      test('a failed call copies nothing and throws nothing', () async {
        failingSystemCall = 'objc_msgSend';
        expect(await clipboard.copy('secret', expiry), isFalse);
        failingSystemCall = null;
        expect(clipboard.read(text), isNull);
      });

      test('the clipboard of the user is not used outside the main thread', () async {
        expect(await Isolate.run(_writeOutsideMainThread), (false, null));
      });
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

    test('two callers of one read can want two types', () async {
      final value = reads.run<Object?>('value', _value, limit: _limit);
      expect(await reads.run<int?>('value', _value, limit: _limit), 1);
      expect(await value, 1);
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

    test('a read that hangs stops the next reads only for its turn', () async {
      reads = SlowReads(turn: const Duration(milliseconds: 200));
      final hangs = reads.run('hangs', _slowRead(folder.path, 'hangs', 3000), limit: _limit);
      final watch = Stopwatch()..start();
      expect(await reads.run('next', () => 2, limit: _limit), 2);
      expect(await reads.run('again', () => 3, limit: _limit), 3);
      expect(watch.elapsedMilliseconds, inInclusiveRange(150, 2500));

      // An old read gives its error at once, and it is not started again.
      watch.reset();
      const limit = Duration(milliseconds: 100);
      await expectLater(reads.run('hangs', () => 4, limit: limit), throwsA(isA<TimeoutException>()));
      expect(watch.elapsedMilliseconds, lessThan(90));
      await hangs;
      expect(await reads.run('hangs', () => 5, limit: _limit), 5);
    });

    test('reads that hang take a limited number of threads and of waiting reads', () async {
      reads = SlowReads(turn: const Duration(milliseconds: 50));
      final hanging = [
        for (var i = 0; i < 6; i++) reads.run(i, _slowRead(folder.path, '$i', 1500), limit: _limit),
      ];
      await Future<void>.delayed(const Duration(milliseconds: 1000));
      expect(folder.listSync(), hasLength(4), reason: 'three that had their turn, and the one that has it');

      final waiting = [for (var i = 6; i < 50; i++) reads.run(i, _value, limit: _limit)];
      await expectLater(reads.run(50, _value, limit: _limit), throwsA(isA<TimeoutException>()));
      await Future.wait([...hanging, ...waiting]);
      expect(await reads.run(50, _value, limit: _limit), 1);
    });

    test('a fourth read that hangs gives its place when an earlier one ends', () async {
      reads = SlowReads(turn: const Duration(milliseconds: 100));
      final hanging = [
        for (final (i, time) in [600, 600, 600, 3000].indexed) reads.run(i, _slowRead(folder.path, '$i', time), limit: _limit),
      ];
      final watch = Stopwatch()..start();
      expect(await reads.run('next', _value, limit: _limit), 1);
      expect(watch.elapsedMilliseconds, lessThan(2500));
      await Future.wait(hanging);
    });

    test('many short reads at the same time all get their answer', () async {
      expect(await Future.wait([for (var i = 0; i < 120; i++) reads.run(i, _value, limit: _limit)]), everyElement(1));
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

/// An own clipboard that a test can read.
class _TestClipboard extends MacClipboard {
  _TestClipboard() : super(name: 'runtime_guard_test_$pid');

  String? read(String type) => withAutoreleasePool(
        () => withMacMemory(
          (memory) => macText(_message(board(memory), macSelector('stringForType:'), memory.text(type))),
        ),
      );

  // It gives no value, so nothing reads the answer.
  void release() => withAutoreleasePool(
        () => withMacMemory((memory) => _message(board(memory), macSelector('releaseGlobally'), nullptr)),
      );
}

(bool, int?) _writeOutsideMainThread() =>
    (isMacMainThread(), isMacMainThread() ? 0 : MacClipboard().write('a'));

/// A read that writes one file at its start, so a test can count the runs. A
/// closure of a test also holds the variables of the group, which cannot go to
/// another isolate.
int Function() _slowRead(String folder, String name, int milliseconds) => () {
      final start = DateTime.now().microsecondsSinceEpoch;
      File('$folder/$name.$start').createSync();
      sleep(Duration(milliseconds: milliseconds));
      return start;
    };

int _value() => 1;

int _missingSymbol() =>
    DynamicLibrary.process().lookupFunction<Int Function(), int Function()>('runtime_guard_missing')();

// The functions that make the test objects.
final _process = DynamicLibrary.process();
final _message = _process.lookupFunction<Pointer<Void> Function(Pointer<Void>, Pointer<Void>, Pointer<Void>),
    Pointer<Void> Function(Pointer<Void>, Pointer<Void>, Pointer<Void>)>('objc_msgSend');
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
