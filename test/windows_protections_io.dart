import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/src/exit_app.dart';
import 'package:runtime_guard/src/slow_reads.dart';
import 'package:runtime_guard/src/windows_protections.dart';

/// Records each call in place of Windows, so these tests run on each computer.
class _FakeDesktop extends WindowsDesktop {
  final List<String> calls = [];

  /// The calls that give an error.
  final Set<String> failing = {};
  List<int> open = [7, 8];

  /// The windows that the user does not see.
  List<int> closed = [];

  bool _call(String name) {
    calls.add(name);
    return !failing.contains(name);
  }

  @override
  List<int> windows({bool hidden = false}) =>
      _call('windows') ? [...open, if (hidden) ...closed] : throw StateError('planted');
  @override
  bool askToClose(int window) => _call('close $window');
  @override
  bool endProcess() => _call('end');

  /// The formats on the clipboard, with the bytes of each one.
  final Map<int, List<int>> clipboard = {};
  int number = 40;
  int owner = 0;
  int _window = 0;
  bool _isOpen = false;

  /// Runs when the clipboard closes, as another program that waits for it.
  void Function()? onClose;

  @override
  bool openClipboard(int window) {
    // Windows opens it a second time for the same window, and not for another one.
    if (!_call('open $window') || _isOpen && window != _window) return false;
    _window = window;
    return _isOpen = true;
  }

  @override
  bool emptyClipboard() {
    if (!_call('empty') || !_isOpen) return false;
    clipboard.clear();
    owner = _window;
    number++;
    return true;
  }

  @override
  int formatOf(String name) => _call(name) ? 0xC000 + name.length : 0;
  @override
  bool putOnClipboard(int format, List<int> bytes) {
    if (!_call('put $format') || !_isOpen) return false;
    clipboard[format] = bytes;
    number++;
    return true;
  }

  @override
  int clipboardNumber() => number;
  @override
  int clipboardOwner() => owner;
  @override
  void closeClipboard() {
    _call('closed');
    _isOpen = false;
    onClose?.call();
  }

  /// The capture setting of each window.
  final Map<int, int> affinities = {};

  @override
  bool setAffinity(int window, int value) {
    if (!_call('affinity $window $value')) return false;
    affinities[window] = value;
    return true;
  }

  @override
  int? affinityOf(int window) => affinities[window];

  /// A copy of another program.
  void otherCopy() {
    clipboard
      ..clear()
      ..[13] = [0x62, 0, 0, 0];
    owner = 99;
    number += 2;
  }
}

void main() {
  late _FakeDesktop desktop;
  setUp(() => desktop = _FakeDesktop());

  group('the end of the app', () {
    testWidgets('on Windows asks each window, and ends the process after 3 seconds', (tester) async {
      closeWindowsApp(desktop);
      await tester.pump(const Duration(milliseconds: 2900));
      expect(desktop.calls, ['windows', 'close 7', 'close 8']);
      await tester.pump(const Duration(milliseconds: 100));
      expect(desktop.calls.last, 'end');
    });

    testWidgets('on Windows also ends the process when the windows cannot be read', (tester) async {
      desktop.failing.add('windows');
      closeWindowsApp(desktop);
      await tester.pump(const Duration(seconds: 3));
      expect(desktop.calls, ['windows', 'end']);
    });

    // flutter_test answers the request of the first step itself. tool/start_app proves it.
    testWidgets('on macOS and Linux ends the process after 2 seconds when Flutter did not', (tester) async {
      final codes = <int>[];
      closeFlutterApp(end: codes.add);
      await tester.pump(const Duration(milliseconds: 1900));
      expect(codes, isEmpty);
      await tester.pump(const Duration(milliseconds: 100));
      expect(codes, [0]);
    });

    test('waits one second at most for a read, because Dart would wait for it with no limit', () async {
      final reads = SlowReads();
      final codes = <int>[];
      expect(await reads.isHanging(), isFalse);
      await reads.run('short', () => sleep(const Duration(milliseconds: 100)), limit: const Duration(seconds: 9));
      expect(await reads.isHanging(), isFalse);
      final read = reads.run('hangs', () => sleep(const Duration(seconds: 3)), limit: const Duration(seconds: 9));
      final watch = Stopwatch()..start();
      // The first one starts together with the read, the second one when the read is old.
      await closeWindowsApp(desktop, reads);
      expect(watch.elapsedMilliseconds, lessThan(2500));
      await closeFlutterApp(end: codes.add, reads: reads);
      expect((desktop.calls.single, codes.single), ('end', 0));
      expect(watch.elapsedMilliseconds, lessThan(2800));
      await read;
      expect(await reads.isHanging(), isFalse);
    });
  });

  group('the sensitive copy', () {
    late WindowsClipboard clipboard;
    setUp(() => clipboard = WindowsClipboard(desktop));

    const expiry = Duration(seconds: 30);
    const exclude = 'ExcludeClipboardContentFromMonitorProcessing';
    const history = 'CanIncludeInClipboardHistory';
    const cloud = 'CanUploadToCloudClipboard';
    const marks = [exclude, history, cloud];

    /// Runs [copy] to its end, and gives its answer.
    Future<bool> copy(WidgetTester tester, [String text = 'aé']) async {
      bool? answer;
      clipboard.copy(text, expiry).then((value) => answer = value);
      await tester.pump(const Duration(milliseconds: 100));
      return answer!;
    }

    testWidgets('puts the marks before the text, and removes it after its time', (tester) async {
      expect(await copy(tester), isTrue);

      expect(desktop.calls, [
        'windows', 'open 7', 'empty', //
        for (final mark in marks) ...[mark, 'put ${0xC000 + mark.length}'],
        'put 13', 'closed',
      ]);
      expect(desktop.clipboard, {
        for (final mark in marks) 0xC000 + mark.length: [0, 0, 0, 0],
        13: [0x61, 0, 0xe9, 0, 0, 0],
      });

      await tester.pump(const Duration(seconds: 29));
      expect(desktop.clipboard, isNotEmpty);
      await tester.pump(const Duration(seconds: 1));
      expect(desktop.clipboard, isEmpty);
      expect(await clipboard.clear(), isFalse, reason: 'nothing is left to remove');
    });

    testWidgets('a text that another program copied later stays', (tester) async {
      await copy(tester);
      desktop.otherCopy();
      await tester.pump(expiry);
      expect(desktop.clipboard, isNotEmpty);
      expect(await clipboard.clear(), isFalse);
      expect(desktop.clipboard, isNotEmpty);
    });

    testWidgets('a text that another program copied at the end of the call stays', (tester) async {
      desktop.onClose = desktop.otherCopy;
      expect(await copy(tester), isTrue);
      desktop.onClose = null;
      await tester.pump(expiry);
      expect(desktop.clipboard, isNotEmpty);
    });

    testWidgets('Windows can add formats at the end of the call, and the text still goes away', (tester) async {
      desktop.onClose = () => desktop.number += 3;
      expect(await copy(tester), isTrue);
      desktop.onClose = null;
      await tester.pump(expiry);
      expect(desktop.clipboard, isEmpty);
    });

    testWidgets('with no number of Windows, nothing is removed', (tester) async {
      desktop.onClose = () => desktop.number = 0;
      expect(await copy(tester), isTrue);
      await tester.pump(expiry);
      expect(desktop.clipboard, isNotEmpty);
    });

    testWidgets('a second copy has its own time', (tester) async {
      await copy(tester);
      await tester.pump(const Duration(seconds: 20));
      await copy(tester, 'b');
      await tester.pump(const Duration(seconds: 20));
      expect(desktop.clipboard[13], [0x62, 0, 0, 0]);
      await tester.pump(const Duration(seconds: 10));
      expect(desktop.clipboard, isEmpty);
    });

    testWidgets('two copies at the same time both work, and the later text stays', (tester) async {
      final answers = <bool>[];
      clipboard.copy('a', expiry).then(answers.add);
      clipboard.copy('b', expiry).then(answers.add);
      await tester.pump(const Duration(milliseconds: 100));
      expect(answers, [true, true]);
      expect(desktop.clipboard[13], [0x62, 0, 0, 0]);
      await tester.pump(expiry);
      expect(desktop.clipboard, isEmpty);
    });

    testWidgets('a text with a zero inside is not copied, because a program reads only the part before it',
        (tester) async {
      expect(await copy(tester, 'a\x00b'), isFalse);
      expect(desktop.calls, isEmpty);
    });

    testWidgets('clear() removes the text at once', (tester) async {
      await copy(tester);
      expect(await clipboard.clear(), isTrue);
      expect(desktop.clipboard, isEmpty);
      desktop.calls.clear();
      await tester.pump(expiry);
      expect(desktop.calls, isEmpty);
    });

    testWidgets('waits for another program 5 times, and then copies nothing', (tester) async {
      desktop.failing.add('open 7');
      expect(await copy(tester), isFalse);
      expect(desktop.calls, ['windows', for (var i = 0; i < 5; i++) 'open 7']);
    });

    testWidgets('tries again when it cannot open the clipboard at the end', (tester) async {
      await copy(tester);
      desktop.failing.add('open 0');
      await tester.pump(expiry);
      await tester.pump(const Duration(milliseconds: 100));
      expect(desktop.clipboard, isNotEmpty);
      desktop.failing.clear();
      await tester.pump(const Duration(seconds: 1));
      await tester.pump(const Duration(milliseconds: 100));
      expect(desktop.clipboard, isEmpty);
    });

    testWidgets('without a window it copies nothing', (tester) async {
      desktop.open = [];
      expect(await copy(tester), isFalse);
      expect(desktop.calls, ['windows']);
    });

    for (final failed in [...marks, 'put ${0xC000 + history.length}', 'put 13', 'empty']) {
      testWidgets('leaves no text without its protection when "$failed" fails', (tester) async {
        desktop.failing.add(failed);
        expect(await copy(tester), isFalse);
        expect(desktop.clipboard, isNot(contains(13)));
        expect(desktop.calls.last, 'closed');
      });
    }
  });

  group('the capture block', () {
    late WindowsCaptureBlock block;
    setUp(() => block = WindowsCaptureBlock(desktop));

    test('counts only when each window has it', () {
      expect(block.set(isOn: true), isTrue);
      expect(desktop.affinities, {7: 1, 8: 1});
      expect(block.set(isOn: false), isTrue);
      expect(desktop.affinities, {7: 0, 8: 0});

      desktop.failing.add('affinity 8 1');
      expect(block.set(isOn: true), isFalse);
      expect(desktop.affinities[7], 1);
    });

    test('without a window it is not applied, and a new window gets it later', () {
      desktop.open = [];
      expect(block.set(isOn: true), isFalse);
      desktop.open = [7, 9];
      block.renew();
      expect(desktop.affinities, {7: 1, 9: 1});
    });

    test('goes away from a window that is hidden at its end, and an own setting of the app stays', () {
      desktop.affinities[5] = 0x11;
      expect(block.set(isOn: true), isTrue);
      desktop
        ..open = []
        ..closed = [5, 7, 8];
      expect(block.set(isOn: false), isTrue);
      expect(desktop.affinities, {5: 0x11, 7: 0, 8: 0});
    });

    test('is not applied again after its end', () {
      block
        ..set(isOn: true)
        ..set(isOn: false);
      desktop.calls.clear();
      block.renew();
      expect(desktop.calls, isEmpty);
    });
  });
}
