@TestOn('vm')
library;

import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/src/exit_app.dart';
import 'package:runtime_guard/src/windows_protections.dart';

/// Records each call in place of Windows, so these tests run on each computer.
class _FakeDesktop extends WindowsDesktop {
  final List<String> calls = [];

  /// The calls that give an error.
  final Set<String> failing = {};
  List<int> open = [7, 8];

  bool _call(String name) {
    calls.add(name);
    return !failing.contains(name);
  }

  @override
  List<int> windows() => _call('windows') ? open : throw StateError('planted');
  @override
  bool askToClose(int window) => _call('close $window');
  @override
  bool endProcess() => _call('end');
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
  });
}
