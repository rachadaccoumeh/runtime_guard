import 'dart:async';
import 'dart:ffi';

import 'system_call.dart';
import 'windows_native.dart';

// The protections of Windows. No Flutter import, so that tool/soak can compile it.

/// The functions of Windows that the protections use. A test replaces them, so
/// the order of the calls is tested on each computer.
///
/// Each one is short and needs the main isolate: no window or clipboard call may
/// wait in the helper isolate.
class WindowsDesktop {
  /// Creates the real functions.
  const WindowsDesktop();

  /// The order of the windows can change while the loop runs, so it needs an end.
  static const int _maxSteps = 10000;

  /// The visible windows of this process, also a second window and a native dialog.
  ///
  /// shortcut: a window of another app that closes during the loop ends it early.
  /// Then a window can be missing until the next call. Use a callback when that is seen.
  List<int> windows() => withMemory((memory) {
        final process = memory<Uint32>(sizeOf<Uint32>());
        final own = _processId();
        final found = <int>{};
        var window = 0;
        for (var i = 0; i < _maxSteps; i++) {
          final previous = window;
          window = systemCall('FindWindowExW', 0, () => _findWindow(0, previous, nullptr, nullptr));
          if (window == 0) break;
          final thread = systemCall('GetWindowThreadProcessId', 0, () => _windowProcess(window, process));
          if (thread != 0 && process.value == own && _isVisible(window) != 0) found.add(window);
        }
        return [...found];
      });

  /// Does what the close button of the window does.
  bool askToClose(int window) => systemCall('PostMessageW', 0, () => _postMessage(window, _close, 0, 0)) != 0;

  /// Ends this process at once, with the exit code 0.
  bool endProcess() => systemCall('TerminateProcess', 0, () => _terminate(_currentProcess(), 0)) != 0;
}

/// Asks the windows of the app to close. An app can refuse it, for example to ask
/// about a file that is not saved. So the process ends after 3 seconds in any case.
Future<void> closeWindowsApp([WindowsDesktop desktop = const WindowsDesktop()]) async {
  try {
    desktop.windows().forEach(desktop.askToClose);
  } on Object {
    // The end of the process needs no window.
  }
  await Future<void>.delayed(const Duration(seconds: 3));
  desktop.endProcess();
}

const int _close = 0x0010; // WM_CLOSE

final DynamicLibrary _user32 = openSystemLibrary('user32.dll');

final _processId = kernel32.lookupFunction<Uint32 Function(), int Function()>('GetCurrentProcessId');

/// Not a real handle, so nothing closes it.
final _currentProcess = kernel32.lookupFunction<IntPtr Function(), int Function()>('GetCurrentProcess');

final _terminate =
    kernel32.lookupFunction<Int32 Function(IntPtr, Uint32), int Function(int, int)>('TerminateProcess');

final _findWindow = _user32.lookupFunction<IntPtr Function(IntPtr, IntPtr, Pointer<Uint16>, Pointer<Uint16>),
    int Function(int, int, Pointer<Uint16>, Pointer<Uint16>)>('FindWindowExW');

final _windowProcess = _user32
    .lookupFunction<Uint32 Function(IntPtr, Pointer<Uint32>), int Function(int, Pointer<Uint32>)>('GetWindowThreadProcessId');

final _isVisible = _user32.lookupFunction<Int32 Function(IntPtr), int Function(int)>('IsWindowVisible');

final _postMessage = _user32
    .lookupFunction<Int32 Function(IntPtr, Uint32, IntPtr, IntPtr), int Function(int, int, int, int)>('PostMessageW');
