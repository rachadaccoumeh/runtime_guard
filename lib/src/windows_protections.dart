import 'dart:async';
import 'dart:ffi';

import 'sensitive_clipboard.dart';
import 'slow_reads.dart';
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
  /// With [hidden], also the windows that the user does not see now.
  ///
  /// shortcut: a window of another app that closes during the loop ends it early.
  /// Then a window can be missing until the next call. Use a callback when that is seen.
  List<int> windows({bool hidden = false}) => withMemory((memory) {
        final process = memory<Uint32>(sizeOf<Uint32>());
        final own = _processId();
        final found = <int>{};
        var window = 0;
        for (var i = 0; i < _maxSteps; i++) {
          final previous = window;
          window = systemCall('FindWindowExW', 0, () => _findWindow(0, previous, nullptr, nullptr));
          if (window == 0) break;
          final thread = systemCall('GetWindowThreadProcessId', 0, () => _windowProcess(window, process));
          if (thread != 0 && process.value == own && (hidden || _isVisible(window) != 0)) found.add(window);
        }
        return [...found];
      });

  /// Does what the close button of the window does.
  bool askToClose(int window) => systemCall('PostMessageW', 0, () => _postMessage(window, _close, 0, 0)) != 0;

  /// Ends this process at once, with the exit code 0.
  bool endProcess() => systemCall('TerminateProcess', 0, () => _terminate(currentProcess(), 0)) != 0;

  /// Sets who can see the window in a picture of the screen.
  bool setAffinity(int window, int value) =>
      systemCall('SetWindowDisplayAffinity', 0, () => _setAffinity(window, value)) != 0;

  /// The value of [setAffinity] that Windows uses now, or null.
  int? affinityOf(int window) => withMemory((memory) {
        final value = memory<Uint32>(sizeOf<Uint32>());
        return systemCall('GetWindowDisplayAffinity', 0, () => _getAffinity(window, value)) == 0 ? null : value.value;
      });

  /// Opens the clipboard for [window]. While it is open, no other program can use it.
  bool openClipboard(int window) => systemCall('OpenClipboard', 0, () => _openClipboard(window)) != 0;

  /// Removes all and makes the window of [openClipboard] the owner.
  bool emptyClipboard() => systemCall('EmptyClipboard', 0, _emptyClipboard) != 0;

  /// The number of the clipboard format with this name, or 0.
  int formatOf(String name) => withMemory((memory) {
        final text = memory.wide(name);
        return systemCall('RegisterClipboardFormatW', 0, () => _registerFormat(text));
      });

  /// Adds [bytes] with this format.
  bool putOnClipboard(int format, List<int> bytes) {
    final block = systemCall('GlobalAlloc', nullptr, () => _globalAlloc(_moveable, bytes.length));
    if (block == nullptr) return false;
    final data = systemCall('GlobalLock', nullptr, () => _globalLock(block));
    if (data != nullptr) {
      data.cast<Uint8>().asTypedList(bytes.length).setAll(0, bytes);
      _globalUnlock(block);
      // Windows owns the block after this.
      if (systemCall('SetClipboardData', nullptr, () => _setClipboardData(format, block)) != nullptr) return true;
    }
    globalFree(block);
    return false;
  }

  /// Goes up with each change of the clipboard. 0 when Windows does not tell it.
  int clipboardNumber() => systemCall('GetClipboardSequenceNumber', 0, _clipboardNumber);

  /// The window whose program put the content there, or 0.
  int clipboardOwner() => systemCall('GetClipboardOwner', 0, _clipboardOwner);

  /// Closes the clipboard for the next program.
  void closeClipboard() => _closeClipboard();
}

/// Keeps the windows of the app out of screenshots and recordings.
class WindowsCaptureBlock {
  /// Creates the block, which is off.
  WindowsCaptureBlock([this._desktop = const WindowsDesktop()]);

  // The value that hides the window completely needs Windows 10 2004, and a helper
  // on the phone then does not see that something is hidden.
  static const int _onlyMonitor = 1; // WDA_MONITOR

  final WindowsDesktop _desktop;
  bool _isOn = false;

  /// True only when Windows gives the setting back for each window. At the end of the
  /// block, true when no window has it.
  bool set({required bool isOn}) {
    _isOn = isOn;
    return _apply();
  }

  /// Gives the block to the windows that came after the last call.
  void renew() {
    if (_isOn) _apply();
  }

  bool _apply() {
    bool hasBlock(int window) => _desktop.affinityOf(window) == _onlyMonitor;
    // A window that is hidden now keeps the setting, and shows an empty picture later.
    final windows = _desktop.windows(hidden: !_isOn);
    for (final window in windows) {
      if (_isOn || hasBlock(window)) _desktop.setAffinity(window, _isOn ? _onlyMonitor : 0);
    }
    return _isOn ? windows.isNotEmpty && windows.every(hasBlock) : !windows.any(hasBlock);
  }
}

/// The clipboard of Windows. The text gets the three marks that keep it out of the
/// clipboard history, out of other devices and away from clipboard programs.
class WindowsClipboard extends SensitiveClipboard {
  /// Creates the clipboard.
  WindowsClipboard([this._desktop = const WindowsDesktop()]);

  static const int _text = 13; // CF_UNICODETEXT
  static const List<int> _zero = [0, 0, 0, 0];
  static const List<String> _marks = [
    'ExcludeClipboardContentFromMonitorProcessing',
    'CanIncludeInClipboardHistory',
    'CanUploadToCloudClipboard',
  ];

  final WindowsDesktop _desktop;

  @override
  Future<int?> write(String text) async {
    // Windows takes no data from a program with no window.
    final window = _desktop.windows().firstOrNull;
    if (window == null) return null;
    return _open(window, () {
      try {
        final units = [...text.codeUnits, 0];
        final isCopied = _desktop.emptyClipboard() &&
            _marks.every((mark) => _put(_desktop.formatOf(mark), _zero)) &&
            _put(_text, [for (final unit in units) ...[unit & 0xff, unit >> 8]]);
        if (!isCopied) {
          _desktop.emptyClipboard();
          return null;
        }
      } finally {
        _desktop.closeClipboard();
      }
      // Windows can add other text formats when it closes, so the number comes after
      // that. With another owner, it belongs to the text of another program.
      final number = _desktop.clipboardNumber();
      return _desktop.clipboardOwner() == window ? number : 0;
    });
  }

  @override
  Future<bool?> empty(int number) async {
    if (_desktop.clipboardNumber() != number) return false;
    return _open(0, () {
      try {
        if (_desktop.clipboardNumber() != number) return false;
        return _desktop.emptyClipboard() ? true : null;
      } finally {
        _desktop.closeClipboard();
      }
    });
  }

  bool _put(int format, List<int> bytes) => format != 0 && _desktop.putOnClipboard(format, bytes);

  /// Opens the clipboard and runs [action], which closes it. Null when it stays
  /// closed: another program can have it open for a moment.
  ///
  /// [action] is not async: Windows opens the clipboard also for a second call with
  /// the same window, and two copies would then mix.
  Future<T?> _open<T>(int window, T? Function() action) async {
    for (var i = 0; i < 5; i++) {
      if (i > 0) await Future<void>.delayed(const Duration(milliseconds: 20));
      if (_desktop.openClipboard(window)) return action();
    }
    return null;
  }
}

/// Asks the windows of the app to close. An app can refuse it, for example to ask
/// about a file that is not saved. So the process ends after 3 seconds in any case. One
/// of the [reads] that runs gets one second, and then the end comes at once.
Future<void> closeWindowsApp([WindowsDesktop desktop = const WindowsDesktop(), SlowReads? reads]) async {
  if (await (reads ?? SlowReads.shared).isHanging()) {
    desktop.endProcess();
    return;
  }
  try {
    desktop.windows().forEach(desktop.askToClose);
  } on Object {
    // The end of the process needs no window.
  }
  await Future<void>.delayed(const Duration(seconds: 3));
  desktop.endProcess();
}

/// Limits this process. True only when Windows has each part. It cannot be undone.
bool hardenWindowsProcess() => withMemory((memory) {
      // Each part runs, also when another one failed.
      final folders = systemCall('SetDefaultDllDirectories', 0, () => _setLibraryFolders(_defaultFolders)) != 0;
      final images = _limitImages(memory<Uint32>(sizeOf<Uint32>()));
      final report = _limitCrashReport(memory<Uint32>(sizeOf<Uint32>()));
      return folders && images && report;
    });

/// Refuses a library that a program with low rights wrote, and takes a library with
/// the name of a system library from the system folder.
bool _limitImages(Pointer<Uint32> flags) {
  bool read() =>
      systemCall('GetProcessMitigationPolicy', 0, () => _getPolicy(currentProcess(), _imageLoad, flags, 4)) != 0;
  if (!read()) return false;
  flags.value |= _imageFlags;
  if (systemCall('SetProcessMitigationPolicy', 0, () => _setPolicy(_imageLoad, flags, 4)) == 0) return false;
  return read() && flags.value & _imageFlags == _imageFlags;
}

/// Keeps the heap out of the crash reports of Windows.
bool _limitCrashReport(Pointer<Uint32> flags) {
  bool read() => systemCall('WerGetFlags', -1, () => _getReportFlags(currentProcess(), flags)) == 0;
  // Before the first WerSetFlags of the process, this read gives an error.
  final present = read() ? flags.value : 0;
  if (systemCall('WerSetFlags', -1, () => _setReportFlags(present | _noHeap)) != 0) return false;
  return read() && flags.value & _noHeap != 0;
}

/// True when the user locked Windows, and null when Windows does not tell it. It
/// asks a service, so it can wait.
bool? isWindowsLocked() => withMemory((memory) {
      final buffer = memory<Pointer<Uint32>>(sizeOf<Pointer<Uint32>>());
      final size = memory<Uint32>(sizeOf<Uint32>());
      final answer = systemCall(
        'WTSQuerySessionInformationW',
        0,
        () => _sessionInformation(0, _currentSession, _sessionInfoEx, buffer, size),
      );
      if (answer == 0 || buffer.value == nullptr) return null;
      try {
        // `WTSINFOEXW`: the level, 4 empty bytes, then the session, its state and its flags.
        if (size.value < 20 || buffer.value[0] != 1) return null;
        return switch (buffer.value[4]) {
          0 => true, // WTS_SESSIONSTATE_LOCK
          1 => false, // WTS_SESSIONSTATE_UNLOCK
          _ => null,
        };
      } finally {
        _freeSessionInformation(buffer.value.cast());
      }
    });

const int _defaultFolders = 0x1000; // LOAD_LIBRARY_SEARCH_DEFAULT_DIRS
const int _imageLoad = 10; // ProcessImageLoadPolicy
const int _imageFlags = 0x2 | 0x4; // NoLowMandatoryLabelImages, PreferSystem32Images
const int _noHeap = 1; // WER_FAULT_REPORTING_FLAG_NOHEAP
const int _currentSession = 0xffffffff; // WTS_CURRENT_SESSION
const int _sessionInfoEx = 25; // WTSSessionInfoEx
const int _close = 0x0010; // WM_CLOSE
const int _moveable = 0x0002; // GMEM_MOVEABLE

final DynamicLibrary _user32 = openSystemLibrary('user32.dll');

final _processId = kernel32.lookupFunction<Uint32 Function(), int Function()>('GetCurrentProcessId');

final _terminate =
    kernel32.lookupFunction<Int32 Function(IntPtr, Uint32), int Function(int, int)>('TerminateProcess');

final _findWindow = _user32.lookupFunction<IntPtr Function(IntPtr, IntPtr, Pointer<Uint16>, Pointer<Uint16>),
    int Function(int, int, Pointer<Uint16>, Pointer<Uint16>)>('FindWindowExW');

final _windowProcess = _user32
    .lookupFunction<Uint32 Function(IntPtr, Pointer<Uint32>), int Function(int, Pointer<Uint32>)>('GetWindowThreadProcessId');

final _isVisible = _user32.lookupFunction<Int32 Function(IntPtr), int Function(int)>('IsWindowVisible');

final _postMessage = _user32
    .lookupFunction<Int32 Function(IntPtr, Uint32, IntPtr, IntPtr), int Function(int, int, int, int)>('PostMessageW');

final _setAffinity =
    _user32.lookupFunction<Int32 Function(IntPtr, Uint32), int Function(int, int)>('SetWindowDisplayAffinity');
final _getAffinity = _user32
    .lookupFunction<Int32 Function(IntPtr, Pointer<Uint32>), int Function(int, Pointer<Uint32>)>('GetWindowDisplayAffinity');

final _openClipboard = _user32.lookupFunction<Int32 Function(IntPtr), int Function(int)>('OpenClipboard');
final _emptyClipboard = _user32.lookupFunction<Int32 Function(), int Function()>('EmptyClipboard');
final _closeClipboard = _user32.lookupFunction<Int32 Function(), int Function()>('CloseClipboard');
final _clipboardNumber = _user32.lookupFunction<Uint32 Function(), int Function()>('GetClipboardSequenceNumber');
final _clipboardOwner = _user32.lookupFunction<IntPtr Function(), int Function()>('GetClipboardOwner');

final _registerFormat =
    _user32.lookupFunction<Uint32 Function(Pointer<Uint16>), int Function(Pointer<Uint16>)>('RegisterClipboardFormatW');

final _setClipboardData = _user32
    .lookupFunction<Pointer<Void> Function(Uint32, Pointer<Void>), Pointer<Void> Function(int, Pointer<Void>)>('SetClipboardData');

final _globalAlloc =
    kernel32.lookupFunction<Pointer<Void> Function(Uint32, Size), Pointer<Void> Function(int, int)>('GlobalAlloc');
final _globalLock =
    kernel32.lookupFunction<Pointer<Void> Function(Pointer<Void>), Pointer<Void> Function(Pointer<Void>)>('GlobalLock');
final _globalUnlock = kernel32.lookupFunction<Int32 Function(Pointer<Void>), int Function(Pointer<Void>)>('GlobalUnlock');

final _setLibraryFolders =
    kernel32.lookupFunction<Int32 Function(Uint32), int Function(int)>('SetDefaultDllDirectories');
final _setPolicy = kernel32.lookupFunction<Int32 Function(Int32, Pointer<Uint32>, Size),
    int Function(int, Pointer<Uint32>, int)>('SetProcessMitigationPolicy');
final _getPolicy = kernel32.lookupFunction<Int32 Function(IntPtr, Int32, Pointer<Uint32>, Size),
    int Function(int, int, Pointer<Uint32>, int)>('GetProcessMitigationPolicy');
final _setReportFlags = kernel32.lookupFunction<Int32 Function(Uint32), int Function(int)>('WerSetFlags');
final _getReportFlags = kernel32
    .lookupFunction<Int32 Function(IntPtr, Pointer<Uint32>), int Function(int, Pointer<Uint32>)>('WerGetFlags');

final DynamicLibrary _wtsapi32 = openSystemLibrary('wtsapi32.dll');
final _sessionInformation = _wtsapi32.lookupFunction<
    Int32 Function(IntPtr, Uint32, Int32, Pointer<Pointer<Uint32>>, Pointer<Uint32>),
    int Function(int, int, int, Pointer<Pointer<Uint32>>, Pointer<Uint32>)>('WTSQuerySessionInformationW');
final _freeSessionInformation =
    _wtsapi32.lookupFunction<Void Function(Pointer<Void>), void Function(Pointer<Void>)>('WTSFreeMemory');
