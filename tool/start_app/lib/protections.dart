import 'dart:async';
import 'dart:convert' show LineSplitter;
import 'dart:ffi';
import 'dart:io';
import 'dart:ui' show AppExitResponse;

import 'package:flutter/widgets.dart';
import 'package:runtime_guard/runtime_guard.dart';

// The protections in a real app. Each function gives true when the system did what
// the package says.

final RuntimeGuard _guard = RuntimeGuard.instance;

/// The color of the window, to find it in a picture of the screen.
const Color windowColor = Color(0xFF12AB34);

/// The page of the case `protect`, with a field that has the focus.
class ProtectedPage extends StatelessWidget {
  const ProtectedPage({super.key});

  @override
  Widget build(BuildContext context) => const RuntimeGuardProtectedKeyboard(
        child: Focus(autofocus: true, child: ColoredBox(color: windowColor, child: SizedBox.expand())),
      );
}

final int Function() _isKeyboardProtected = DynamicLibrary.open('/System/Library/Frameworks/Carbon.framework/Carbon')
    .lookupFunction<Uint8 Function(), int Function()>('IsSecureEventInputEnabled');

/// True when another program of this Mac has a password field open, or the screen is locked.
bool _isKeyboardTaken = false;

/// The first line of `main()`, before the window.
Future<bool> hardensProcess(void Function(String name, Object? value) report) async {
  if (Platform.isWindows) {
    // An own folder, because Windows also searches the folder of the app.
    final folder = Directory.current;
    Directory.current = Directory.systemTemp.createTempSync('runtime_guard_start');
    // The same library with two names: Windows does not search for a name that is loaded.
    for (final name in ['before', 'after']) {
      File('${Platform.environment['SystemRoot']}\\System32\\version.dll').copySync('rg_probe_$name.dll');
    }
    final isFoundBefore = _opens('rg_probe_before.dll');
    final isHard = await _guard.hardenProcess();
    final isFoundAfter = _opens('rg_probe_after.dll');
    final opensByPath = _opens(File('rg_probe_after.dll').absolute.path);
    Directory.current = folder;
    report('hardenProcess', {
      'answer': isHard,
      'library of the current folder, before and after': [isFoundBefore, isFoundAfter],
      'the same by its path': opensByPath,
    });
    return isHard && isFoundBefore && !isFoundAfter && opensByPath;
  }
  _isKeyboardTaken = Platform.isMacOS && _isKeyboardProtected() != 0;
  final isHard = await _guard.hardenProcess();
  final limit = Platform.isLinux
      ? File('/proc/self/limits').readAsLinesSync().singleWhere((line) => line.startsWith('Max core file size'))
      : null;
  report('hardenProcess', [isHard, limit]);
  return isHard == Platform.isLinux && (limit == null || RegExp(r'size\s+1\s').hasMatch(limit));
}

bool _opens(String library) {
  try {
    DynamicLibrary.open(library);
    return true;
  } on ArgumentError {
    return false;
  }
}

/// The rights of a file, the capture block and the protected keyboard.
Future<bool> protects(void Function(String name, Object? value) report) async {
  final file = await _protectsFile(report);
  final capture = await _blocksCapture(report);
  return await _protectsKeyboard(report) && file && capture;
}

Future<bool> _protectsFile(void Function(String, Object?) report) async {
  final folder = Directory.systemTemp.createTempSync('runtime_guard_start');
  try {
    final file = File('${folder.path}/secret')..createSync();
    final before = file.statSync().modeString();
    final isProtected = await _guard.protectFile(file.path);
    final after = file.statSync().modeString();
    report('protectFile', [isProtected, before, after]);
    return Platform.isWindows ? !isProtected : isProtected && before != after && after == 'rw-------';
  } finally {
    folder.deleteSync(recursive: true);
  }
}

Future<bool> _blocksCapture(void Function(String, Object?) report) async {
  if (!Platform.isWindows) return !await _guard.setScreenCaptureBlocked(true);
  // The window comes after the first frame.
  await _until(() => _guard.setScreenCaptureBlocked(false));
  final open = await _pixel();
  final isOn = await _guard.setScreenCaptureBlocked(true);
  final blocked = await _pixel();
  final isOff = await _guard.setScreenCaptureBlocked(false);
  // The picture says something only when this computer shows the window.
  final isSeen = open == '12AB34';
  report('setScreenCaptureBlocked', {'on': isOn, 'off': isOff, 'picture': isSeen ? blocked : 'not tested: $open'});
  return isOn && isOff && (!isSeen || blocked != open);
}

/// The color of one place in the window, in a picture that another program makes.
Future<String> _pixel() async {
  await Future<void>.delayed(const Duration(seconds: 1));
  return _powershell(
    r'Add-Type -AssemblyName System.Drawing; $picture = New-Object System.Drawing.Bitmap 1, 1; '
    r'[System.Drawing.Graphics]::FromImage($picture).CopyFromScreen(300, 300, 0, 0, $picture.Size); '
    r"'{0:X6}' -f ($picture.GetPixel(0, 0).ToArgb() -band 0xFFFFFF)",
  );
}

Future<bool> _protectsKeyboard(void Function(String, Object?) report) async {
  if (!Platform.isMacOS) return true;
  if (_isKeyboardTaken) {
    report('protected keyboard', 'not tested: another program has it on');
    return true;
  }
  final isActive = await _until(() async => WidgetsBinding.instance.lifecycleState == AppLifecycleState.resumed);
  if (!isActive) {
    // A computer with no user can keep the window in the background. Then the
    // widget must do nothing, and only the call is tested.
    // ignore: invalid_use_of_internal_member
    final setProtected = _guard.setKeyboardProtected;
    final values = [_isKeyboardProtected(), await setProtected(true), _isKeyboardProtected(), await setProtected(false), _isKeyboardProtected()];
    report('protected keyboard, window not active', values);
    return '$values' == '[0, true, 1, true, 0]';
  }
  await _until(() async => _isKeyboardProtected() == 1);
  final withFocus = _isKeyboardProtected();
  FocusManager.instance.primaryFocus?.unfocus();
  await _until(() async => _isKeyboardProtected() == 0);
  report('protected keyboard, with and without the focus', [withFocus, _isKeyboardProtected()]);
  return withFocus == 1 && _isKeyboardProtected() == 0;
}

/// The clipboard. It replaces the content of the clipboard of this computer.
Future<bool> copiesSensitive(void Function(String name, Object? value) report) async {
  const expiry = Duration(seconds: 20);
  Future<bool> copy(String text) => _until(() => _guard.copySensitive(text, expiry: expiry));
  if (Platform.isLinux) return !await _guard.copySensitive('a');
  Future<String?> readFormats() async => Platform.isWindows
      ? await _powershell('Add-Type -AssemblyName System.Windows.Forms; '
          "[System.Windows.Forms.Clipboard]::GetDataObject().GetFormats() -join ' '")
      : null;
  final time = Stopwatch()..start();
  // The first time, each command can take longer than the expiry.
  await _copyOutside();
  final before = [await _paste(), await readFormats(), time.elapsedMilliseconds];
  time.reset();

  final isCopied = await copy('runtime_guard_a');
  final copyTime = time.elapsedMilliseconds;
  final text = await _paste();
  final textTime = time.elapsedMilliseconds;
  final formats = await readFormats();
  await Future<void>.delayed(expiry + const Duration(seconds: 2));
  final afterExpiry = await _paste();

  await copy('runtime_guard_b');
  await _copyOutside();
  await Future<void>.delayed(expiry + const Duration(seconds: 2));
  final other = await _paste();
  final removesOther = await _guard.clearSensitiveCopy();

  await copy('runtime_guard_c');
  final isCleared = await _guard.clearSensitiveCopy();
  final afterClear = await _paste();
  report('copySensitive', {
    'before': before,
    'text': [isCopied, text],
    'milliseconds of the copy and of the read': [copyTime, textTime],
    'formats': formats,
    'after its time': afterExpiry,
    'later copy of another program': [other, removesOther],
    'clearSensitiveCopy': [isCleared, afterClear],
  });
  const marks = [
    'ExcludeClipboardContentFromMonitorProcessing', 'CanIncludeInClipboardHistory', 'CanUploadToCloudClipboard', //
  ];
  return isCopied &&
      text == 'runtime_guard_a' &&
      (formats == null || marks.every(formats.contains)) &&
      afterExpiry.isEmpty &&
      other == 'other' &&
      !removesOther &&
      isCleared &&
      afterClear.isEmpty;
}

Future<String> _paste() async => Platform.isWindows
    ? _powershell('Get-Clipboard -Raw')
    : (await Process.run('pbpaste', []).timeout(_programLimit)).stdout as String;

/// A question of the system to the user would stop the program. On Windows Arm64
/// the first answer of PowerShell can take one minute.
const Duration _programLimit = Duration(minutes: 3);

Future<void> _copyOutside() async {
  if (Platform.isWindows) {
    await _powershell("Set-Clipboard 'other'");
    return;
  }
  final process = await Process.start('pbcopy', []);
  process.stdin.write('other');
  await process.stdin.close();
  await process.exitCode;
}

/// `ThreatAction.close` must end the app with the exit code 0. When the app ends in
/// time, this function never returns. With [refuses], the app says no to a request
/// to close: only Windows asks it, and then ends it after 3 seconds.
Future<bool> closes(void Function(String name, Object? value) report, {required bool refuses}) async {
  final isAsked = refuses && Platform.isWindows;
  final listener = AppLifecycleListener(
    onExitRequested: () async {
      report('asked to close', null);
      return refuses ? AppExitResponse.cancel : AppExitResponse.exit;
    },
  );
  // Windows needs a window to close.
  await WidgetsBinding.instance.waitUntilFirstFrameRasterized;
  await Future<void>.delayed(const Duration(seconds: 1));

  Future<void> passes() async {
    stdout.writeln('START_APP_OK');
    await stdout.flush();
  }

  final isTooLate = Completer<bool>();
  await _guard.start(
    RuntimeGuardConfig(
      checks: const {Threat.timeSpoofing: ThreatAction.close},
      enforce: true,
      reasonStrengths: const {'clock_behind': ReasonStrength.strong},
      windows: const WindowsGuardConfig(closeApp: true),
      macos: const MacosGuardConfig(closeApp: true),
      linux: const LinuxGuardConfig(closeApp: true),
      beforeClose: (_) async {
        // The process ends in each case after 2 seconds, on Windows after 3, so this is shorter.
        final limit = isAsked ? 5000 : (Platform.isWindows ? 2800 : 1800);
        Timer(Duration(milliseconds: limit), () => isTooLate.complete(false));
        if (isAsked) {
          Timer(const Duration(milliseconds: 2500), passes);
        } else {
          await passes();
        }
      },
    ),
  );
  await _guard.setTrustedTime(DateTime.now().add(const Duration(days: 2)));
  final result = await isTooLate.future.timeout(const Duration(seconds: 20), onTimeout: () => false);
  listener.dispose();
  return result;
}

/// Ends the process as an error of native code does, so the system can keep its memory.
Future<bool> crashes() async {
  stdout.writeln('START_APP_CRASH');
  await stdout.flush();
  Process.killPid(pid, ProcessSignal.sigabrt);
  await Future<void>.delayed(const Duration(seconds: 10));
  return false;
}

/// One PowerShell for all commands. It ends with this app, which closes its input.
final Future<(IOSink, StreamIterator<String>)> _shell = () async {
  final process = await Process.start('powershell', ['-NoProfile', '-Command', '-']);
  unawaited(stderr.addStream(process.stderr));
  final lines = process.stdout.transform(systemEncoding.decoder).transform(const LineSplitter());
  return (process.stdin, StreamIterator(lines));
}();

/// Gives the output of [command], which must be one line.
Future<String> _powershell(String command) async {
  const end = 'runtime_guard_end';
  final (input, lines) = await _shell;
  input.writeln("$command; '$end'");
  await input.flush();
  final output = <String>[];
  while (await lines.moveNext().timeout(_programLimit)) {
    if (lines.current == end) return output.join('\n').trim();
    output.add(lines.current);
  }
  throw StateError('powershell ended: $output');
}

/// Tries [action] for 10 seconds.
Future<bool> _until(Future<bool> Function() action) async {
  for (var i = 0; i < 20; i++) {
    if (await action()) return true;
    await Future<void>.delayed(const Duration(milliseconds: 500));
  }
  return false;
}
