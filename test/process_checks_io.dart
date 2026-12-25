import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/src/guard_config.dart';
import 'package:runtime_guard/src/linux_process.dart';
import 'package:runtime_guard/src/linux_process_rules.dart';
import 'package:runtime_guard/src/macos_process.dart';
import 'package:runtime_guard/src/macos_process_rules.dart';
import 'package:runtime_guard/src/messages.g.dart';
import 'package:runtime_guard/src/system_call.dart';
import 'package:runtime_guard/src/system_checks.dart';
import 'package:runtime_guard/src/system_checks_linux.dart';
import 'package:runtime_guard/src/system_checks_macos.dart';
import 'package:runtime_guard/src/system_checks_windows.dart';
import 'package:runtime_guard/src/tool_library.dart';
import 'package:runtime_guard/src/windows_native.dart';
import 'package:runtime_guard/src/windows_process.dart';
import 'package:runtime_guard/src/windows_process_rules.dart';

import 'answer_text.dart';
import 'process_usage.dart';

const _limit = Duration(seconds: 20);

void main() {
  tearDown(() => failingSystemCall = null);

  test('only the full known form of a file name is a tool', () {
    for (final name in [
      'frida-agent.dll', 'FRIDA-Agent.DLL', 'libfrida-agent-raw.dll', 'libfrida-gadget.so', 'frida-gadget-17.10.1-windows-x86_64.dll', 'frida-agent-64.so', //
      'frida-gadget.so', 'frida-agent.dylib', 'frida-agent-test.dylib', 'FridaGadget.dylib',
    ]) {
      expect(isToolLibrary(name), isTrue, reason: name);
    }
    for (final name in [
      'frida.dll', 'frida-agents.dll', 'my-frida-agent.dll', 'frida-agent.dll.txt', 'friday.dll', 'dbghelp.dll', //
      'substrate.dylib', 'frida-agent-a b.dll', 'frida-agent', '',
    ]) {
      expect(isToolLibrary(name), isFalse, reason: name);
    }
  });

  group('Windows', _windows);
  group('Linux', _linux);
  group('macOS', _macos);
}

void _windows() {
  test('a debugger is detected', () {
    expect(textOf(checkWindowsDebugger(isDebugged: true)), 'detected win_debugger');
    expect(textOf(checkWindowsDebugger(isDebugged: false)), 'clean');
  });

  test('a library is a tool by its name, a failed list is unknown, and a result has at most 10 names', () {
    String check(List<String>? names) => textOf(checkWindowsHooks(names, const []));
    expect(check(['app.exe', 'ntdll.dll', 'dbghelp.dll']), 'clean');
    expect(check(['app.exe', 'Frida-Agent.dll', 'Frida-Agent.dll']), 'detected win_tool_library:Frida-Agent.dll');
    expect(check(null), 'unknown win_library_list_unreadable');
    final many = checkWindowsHooks([for (var i = 0; i < 20; i++) 'frida-agent-$i.dll'], const []);
    expect(many.reasons, hasLength(10));
  });

  test('a library that Windows did not load is a sign, also next to a list that is not readable', () {
    String check(List<String>? names, List<String>? unlisted) => textOf(checkWindowsHooks(names, unlisted));
    expect(check(['app.exe'], ['']), 'detected win_unlisted_library');
    expect(check(['app.exe'], ['other.dll']), 'detected win_unlisted_library:other.dll');
    expect(check(null, ['frida-agent.dll']),
        'detected win_tool_library:frida-agent.dll win_unlisted_library:frida-agent.dll ?win_library_list_unreadable');
    expect(check(['frida-agent.dll'], null), 'detected win_tool_library:frida-agent.dll ?win_library_list_unreadable');
    expect(check(['app.exe'], null), 'unknown win_library_list_unreadable');
  });

  test('a library in memory tells its name, and other memory is no library', () {
    ByteData image({int magic = 0x20b, int exports = 0x300, String name = 'frida-agent.dll'}) => ByteData(0x500)
      ..setUint16(0, 0x5a4d, Endian.little)
      ..setUint32(60, 0x100, Endian.little)
      ..setUint32(0x100, 0x4550, Endian.little)
      ..setUint16(0x100 + 24, magic, Endian.little)
      ..setUint32(0x100 + 136, exports, Endian.little)
      ..setUint32(0x300 + 12, 0x400, Endian.little)
      ..buffer.asUint8List().setAll(0x400, name.codeUnits);
    String? nameOf(ByteData bytes) => nameOfLibraryInMemory((offset, length) =>
        offset + length > bytes.lengthInBytes ? null : ByteData.sublistView(bytes, offset, offset + length));
    expect(nameOf(image()), 'frida-agent.dll');
    expect(nameOf(image(exports: 0)), '');
    expect(nameOf(image(exports: 0xffffff)), '', reason: 'a place outside the memory');
    expect(nameOf(image(magic: 0x10b)), '', reason: 'a library for 32 bits');
    expect(nameOf(image(name: r'C:\Users\a\b.dll')), '', reason: 'never a path');
    expect(nameOf(image()..setUint32(0, 0x464c457f, Endian.little)), isNull, reason: 'app.so has the format ELF');
    expect(nameOf(image()..setUint32(60, 0xffffffff, Endian.little)), isNull);
    expect(nameOf(image()..setUint32(0x100, 0, Endian.little)), isNull);
    expect(nameOf(ByteData(2)), isNull);
  });

  group('on a real computer', () {
    String hooks() => textOf(checkWindowsHooks(readWindowsLibraries(), readUnlistedWindowsLibraries()));

    test('a copy of a library in memory with code is found, and only while it is there', () {
      final kernel32 = DynamicLibrary.open('kernel32.dll');
      final allocate = kernel32.lookupFunction<Pointer<Uint8> Function(IntPtr, Size, Uint32, Uint32),
          Pointer<Uint8> Function(int, int, int, int)>('VirtualAlloc');
      final protect = kernel32.lookupFunction<Int32 Function(Pointer<Uint8>, Size, Uint32, Pointer<Uint32>),
          int Function(Pointer<Uint8>, int, int, Pointer<Uint32>)>('VirtualProtect');
      final free = kernel32.lookupFunction<Int32 Function(Pointer<Uint8>, Size, Uint32),
          int Function(Pointer<Uint8>, int, int)>('VirtualFree');
      final handle = kernel32.lookupFunction<Pointer<Uint8> Function(Pointer<Uint16>),
          Pointer<Uint8> Function(Pointer<Uint16>)>('GetModuleHandleW');
      withMemory((memory) {
        final loaded = handle(memory.wide('kernel32.dll'));
        final header = loaded + (loaded + 60).cast<Uint32>().value;
        final size = (header + 80).cast<Uint32>().value; // SizeOfImage
        final copy = allocate(0, size, 0x3000, 0x04);
        try {
          final regionStart = (header + 136).cast<Uint32>().value;
          copy.asTypedList(4096).setAll(0, loaded.asTypedList(4096));
          (copy + regionStart).asTypedList(4096).setAll(0, (loaded + regionStart).asTypedList(4096));
          final name = (loaded + regionStart + 12).cast<Uint32>().value;
          (copy + name).asTypedList(64).setAll(0, (loaded + name).asTypedList(64));
          expect(hooks(), 'clean', reason: 'only data');
          expect(protect(copy + 4096, 4096, 0x20, memory<Uint32>(4)), isNot(0));
          expect(hooks(), 'detected win_unlisted_library:KERNEL32.dll');
          failingSystemCall = 'ReadProcessMemory';
          expect(hooks(), 'unknown win_library_list_unreadable');
        } finally {
          failingSystemCall = null;
          free(copy, 0, 0x8000);
        }
      });
      expect(hooks(), 'clean');
    });

    test('the list has the program and the libraries of the system, with no path', () {
      final names = readWindowsLibraries()!.map((name) => name.toLowerCase());
      expect(names, containsAll([Platform.resolvedExecutable.split(r'\').last.toLowerCase(), 'ntdll.dll', 'kernel32.dll']));
      expect(names, everyElement(isNot(contains(r'\'))));
    });

    test('a library with the name of a tool is found', () {
      final folder = Directory.systemTemp.createTempSync('runtime_guard_hooks');
      final file = File(r'C:\Windows\System32\version.dll').copySync('${folder.path}\\frida-gadget.dll');
      final library = DynamicLibrary.open(file.path);
      try {
        expect(hooks(), 'detected win_tool_library:frida-gadget.dll');
      } finally {
        library.close();
        folder.deleteSync(recursive: true);
      }
      expect(hooks(), 'clean');
    });

    test('a failure of each call is unknown or an error, never clean, and leaves nothing open', () {
      final handles = openHandles();
      for (var i = 0; i < 20; i++) {
        for (final name in ['K32EnumProcessModulesEx', 'GetModuleFileNameW']) {
          failingSystemCall = name;
          expect(hooks(), 'unknown win_library_list_unreadable', reason: name);
        }
        failingSystemCall = 'VirtualQuery';
        expect(hooks(), 'unknown win_library_list_unreadable');
        failingSystemCall = 'LocalAlloc';
        expect(readWindowsLibraries, throwsA(isA<OutOfMemoryError>()));
        expect(readUnlistedWindowsLibraries, throwsA(isA<OutOfMemoryError>()));
      }
      expect(openHandles() - handles, lessThan(20));
    });

    test('this program is clean', () async {
      final checks = WindowsChecks(const WindowsGuardConfig(checks: {Threat.debug, Threat.hooks}));
      expect(textOf(await checks.check(Threat.debug, limit: _limit)), 'clean');
      expect(textOf(await checks.check(Threat.hooks, limit: _limit)), 'clean');
    });
  }, skip: Platform.isWindows ? false : 'needs Windows');
}

const _first = 'pid:[4026531836]';

String _status(Object tracer) => 'Name:\tapp\nPid:\t12\nPPid:\t1\nTracerPid:\t$tracer\nUid:\t1000\n';

const _mapsLines = '''
55d0c0000000-55d0c0010000 r-xp 00000000 08:01 1234                       /home/a/My App/app name
7f0000000000-7f0000010000 r--p 00000000 08:01 1235                       /usr/lib/libgtk-3.so.0
7f0000020000-7f0000030000 r-xp 00000000 08:01 1236                       /tmp/old lib.so (deleted)
7f0000040000-7f0000050000 rw-p 00000000 00:00 0 
7ffd00000000-7ffd00021000 rw-p 00000000 00:00 0                          [stack]
7ffd00050000-7ffd00052000 r-xp 00000000 00:00 0                          [vdso]
''';

void _linux() {
  test('a tracer has one answer for each number, namespace and sandbox', () {
    String check(int? tracer, String? namespace, [LinuxSandbox sandbox = LinuxSandbox.none]) =>
        textOf(checkLinuxTracer((tracer: tracer, namespace: namespace, sandbox: sandbox)));
    for (final sandbox in LinuxSandbox.values) {
      for (final namespace in [_first, 'pid:[4026532555]', null]) {
        // An ignored tracer gives the answer of the same app with no tracer.
        final (:state, :reasons) = checkLinuxTracer((tracer: 0, namespace: namespace, sandbox: sandbox));
        expect(check(7, namespace, sandbox),
            ['detected linux_tracer', for (final reason in reasons) '${restMarks[state]}$reason'].join(' '));
        expect(check(null, namespace, sandbox), 'unknown linux_status_unreadable');
      }
      expect(check(0, 'pid:[4026532555]', sandbox), 'notSupported linux_tracer_hidden_by_sandbox');
    }
    expect(check(0, _first), 'clean');
    // A Snap has the namespace of the system. Only the read can be refused there.
    expect(check(0, _first, LinuxSandbox.snap), 'clean');
    expect(check(0, _first, LinuxSandbox.flatpak), 'notSupported linux_tracer_hidden_by_sandbox');
    expect(check(0, null), 'unknown linux_namespace_unreadable');
    expect(check(0, null, LinuxSandbox.snap), 'notSupported linux_tracer_hidden_by_sandbox');
    expect(check(0, null, LinuxSandbox.flatpak), 'notSupported linux_tracer_hidden_by_sandbox');
  });

  test('the number of the tracer is read only from its own line', () {
    expect(linuxTracerOf(_status(0)), 0);
    expect(linuxTracerOf(_status(4711)), 4711);
    for (final text in ['', 'Name:\tTracerPid:\t0\n', _status('x'), _status(''), _status('-1'), 'TracerPid:\t']) {
      expect(linuxTracerOf(text), isNull, reason: text);
    }
  });

  test('the names of the memory list have no path and no mark', () {
    expect(linuxLibrariesOf(_mapsLines), {'app name', 'libgtk-3.so.0', 'old lib.so', '[stack]', '[vdso]'});
    expect(linuxLibrariesOf('a-b r-xp 0 00:01 9    /memfd:frida-agent-64.so (deleted)'), {'frida-agent-64.so'});
    for (final text in ['', '\n', 'text', '7f00-7f01 rw-p 0 00:00 0 ']) {
      expect(linuxLibrariesOf(text), isEmpty, reason: text);
    }
  });

  test('a hook tool has one answer for each list, and one failed list is never clean', () {
    String check(Iterable<String>? libraries, Iterable<String>? threads) =>
        textOf(checkLinuxHooks((libraries: libraries?.toSet(), threads: threads?.toSet())));
    const libraries = ['app', 'libc.so.6'];
    // A normal GTK app has these threads.
    const threads = ['app', 'gmain', 'gdbus', 'pool-spawner', 'friday'];
    expect(check(libraries, threads), 'clean');
    expect(check([...libraries, 'frida-agent-64.so'], threads), 'detected linux_hook_library:frida-agent-64.so');
    expect(check(libraries, [...threads, 'gum-js-loop']), 'detected linux_hook_thread:gum-js-loop');
    // Linux keeps 15 characters of a name.
    expect(check(null, ['frida-eternal-a']), 'detected linux_hook_thread:frida-eternal-a ?linux_maps_unreadable');
    expect(check(['frida-gadget.so'], null), 'detected linux_hook_library:frida-gadget.so ?linux_threads_unreadable');
    expect(check(null, threads), 'unknown linux_maps_unreadable');
    expect(check(libraries, null), 'unknown linux_threads_unreadable');
    expect(check(null, null), 'unknown linux_maps_unreadable linux_threads_unreadable');
    final many = checkLinuxHooks((
      libraries: {for (var i = 0; i < 20; i++) 'frida-agent-$i.so'},
      threads: {for (var i = 0; i < 20; i++) 'frida-$i'},
    ));
    expect(many.reasons, hasLength(10));
  });

  group('with files', () {
    late Directory folder;
    setUp(() => folder = Directory(Directory.systemTemp.createTempSync('runtime_guard_proc').resolveSymbolicLinksSync()));
    tearDown(() => folder.deleteSync(recursive: true));

    test('the tracer comes from the three reads, and a failed read is null', () {
      final status = File('${folder.path}/status');
      final namespace = Link('${folder.path}/pid');
      final info = File('${folder.path}/flatpak-info');
      final program = File('${folder.path}/snap/app/12/app')..createSync(recursive: true);
      LinuxTracer read([Map<String, String> environment = const {}]) => readLinuxTracer(
            program.path,
            environment: environment,
            status: status.path,
            threads: '${folder.path}/task',
            namespace: namespace.path,
            flatpakInfo: info.path,
          );
      expect(read(), (tracer: null, namespace: null, sandbox: LinuxSandbox.none));
      status.writeAsStringSync(_status(0));
      namespace.createSync(_first);
      // The list of the threads is not readable, or no thread of it.
      expect(read(), (tracer: null, namespace: _first, sandbox: LinuxSandbox.none));
      Directory('${folder.path}/task/9').createSync(recursive: true);
      expect(read().tracer, isNull);
      // A tool can trace one thread, and a thread can end after the list.
      File('${folder.path}/task/12/status')
        ..createSync(recursive: true)
        ..writeAsStringSync(_status(0));
      expect(read(), (tracer: 0, namespace: _first, sandbox: LinuxSandbox.none));
      File('${folder.path}/task/13/status')
        ..createSync(recursive: true)
        ..writeAsStringSync(_status(4711));
      expect(read().tracer, 4711);
      expect(read({'SNAP': '${folder.path}/snap/app/12'}).sandbox, LinuxSandbox.snap);
      // A Snap that started this program gives it its values.
      Directory('${folder.path}/other').createSync();
      expect(read({'SNAP': '${folder.path}/other'}).sandbox, LinuxSandbox.none);
      info.createSync();
      expect(read({'SNAP': '${folder.path}/snap/app/12'}).sandbox, LinuxSandbox.flatpak);
    });

    test('a thread that ended is left out, and a list with no thread is null', () {
      final maps = File('${folder.path}/maps')..writeAsBytesSync([...utf8.encode(_mapsLines), 0xff, 0x0a]);
      final threads = Directory('${folder.path}/task');
      LinuxCode read() => readLinuxCode(maps: maps.path, threads: threads.path);
      expect(read().threads, isNull);
      threads.createSync();
      Directory('${threads.path}/9').createSync();
      expect(read().threads, isNull);
      File('${threads.path}/12/comm')
        ..createSync(recursive: true)
        ..writeAsStringSync('gum-js-loop\n');
      final code = read();
      expect(code.threads, {'gum-js-loop'});
      expect(code.libraries, contains('libgtk-3.so.0'));
      maps.writeAsStringSync('');
      expect(read().libraries, isNull);
      maps.deleteSync();
      expect(read().libraries, isNull);
    });
  }, skip: Platform.isWindows ? 'needs the paths of Linux' : false);

  group('on a real computer', () {
    test('the lists have this program', () {
      final code = readLinuxCode();
      expect(code.libraries, contains(Platform.resolvedExecutable.split('/').last));
      expect(code.threads, isNotEmpty);
    });

    test('this program is clean, or a container hides the answer', () async {
      final checks = LinuxChecks(const LinuxGuardConfig(checks: {Threat.debug, Threat.hooks}));
      expect(
        textOf(await checks.check(Threat.debug, limit: _limit)),
        Link('/proc/self/ns/pid').targetSync() == _first ? 'clean' : 'notSupported linux_tracer_hidden_by_sandbox',
      );
      expect(textOf(await checks.check(Threat.hooks, limit: _limit)), 'clean');
    });
  }, skip: Platform.isLinux ? false : 'needs Linux');
}

/// The answer of `sysctl` for a process.
Uint8List _process({int flags = 0, int id = 12}) => Uint8List(648)
  ..buffer.asByteData().setInt32(32, flags, Endian.host)
  ..buffer.asByteData().setInt32(40, id, Endian.host);

Uint8List _region(int address, int size, {int protection = 5, String path = ''}) {
  final bytes = Uint8List(1272);
  final data = bytes.buffer.asByteData()
    ..setUint32(0, protection, Endian.host)
    ..setUint64(80, address, Endian.host)
    ..setUint64(88, size, Endian.host);
  bytes.setAll(248, utf8.encode(path));
  expect(data.lengthInBytes, 1272);
  return bytes;
}

/// Gives the first region that ends after the address, as macOS does.
MacCode? _collect(List<Uint8List> regions) => collectMacCode((address) {
      for (final region in regions) {
        final data = region.buffer.asByteData();
        if (data.getUint64(80, Endian.host) + data.getUint64(88, Endian.host) > address) return region;
      }
      return null;
    });

const _app = '/Applications/My App.app/Contents';

void _macos() {
  test('a debugger has one answer for each pair of values', () {
    String check(bool? isTraced, bool? wasDebugged) =>
        textOf(checkMacDebugger((isTraced: isTraced, wasDebugged: wasDebugged)));
    expect(check(false, false), 'clean');
    expect(check(true, true), 'detected mac_traced mac_was_debugged');
    expect(check(true, null), 'detected mac_traced ?mac_process_info_unavailable');
    expect(check(false, true), 'detected mac_was_debugged');
    expect(check(null, true), 'detected mac_was_debugged ?mac_process_info_unavailable');
    expect(check(null, false), 'unknown mac_process_info_unavailable');
    expect(check(false, null), 'unknown mac_process_info_unavailable');
    expect(check(null, null), 'unknown mac_process_info_unavailable');
  });

  test('the answer of macOS counts only with its full size and the own process', () {
    expect(isTracedIn(_process(), 648, 12), isFalse);
    expect(isTracedIn(_process(flags: 0x800), 648, 12), isTrue);
    expect(isTracedIn(_process(flags: 0x7ffff7ff), 648, 12), isFalse);
    // macOS gives no error and the size 0 for a process that is not there.
    expect(isTracedIn(_process(), 0, 12), isNull);
    expect(isTracedIn(_process(), 640, 12), isNull);
    expect(isTracedIn(_process(id: 13), 648, 12), isNull);
  });

  test('the list of the code has each file one time, and memory with no file', () {
    final code = _collect([
      _region(0x1000, 0x1000, path: '$_app/MacOS/app'),
      _region(0x2000, 0x1000, path: '$_app/MacOS/app'),
      _region(0x3000, 0x1000, protection: 3, path: '/private/tmp/data'),
      _region(0x5000, 0x1000, protection: 3),
      _region(0x9000, 0x1000, path: '/private/tmp/Grüße lib.dylib'),
    ])!;
    expect(code.paths, ['$_app/MacOS/app', '/private/tmp/Grüße lib.dylib']);
    expect(code.hasUnnamed, isFalse);
    expect(_collect([_region(0x1000, 0x1000, path: '/a'), _region(0x2000, 0x1000)])!.hasUnnamed, isTrue);
  });

  test('a list with no code, with no end or that goes back is null', () {
    expect(collectMacCode((_) => null), isNull);
    expect(_collect([_region(0x1000, 0x1000, protection: 3, path: '/a')]), isNull);
    expect(collectMacCode((_) => _region(0x1000, 0x1000, path: '/a')), isNull);
    expect(collectMacCode((address) => _region(address, 1, path: '/a')), isNull);
    expect(collectMacCode((address) => _region(address, 0, path: '/a')), isNull);
  });

  group('the code', () {
    String check(
      List<String>? paths, {
      bool hasUnnamed = false,
      bool checksMemory = true,
      bool hasInsertVariable = false,
      List<String> allowed = const [],
    }) =>
        textOf(checkMacCode(
          paths == null ? null : (paths: ['$_app/MacOS/app', ...paths], hasUnnamed: hasUnnamed),
          program: 'app',
          allowedLibraries: allowed,
          hasInsertVariable: hasInsertVariable,
          checksMemory: checksMemory,
        ));

    test('of the app and of the system is clean', () {
      expect(
        check([
          '$_app/Frameworks/App.framework/Versions/A/App', '/System/Library/a', '/usr/lib/libobjc-trampolines.dylib', //
          '/Library/Apple/usr/lib/a.dylib', '/private/var/db/oah/a', '/usr/libexec/rosetta/runtime',
        ]),
        'clean',
      );
    });

    test('from another place has its file name and never its path', () {
      const other = '/Users/a/other.dylib';
      expect(check([other]), 'detected mac_library_outside_app:other.dylib');
      expect(check(['/usr/local/lib/a.dylib']), 'detected mac_library_outside_app:a.dylib');
      expect(check(['/Applications/My App.app.evil/a.dylib']), 'detected mac_library_outside_app:a.dylib');
      expect(check([other], allowed: ['other.dylib']), 'clean');
      expect(check([for (var i = 0; i < 20; i++) '/tmp/$i.dylib']).split(' '), hasLength(11));
    });

    test('with the name of a tool is found in each place, also when the name is permitted', () {
      for (final folder in ['$_app/Frameworks', '/usr/lib', '/private/tmp']) {
        expect(
          check(['$folder/frida-agent.dylib'], allowed: ['frida-agent.dylib']),
          'detected mac_hook_tool:frida-agent.dylib',
        );
      }
    });

    test('with no file counts only where a clean app has none', () {
      expect(check([], hasUnnamed: true), 'detected mac_unnamed_executable_memory');
      expect(check([], hasUnnamed: true, checksMemory: false), 'clean');
    });

    test('that could not be read is unknown, but the variable still counts', () {
      expect(check(null), 'unknown mac_library_list_unreadable');
      expect(check(null, hasInsertVariable: true),
          'detected mac_library_insert_variable ?mac_library_list_unreadable');
      expect(check([], hasInsertVariable: true), 'detected mac_library_insert_variable');
    });

    test('is not judged when the program itself is not in the list', () {
      String unknown(List<String> paths) => textOf(checkMacCode(
            (paths: paths, hasUnnamed: false),
            program: 'app',
            allowedLibraries: const [],
            hasInsertVariable: false,
            checksMemory: true,
          ));
      expect(unknown(['/tmp/other.dylib']), 'unknown mac_library_list_unreadable');
      expect(unknown(['/tmp/frida-agent.dylib']),
          'detected mac_hook_tool:frida-agent.dylib ?mac_library_list_unreadable');
    });

    test('of an app that somebody moved while it runs is still its own', () {
      const moved = '/Users/a/.Trash/My App 10.11.12.app/Contents';
      final answer = checkMacCode(
        (paths: ['$moved/MacOS/app', '$moved/Frameworks/App.framework/Versions/A/App'], hasUnnamed: false),
        program: 'app',
        allowedLibraries: const [],
        hasInsertVariable: false,
        checksMemory: true,
      );
      expect(textOf(answer), 'clean');
    });
  });

  group('on a real Mac', () {
    test('no debugger is attached, and the list has this program', () {
      expect(readMacDebugger(), (isTraced: false, wasDebugged: false));
      final code = readMacCode()!;
      expect(code.paths, contains(File(Platform.resolvedExecutable).resolveSymbolicLinksSync()));
    });

    test('a failure of each call is unknown or an error, never clean', () {
      for (final (name, traced, debugged) in [
        ('sysctl', null, false),
        ('SecCodeCopySelf', false, null),
        ('SecCodeCopySigningInformation', false, null),
        ('CFDictionaryGetValue', false, null),
        ('CFNumberGetValue', false, null),
      ]) {
        failingSystemCall = name;
        expect(readMacDebugger(), (isTraced: traced, wasDebugged: debugged), reason: name);
      }
      failingSystemCall = 'proc_pidinfo';
      expect(readMacCode(), isNull);
      failingSystemCall = 'calloc';
      expect(readMacCode, throwsA(isA<OutOfMemoryError>()));
      expect(readMacDebugger, throwsA(isA<OutOfMemoryError>()));
    });

    test('the checks answer, and a test program with a JIT has no memory reason', () async {
      final checks = MacosChecks(const MacosGuardConfig(checks: {Threat.debug, Threat.hooks}));
      expect(textOf(await checks.check(Threat.debug, limit: _limit)), 'clean');
      expect(textOf(await checks.check(Threat.hooks, limit: _limit)), 'clean');
    });

    test('a library outside the app is found, also after somebody moves or deletes its file', () {
      final folder = Directory(Directory.systemTemp.createTempSync('runtime_guard_hooks').resolveSymbolicLinksSync());
      addTearDown(() => folder.deleteSync(recursive: true));
      final source = File('${folder.path}/a.c')..writeAsStringSync('int runtime_guard_test(void) { return 1; }');
      final file = '${folder.path}/frida-agent-test.dylib';
      final build = Process.runSync('clang', ['-dynamiclib', '-o', file, source.path]);
      expect(build.exitCode, 0, reason: '${build.stderr}');
      final library = DynamicLibrary.open(file);
      addTearDown(library.close);
      expect(readMacCode()!.paths, contains(file));
      File(file).renameSync('${folder.path}/other.dylib');
      expect(readMacCode()!.paths, contains('${folder.path}/other.dylib'));
      File('${folder.path}/other.dylib').deleteSync();
      // An update deletes the files of a running app, and they must not look like code with no file.
      expect(readMacCode()!.paths, contains('${folder.path}/other.dylib'));
    });
  }, skip: Platform.isMacOS ? false : 'needs macOS');
}
