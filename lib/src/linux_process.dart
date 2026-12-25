import 'dart:convert';
import 'dart:io';

import 'linux_package.dart';

// Reads the tracer, the libraries and the threads of the running Linux app, never of
// another process. The rules are in linux_process_rules.dart. No Flutter import, so that
// tool/soak can compile it.

/// The package systems that can hide a debugger from the app.
enum LinuxSandbox {
  /// Flatpak. It gives the app its own process numbers.
  flatpak,

  /// Snap. It can refuse a read.
  snap,

  /// None of them.
  none,
}

/// The number of the process that traces the app, 0 for none, and the namespace of the
/// process numbers. Null for a failed read.
typedef LinuxTracer = ({int? tracer, String? namespace, LinuxSandbox sandbox});

/// Reads who traces this process. A tool can also trace only one thread. [program] is the main program, a path with no links.
LinuxTracer readLinuxTracer(
  String program, {
  required Map<String, String> environment,
  String status = '/proc/self/status',
  String threads = '/proc/self/task',
  String namespace = '/proc/self/ns/pid',
  String flatpakInfo = '/.flatpak-info',
}) {
  final text = readLinuxText(status);
  final tracer = text == null ? null : linuxTracerOf(text);
  return (
    tracer: tracer == 0 ? _threadTracer(threads) : tracer,
    namespace: _orNull(Link(namespace).targetSync),
    sandbox: linuxSandboxOf(program, environment: environment, flatpakInfo: flatpakInfo),
  );
}

/// The package system that runs the main program [program].
LinuxSandbox linuxSandboxOf(
  String program, {
  required Map<String, String> environment,
  String flatpakInfo = '/.flatpak-info',
}) =>
    File(flatpakInfo).existsSync()
        ? LinuxSandbox.flatpak
        : snapFolderOf(program, environment) != null
            ? LinuxSandbox.snap
            : LinuxSandbox.none;

/// The process that traces a thread in [threads], or 0. A thread can end after the list, but
/// null when no thread was readable.
int? _threadTracer(String threads) {
  final tracers = [
    for (final thread in _orNull(Directory(threads).listSync) ?? const <FileSystemEntity>[])
      ?linuxTracerOf(readLinuxText('${thread.path}/status') ?? ''),
  ];
  return tracers.where((tracer) => tracer != 0).firstOrNull ?? tracers.firstOrNull;
}

/// The number in the line `TracerPid` of [status], or null.
int? linuxTracerOf(String status) =>
    int.tryParse(RegExp(r'^TracerPid:\t(\d+)$', multiLine: true).firstMatch(status)?[1] ?? '');

/// The names of the libraries and of the threads of the app. Null for a list that could
/// not be read.
typedef LinuxCode = ({Set<String>? libraries, Set<String>? threads});

/// Reads the libraries and the threads of this process.
LinuxCode readLinuxCode({String maps = '/proc/self/maps', String threads = '/proc/self/task'}) => (
      libraries: _notEmpty(() => linuxLibrariesOf(_read(maps))),
      threads: _notEmpty(
        () => {
          for (final thread in Directory(threads).listSync())
            // A thread can end after the list.
            ?readLinuxText('${thread.path}/comm')?.trimRight(),
        },
      ),
    );

/// The file names in the memory list [maps], with no path. A name in `[]` is not a file.
Set<String> linuxLibrariesOf(String maps) => {
      for (final line in const LineSplitter().convert(maps))
        // The address, the rights, the place in the file, the device, the number, the path.
        if (RegExp(r'^\S+ \S+ \S+ \S+ \d+ +(\S.*)$').firstMatch(line)?[1] case final path?)
          linuxFileName(path),
    };

/// The file name of a [path] in a memory list, with no mark of Linux.
String linuxFileName(String path) =>
    path.split('/').last.replaceFirst(RegExp(r' \(deleted\)$'), '').replaceFirst(RegExp('^memfd:'), '');

/// The text of the file at [path], or null when it cannot be read.
String? readLinuxText(String path) => _orNull(() => _read(path));

/// A path can have bytes that are no UTF-8.
String _read(String path) => utf8.decode(File(path).readAsBytesSync(), allowMalformed: true);

/// Each process has a library and a thread, so an empty list is a failed read.
Set<String>? _notEmpty(Set<String> Function() read) => switch (_orNull(read)) {
      final names? when names.isNotEmpty => names,
      _ => null,
    };

T? _orNull<T>(T Function() read) {
  try {
    return read();
  } on FileSystemException {
    return null;
  }
}
