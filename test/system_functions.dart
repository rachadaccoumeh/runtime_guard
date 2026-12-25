import 'dart:io';

final RegExp _native = RegExp(r"(?:symbol: |lookupFunction<[^;]*?>\(\s*)r?'([\w$]+)'");
final RegExp _browser = RegExp(r"@JS\('([\w.]+)'\)");
final RegExp _file = RegExp(r"'(/(?:(?:proc|etc|sys|run|app)/[^']+|\.(?:flatpak-info|dockerenv)))'");

/// Each function and each file of a desktop system or of the browser that the
/// Dart code names, with its system.
Map<String, String> systemFunctions() => {
      for (final file in Directory('lib').listSync(recursive: true).whereType<File>())
        for (final pattern in [_native, _browser, _file])
          for (final match in pattern.allMatches(file.readAsStringSync())) match[1]!: _systemOf(file),
    };

String _systemOf(File file) {
  final name = file.uri.pathSegments.last;
  final systems = [
    for (final MapEntry(:key, :value)
        in const {'windows': 'Windows', 'linux': 'Linux', 'macos': 'macOS', 'web': 'Web'}.entries)
      if (name.contains(key)) value,
  ];
  return systems.isEmpty ? throw StateError('no system in $name') : systems.join(', ');
}
