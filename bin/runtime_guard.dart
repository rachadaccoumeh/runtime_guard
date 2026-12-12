/// The asset transformer of runtime_guard. Flutter runs it at each build
/// for an asset that names `runtime_guard` in `transformers`:
///
/// ```yaml
/// flutter:
///   assets:
///     - path: secrets.env
///       transformers:
///         - package: runtime_guard
/// ```
///
/// It reads the `KEY=value` file at `--input` and writes the encrypted
/// file to `--output`. An error stops the build.
library;

import 'dart:io';

import 'package:runtime_guard/src/secrets_file.dart';

void main(List<String> args) {
  final input = _option(args, 'input');
  final output = _option(args, 'output');
  if (input == null || output == null) {
    _fail('use it as a Flutter asset transformer (--input and --output are necessary).');
    return;
  }
  try {
    File(output).writeAsBytesSync(sealSecrets(parseEnv(File(input).readAsStringSync())));
  } on FormatException catch (error) {
    _fail(error.message);
  } on FileSystemException catch (error) {
    _fail('${error.path}: ${error.message}');
  }
}

/// Reads `--name=value` or `--name value`.
String? _option(List<String> args, String name) {
  for (var i = 0; i < args.length; i++) {
    if (args[i].startsWith('--$name=')) return args[i].substring(name.length + 3);
    if (args[i] == '--$name' && i + 1 < args.length) return args[i + 1];
  }
  return null;
}

void _fail(String message) {
  stderr.writeln('runtime_guard: $message');
  exitCode = 1;
}
