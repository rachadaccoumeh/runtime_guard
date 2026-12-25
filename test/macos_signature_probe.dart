import 'dart:convert';
import 'dart:io';

import 'package:runtime_guard/src/macos_signature.dart';

/// Prints the signature of the Dart VM, which Google signs with a Developer ID. The
/// arguments are pairs of the name of a [MacRequirement] and its text.
void main(List<String> arguments) {
  final signature = readMacSignature({
    for (var i = 0; i < arguments.length; i += 2) MacRequirement.values.byName(arguments[i]): arguments[i + 1],
  });
  stdout.write(jsonEncode({
    'validity': signature.validity,
    'answers': {for (final MapEntry(:key, :value) in signature.answers.entries) key.name: value},
    'team': signature.info?.team,
    'flags': signature.info?.flags,
    'allowsDebugger': signature.info?.allowsDebugger,
    'allowsLibraries': signature.info?.allowsLibraries,
  }));
}
