/// A class that Dart obfuscation renames.
class _ObfuscationCanary {}

/// The name of the class in this build. A web release build gives `minified:` and
/// some letters.
String get canaryName => '$_ObfuscationCanary';

/// True when the Dart code of this build is obfuscated
/// (`--obfuscate --split-debug-info`).
bool isDartCodeObfuscated() => canaryName != '_ObfuscationCanary';
