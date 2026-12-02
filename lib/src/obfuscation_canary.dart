/// A class that Dart obfuscation renames.
class _ObfuscationCanary {}

/// True when the Dart code of this build is obfuscated
/// (`--obfuscate --split-debug-info`).
bool isDartCodeObfuscated() => '$_ObfuscationCanary' != '_ObfuscationCanary';
