import 'windows_protections_io.dart' if (dart.library.js_interop) 'native_base_web.dart' as system;

/// The tests of a browser are compiled together, so the native code must not be in them.
void main() => system.main();
