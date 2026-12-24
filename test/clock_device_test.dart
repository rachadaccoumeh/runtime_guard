import 'clock_device_io.dart' if (dart.library.js_interop) 'clock_device_web.dart' as system;

/// The tests of a browser are compiled together, so the native code must not be in them.
void main() => system.main();
