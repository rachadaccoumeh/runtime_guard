import 'check_build_io.dart' if (dart.library.js_interop) 'native_base_web.dart' as command;

/// The tests of a browser are compiled together, and a browser cannot load a file of `bin`.
void main() => command.main();
