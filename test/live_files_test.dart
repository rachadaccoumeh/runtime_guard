@TestOn('!windows')
library;

import 'package:flutter_test/flutter_test.dart';

import 'live_files_io.dart' if (dart.library.js_interop) 'native_base_web.dart' as system;

/// The tests of a browser are compiled together, so dart:io must not be in them.
void main() => system.main();
