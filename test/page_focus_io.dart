import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/src/page_focus_io.dart';

void main() => test('a desktop app has no frame of a browser', () => expect(isFrameFocused, isFalse));
