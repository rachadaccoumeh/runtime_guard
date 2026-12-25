import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/src/page_storage_io.dart';

void main() {
  test('a system with no page has no shared value', () async {
    writePageValue('active', '1');
    expect(readPageValue('active'), isNull);
  });
}
