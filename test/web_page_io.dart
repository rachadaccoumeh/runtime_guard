import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/runtime_guard.dart';
import 'package:runtime_guard/src/page_storage_io.dart';

void main() {
  test('a system with no page has no fact, no print rule and no shared value', () async {
    TestWidgetsFlutterBinding.ensureInitialized();
    final guard = RuntimeGuard.instance;
    expect(await guard.systemFacts(SystemFact.values.toSet()), isEmpty);
    expect(await guard.setPrintHidden(true), isFalse);
    writePageValue('active', '1');
    expect(readPageValue('active'), isNull);
  });
}
