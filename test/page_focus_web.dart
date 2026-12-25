import 'dart:js_interop';

import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/runtime_guard.dart';
import 'package:runtime_guard/src/page_focus_web.dart';

@JS('eval')
external void _run(String code);

void main() {
  tearDown(() => _run("document.getElementById('pay')?.remove()"));

  void addFrame() => _run("document.body.insertAdjacentHTML('beforeend', '<iframe id=\"pay\"></iframe>');"
      "document.getElementById('pay').focus()");

  test('only a frame with the focus counts', () {
    expect(isFrameFocused, isFalse);
    addFrame();
    expect(isFrameFocused, isTrue);
    _run("document.getElementById('pay').blur()");
    expect(isFrameFocused, isFalse);
  });

  testWidgets('the cover does not come when the user clicks into a frame of the page', (tester) async {
    await tester.pumpWidget(const Directionality(
      textDirection: TextDirection.ltr,
      child: RuntimeGuardScope(coverWhenInactive: true, child: Text('app content')),
    ));
    addFrame();
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    await tester.pump();
    expect(find.text('app content').hitTestable(), findsOneWidget);

    // A browser can tell the page first and give the focus to the frame after it.
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    _run("document.getElementById('pay').blur()");
    await tester.pump();
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    _run("document.getElementById('pay').focus()");
    await tester.pump();
    expect(find.text('app content').hitTestable(), findsOneWidget);

    // Another tab: the page is not on the screen.
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await tester.pump();
    expect(find.text('app content').hitTestable(), findsOneWidget);
  });
}
