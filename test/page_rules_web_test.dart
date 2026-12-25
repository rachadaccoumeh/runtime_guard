import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/runtime_guard.dart';
import 'package:runtime_guard/src/page_rules_web.dart';
import 'package:runtime_guard/src/system_checks.dart';

const _shop = 'https://shop.example';
const _clean = (state: CheckState.clean, reasons: <String>[]);

/// A record compares its list by identity, so the tests compare a text.
Matcher _is(CheckState state, [List<String> reasons = const []]) => predicate<SystemAnswer>(
      (answer) => answer.state == state && '${answer.reasons}' == '$reasons',
      '$state $reasons',
    );

void main() {
  group('the address of the page', () {
    SystemAnswer check(List<String> allowed, String? page, {String? security}) =>
        checkAddress(allowed, page: page, security: security ?? page);

    test('is clean only with the same scheme, host and port', () {
      expect(check([_shop], _shop), _is(CheckState.clean));
      expect(check(['http://a.example', 'https://SHOP.example:443/'], _shop), _is(CheckState.clean));
      for (final other in [
        'http://shop.example',
        'https://shop.example:8443',
        'https://www.shop.example',
        'https://shop.example.evil.example',
        'https://evil-shop.example',
      ]) {
        expect(check([_shop], other), _is(CheckState.detected, ['web_other_address:$other']));
      }
    });

    test('has no answer with no list, a failed read or a hidden address', () {
      expect(check([], _shop), _is(CheckState.notSupported, ['web_not_configured']));
      expect(check([], null), _is(CheckState.notSupported, ['web_not_configured']));
      expect(check([_shop], null), _is(CheckState.unknown, ['web_page_not_readable']));
      expect(checkAddress([_shop], page: _shop, security: null), _is(CheckState.unknown, ['web_page_not_readable']));
      // A frame with the sandbox attribute.
      expect(check([_shop], _shop, security: 'null'), _is(CheckState.unknown, ['web_address_hidden']));
      for (final page in ['null', 'file://', 'chrome-extension://abc', '', 'http://%']) {
        expect(check([_shop], page), _is(CheckState.unknown, ['web_address_hidden']), reason: page);
      }
    });

    test('a wrong entry of the list is no alarm, and it does not hide a right one', () {
      for (final entry in ['shop.example', 'ftp://shop.example', 'https://', 'https://bücher.example', '', '*', 'https://*.shop.example', 'https://%']) {
        expect(check([entry], _shop), _is(CheckState.unknown, ['web_bad_address_configuration']), reason: entry);
        expect(check([entry, _shop], _shop), _is(CheckState.clean), reason: entry);
      }
    });

    test('a translated page and a company proxy have their own reason', () {
      for (final page in ['https://shop-example.translate.goog', 'https://translate.googleusercontent.com']) {
        expect(check([_shop], page), _is(CheckState.detected, ['web_translated_page']));
      }
      for (final end in ['mcas.ms', 'mcas-gov.us', 'mcas-gov.ms']) {
        expect(check([_shop], 'https://shop.example.$end'), _is(CheckState.detected, ['web_company_proxy']));
      }
      for (final page in ['https://translate.goog.evil.example', 'https://evilmcas.ms']) {
        expect(check([_shop], page), _is(CheckState.detected, ['web_other_address:$page']));
      }
    });
  });

  group('the frame of the page', () {
    SystemAnswer check(List<String> allowed, List<String>? parents, {bool isOwnTop = false}) =>
        checkFrames(allowed, own: _shop, frame: (parents: parents, isOwnTop: isOwnTop));

    test('is clean with no parent, the own site or a site of the list', () {
      expect(check([], []), _is(CheckState.clean));
      expect(check([], [_shop, _shop]), _is(CheckState.clean));
      expect(check(['https://portal.example/'], ['https://portal.example', _shop]), _is(CheckState.clean));
    });

    test('names each foreign parent one time, also a hidden one', () {
      expect(
        check(['https://portal.example'], ['https://portal.example', 'https://a.example', 'null', 'https://a.example']),
        _is(CheckState.detected, ['web_framed:https://a.example', 'web_framed:null']),
      );
    });

    test('a hidden address counts only when a foreign page can be there', () {
      expect(check([], ['null'], isOwnTop: true), _is(CheckState.clean));
      expect(check([], ['null']), _is(CheckState.detected, ['web_framed:null']));
      expect(check([], ['null', 'https://a.example'], isOwnTop: true),
          _is(CheckState.detected, ['web_framed:https://a.example']));
    });

    test('a browser with no list of parents only tells if there is a foreign one', () {
      expect(check([], null, isOwnTop: true), _is(CheckState.clean));
      expect(check([], null), _is(CheckState.detected, ['web_framed']));
      expect(check(['https://portal.example'], null), _is(CheckState.unknown, ['web_frame_not_readable']));
    });

    test('has no answer after a failed read or with a wrong entry', () {
      expect(checkFrames([], own: _shop, frame: null), _is(CheckState.unknown, ['web_frame_not_readable']));
      expect(checkFrames([], own: null, frame: (parents: [_shop], isOwnTop: false)),
          _is(CheckState.unknown, ['web_frame_not_readable']));
      expect(check(['portal.example'], ['https://portal.example']),
          _is(CheckState.unknown, ['web_bad_address_configuration']));
      expect(check(['portal.example'], []), _is(CheckState.clean));
    });
  });

  test('two answers join: detected wins, then unknown, then clean', () {
    const address = (state: CheckState.detected, reasons: ['web_translated_page']);
    const frame = (state: CheckState.detected, reasons: ['web_framed']);
    const unknown = (state: CheckState.unknown, reasons: ['web_address_hidden']);
    const none = (state: CheckState.notSupported, reasons: ['web_not_configured']);
    expect(joinAnswers([address, frame]), _is(CheckState.detected, ['web_translated_page', 'web_framed']));
    expect(joinAnswers([unknown, frame]), _is(CheckState.detected, ['web_framed', '?web_address_hidden']));
    expect(joinAnswers([_clean, unknown]), _is(CheckState.unknown, ['web_address_hidden']));
    expect(joinAnswers([none, _clean]), _is(CheckState.clean));
    expect(joinAnswers([none]), _is(CheckState.notSupported, ['web_not_configured']));
  });

  test('automation is detected, unknown or not proved, and never clean', () {
    const chrome = 'Mozilla/5.0 Chrome/150.0.0.0 Safari/537.36';
    const headless = 'Mozilla/5.0 HeadlessChrome/150.0.0.0 Safari/537.36';
    for (final (driver, agent, state, reasons) in [
      (true, chrome, CheckState.detected, ['web_driver', '~web_automation_not_proved']),
      (false, headless, CheckState.detected, ['web_headless', '~web_automation_not_proved']),
      (true, headless, CheckState.detected, ['web_driver', 'web_headless', '~web_automation_not_proved']),
      (null, headless, CheckState.detected, ['web_headless', '?web_automation_not_readable']),
      (true, null, CheckState.detected, ['web_driver', '?web_automation_not_readable']),
      (null, chrome, CheckState.unknown, ['web_automation_not_readable']),
      (false, null, CheckState.unknown, ['web_automation_not_readable']),
      (false, chrome, CheckState.notSupported, ['web_automation_not_proved']),
    ]) {
      expect(checkAutomation(driver: driver, userAgent: agent), _is(state, reasons));
    }
    expect(checkAutomation(driver: false, userAgent: chrome, hasDriverNames: true),
        _is(CheckState.detected, ['web_driver_names', '~web_automation_not_proved']));
  });

  test('a release mistake is detected, and a good build is not called clean', () {
    expect(checkDebugBuild(isRelease: false), _is(CheckState.detected, ['web_debug_build', '~platform_not_supported']));
    expect(checkDebugBuild(isRelease: true), isNull);
    expect(checkNames('_ObfuscationCanary'), _is(CheckState.detected, ['web_names_readable', '~platform_not_supported']));
    expect(checkNames('minified:bI'), isNull);
    expect(checkNames('minified:Class155'), isNull);
  });

  test('the close address is a full https address outside the folder of the app', () {
    const base = 'https://shop.example/app/';
    for (final address in [
      'https://shop.example/closed.html',
      'https://shop.example/application',
      'https://shop.example/',
      'https://other.example/app/',
    ]) {
      expect(closeTarget(address, base), address);
    }
    for (final address in [
      'https://shop.example/app/',
      'https://shop.example/app',
      'https://shop.example/APP/closed.html',
      'https://shop.example/app/closed.html',
      'https://shop.example/app?a=1',
      'https://shop.example/x/../app/',
      'https://shop.example/x/%2e%2e/app/',
      'https://SHOP.example:443/app/#/a',
      'https://shop.example:8443/app/',
      'http://shop.example/closed.html',
      '/closed.html',
      'https://',
      'javascript:alert(1)',
      '',
    ]) {
      expect(closeTarget(address, base), isNull, reason: address);
    }
    // An app at the root of its site owns each page there.
    expect(closeTarget('https://shop.example/closed.html', 'https://shop.example/'), isNull);
    expect(closeTarget('https://shop.example/', 'http://shop.example/'), isNull);
    expect(closeTarget('https://www.example/', 'https://shop.example/index.html'), 'https://www.example/');
    expect(closeTarget('https://www.example/', 'no address'), isNull);
  });
}
