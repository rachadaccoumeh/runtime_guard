import 'dart:js_interop';

import 'package:flutter/foundation.dart';

import 'device_key.dart';
import 'device_key_web.dart';
import 'guard_config.dart';
import 'messages.g.dart';
import 'obfuscation_canary.dart';
import 'page_rules_web.dart';
import 'page_storage_web.dart';
import 'system_checks.dart';
import 'system_fact.dart';
import 'system_facts_web.dart';

/// Null, because a browser hides the real system.
SystemChecks? windowsChecks(WindowsGuardConfig config) => null;

/// Null, as [windowsChecks].
SystemChecks? macosChecks(MacosGuardConfig config) => null;

/// Null, as [windowsChecks].
SystemChecks? linuxChecks(LinuxGuardConfig config) => null;

/// The calls of a browser page that need no configuration.
SystemCalls systemCalls() => WebCalls();

/// The checks of a browser page.
SystemChecks? webChecks(WebGuardConfig config) => WebChecks(config);

/// The checks of a browser page. The rules are in `page_rules_web.dart`.
class WebChecks extends SystemChecks {
  /// Creates the checks that the configuration selects.
  WebChecks(this._config) : super(_config.checks, closesApp: _config.closeAddress != null);

  final WebGuardConfig _config;

  @override
  SystemAnswer? check(Threat threat, {required Duration limit}) => switch (threat) {
        Threat.appIntegrity => _checkPage(),
        Threat.automation => checkAutomation(
            driver: orNull<bool?>(() => _driver),
            userAgent: orNull(() => _userAgent),
            hasDriverNames: orNull(() => _driverArray) != null,
          ),
        Threat.debug => checkDebugBuild(isRelease: kReleaseMode),
        Threat.obfuscationIssues => checkNames(canaryName),
        _ => null,
      };

  SystemAnswer _checkPage() {
    final page = orNull(() => _pageOrigin);
    final frames = _config.allowedFrameOrigins;
    return joinAnswers([
      checkAddress(_config.allowedOrigins, page: page, security: orNull(() => _securityOrigin)),
      if (frames != null) checkFrames(frames, own: page, frame: orNull(_readFrame)),
    ]);
  }

  static PageFrame _readFrame() {
    final origins = _frameOrigins;
    return (
      parents: origins == null ? null : [for (var i = 0; i < origins.length; i++) origins.item(i)!],
      // Never compare two windows with ==: in the JavaScript build that throws for a
      // foreign one. The address of a foreign page also throws.
      isOwnTop: _isSame(_top, _self) || orNull(() => (_topOrigin, _parentOrigin)) != null,
    );
  }

  @override
  Future<void> closeApp() async {
    final target = closeTarget(_config.closeAddress!, baseAddress);
    if (target != null) _replacePage(target);
  }
}

/// The calls of a browser page.
class WebCalls extends SystemCalls {
  static final _StyleSheet _printSheet = _StyleSheet();

  /// A sheet of this type also works with a policy that stops a `<style>` element.
  @override
  bool setPrintHidden(bool hidden) {
    _printSheet.replaceSync(hidden ? '@media print{html{display:none!important}}' : '');
    if (!hidden) return true;
    if (!_sheets.includes(_printSheet)) _sheets = _sheets.concat(_printSheet);
    return _sheets.includes(_printSheet);
  }

  @override
  Future<Map<SystemFact, Object?>> systemFacts(Set<SystemFact> wanted) => readPageFacts(wanted);

  @override
  Future<DeviceKey?> deviceKey(String name) => openPageKey(name);

  @override
  Future<void> deleteDeviceKey(String name) => deletePageKey(name);
}

@JS('location.origin')
external String get _pageOrigin;

@JS('window.origin')
external String get _securityOrigin;

@JS('location.ancestorOrigins')
external _Origins? get _frameOrigins;

@JS('window.top')
external JSAny? get _top;

@JS('window.self')
external JSAny? get _self;

@JS('window.top.location.origin')
external String get _topOrigin;

@JS('window.parent.location.origin')
external String get _parentOrigin;

@JS('Object.is')
external bool _isSame(JSAny? a, JSAny? b);

@JS('navigator.webdriver')
external bool? get _driver;

/// ChromeDriver keeps its copy of `Array` here in each page, also in a browser that a
/// person started.
@JS('cdc_adoQpoasnfa76pfcZLmcfl_Array')
external JSAny? get _driverArray;

@JS('navigator.userAgent')
external String get _userAgent;

@JS('location.replace')
external void _replacePage(String address);

@JS('document.adoptedStyleSheets')
external _Sheets get _sheets;

@JS('document.adoptedStyleSheets')
external set _sheets(_Sheets sheets);

extension type _Origins(JSObject _) implements JSObject {
  external int get length;
  external String? item(int index);
}

extension type _Sheets(JSObject _) implements JSObject {
  external bool includes(_StyleSheet sheet);
  external _Sheets concat(_StyleSheet sheet);
}

@JS('CSSStyleSheet')
extension type _StyleSheet._(JSObject _) implements JSObject {
  external _StyleSheet();
  external void replaceSync(String text);
}
