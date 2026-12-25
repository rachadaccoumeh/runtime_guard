import 'dart:async';
import 'dart:convert';
import 'dart:io';

/// Opens a build of `tool/start_web` in a real browser and compares what the page
/// sends. Run it in the root folder of the repository:
///
/// ```sh
/// dart run tool/start_web/drive.dart <browser> <build folder> <js|wasm> [names] [debug]
/// ```
///
/// `<browser>` is `chrome`, `edge`, `firefox` or `safari`, each with its WebDriver
/// program, or `headless`: Chrome with no window and no driver. `names` and `debug`
/// are the release mistakes that this build must have. With one of them, and for
/// `headless`, only the case `listed` runs.
///
/// The program is in the folder of `CHROMEWEBDRIVER`, `EDGEWEBDRIVER` or
/// `GECKOWEBDRIVER`, as on a GitHub runner. `CHROME_EXECUTABLE` can name another
/// Chromium browser.
///
/// The exit code is 0 only when each case passed.
Future<void> main(List<String> arguments) async {
  final [browserName, folder, compiler, ...mistakes] = arguments;
  final site = await _Site.open(folder);
  final browser = await _Browser.open(browserName);
  try {
    final cases = _Cases(site, browser, isWasm: compiler == 'wasm', mistakes: mistakes);
    await (mistakes.isEmpty && browserName != 'headless' ? cases.runAll() : cases.listed());
    stdout.writeln(cases.failures.isEmpty ? 'START_WEB_OK' : 'START_WEB_FAILED ${cases.failures.toSet().join(', ')}');
    exitCode = cases.failures.isEmpty ? 0 : 1;
  } finally {
    await browser.close();
    await site.close();
  }
}

class _Cases {
  _Cases(this.site, this.browser, {required this.isWasm, required this.mistakes});

  final _Site site;
  final _Browser browser;
  final bool isWasm;
  final List<String> mistakes;
  final List<String> failures = [];

  String get _own => site.first;

  Future<void> runAll() async {
    await _oldConfiguration();
    await listed();
    await _address();
    await _frames();
    await _close();
    await _policies();
    await _template();
    await _print();
  }

  void _expect(String name, bool isRight, Object? value) {
    stdout.writeln('${isRight ? 'ok    ' : 'FAILED'} $name: ${jsonEncode(value)}');
    if (!isRight) failures.add(name);
  }

  /// Opens the app at [host] and waits for its result. [frames] are the pages around it,
  /// the direct parent first.
  Future<Map<String, Object?>> _open(String name, Map<String, String> query,
      {String? host, List<String> frames = const []}) async {
    site.begin(name);
    var page = Uri.parse(host ?? _own).replace(path: '/', queryParameters: {...query, 'case': name});
    for (final frame in frames) {
      page = Uri.parse(frame).replace(queryParameters: {'app': '$page'});
    }
    await browser.goTo(page);
    final result = await site.next('result');
    if (result['error'] != null || result['isWasm'] != isWasm) _expect('$name starts as ${isWasm ? 'wasm' : 'js'}', false, result);
    return result;
  }

  static List<Object?> _answer(Map<String, Object?> result, String threat) =>
      (result['results'] as Map<String, Object?>?)?[threat] as List<Object?>? ?? const [];

  void _expectAnswer(String name, Map<String, Object?> result, String threat, List<String> answer) {
    final value = _answer(result, threat);
    _expect('$name, $threat', '$value' == '$answer', value);
  }

  void _expectBlocking(String name, Map<String, Object?> result, List<String> threats) =>
      _expect('$name, blocked by', '${result['blocking']}' == '$threats', result['blocking']);

  Future<void> _oldConfiguration() async {
    final result = await _open('old', {});
    final answers = result['results'] as Map<String, Object?>? ?? const {};
    _expect('old', answers.length == 26 && answers.values.every((a) => '$a' == '[notSupported, platform_not_supported]'), answers.length);
    _expectBlocking('old', result, []);
  }

  Future<void> listed() async {
    final result = await _open('listed', {'origins': _own, 'frames': ''});
    _expectAnswer('listed', result, 'appIntegrity', ['clean']);
    const none = ['notSupported', 'platform_not_supported'];
    _expectAnswer('listed', result, 'debug', mistakes.contains('debug') ? ['detected', 'web_debug_build'] : none);
    _expectAnswer(
      'listed', result, 'obfuscationIssues', mistakes.contains('names') ? ['detected', 'web_names_readable'] : none);
    final sign = browser.hasDriver ? 'web_driver' : 'web_headless';
    final automation = _answer(result, 'automation');
    _expect('listed, automation has $sign', automation.contains(sign), automation);
    if (browser.isChromeDriver) {
      _expect('listed, automation has web_driver_names', automation.contains('web_driver_names'), automation);
    }
    _expectBlocking('listed', result, []);
  }

  Future<void> _address() async {
    final result = await _open('other address', {'origins': _own}, host: site.second);
    _expectAnswer('other address', result, 'appIntegrity', ['detected', 'web_other_address:${site.second}']);
    _expectBlocking('other address', result, []);
  }

  Future<void> _frames() async {
    final foreign = '${site.second}/frame';
    Future<void> frame(String name, String listed, List<String> pages, List<String> answer) async => _expectAnswer(
        name, await _open(name, {'origins': _own, 'frames': listed}, frames: pages), 'appIntegrity', answer);
    // An older Firefox does not tell which site shows the page.
    final hasList = await browser.run("return 'ancestorOrigins' in location") == true;
    stdout.writeln('the browser ${hasList ? 'tells' : 'does not tell'} the parent pages');
    final framed = ['detected', hasList ? 'web_framed:${site.second}' : 'web_framed'];
    await frame('foreign frame', '', [foreign], framed);
    await frame('foreign frame in an own page', '', [foreign, '$_own/frame'], framed);
    await frame('listed frame', site.second, [foreign], hasList ? ['clean'] : ['unknown', 'web_frame_not_readable']);
    await frame('own frame', '', ['$_own/frame'], ['clean']);

    // The loader of Flutter asks for the service worker, and that throws in this frame. So
    // only an app with an own `flutter_bootstrap.js` starts there.
    site.hasWorkerSettings = false;
    const facts = ['storagePersistent', 'serviceWorker', 'timeZone', 'secureContext'];
    final result =
        await _open('sandbox', {'origins': _own, 'facts': facts.join(',')}, frames: ['${site.second}/sandbox']);
    _expectAnswer('sandbox', result, 'appIntegrity', ['unknown', 'web_address_hidden']);
    final values = result['facts'] as Map<String, Object?>? ?? const {};
    // Chromium refuses the question about the service worker here. Firefox answers that there is none.
    final hasNoWorker = values['serviceWorker'] == null || values['serviceWorker'] == '';
    _expect('sandbox, facts with no throw', values.length == facts.length && hasNoWorker, values);
    site.hasWorkerSettings = true;
  }

  Future<void> _close() async {
    // Nothing has a certificate here. A browser that says hello to this port opened the address.
    final other = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    var visits = 0;
    other.listen((socket) {
      visits++;
      socket.destroy();
    });
    final raised = {'origins': _own, 'raise': 'web_other_address'};
    for (final (name, close) in [
      ('close', 'https://localhost:${other.port}/closed'),
      ('close with no address', null),
      // It has no https and is in the folder of the app.
      ('close with a wrong address', '${site.second}/closed'),
    ]) {
      visits = 0;
      final result = await _open(name, {...raised, 'close': ?close}, host: site.second);
      _expectBlocking(name, result, ['appIntegrity']);
      await Future<void>.delayed(const Duration(seconds: 2));
      final calls = site.messages.where((message) => message['event'] == 'beforeClose').length;
      _expect('$name, beforeClose', calls == 1, calls);
      _expect('$name, leaves the page', (visits > 0) == (name == 'close'), visits);
    }
    await other.close();
  }

  Future<void> _policies() async {
    const facts = ['inlineScriptBlocked', 'evalBlocked', 'trustedTypesRequired'];
    const strict = "script-src 'self' 'wasm-unsafe-eval'";
    for (final (name, header, policy, answers) in [
      ('no policy', null, '', [false, false, false]),
      ('strict policy', 'Content-Security-Policy', strict, [true, true, false]),
      ('policy with Trusted Types', 'Content-Security-Policy', "$strict; require-trusted-types-for 'script'",
        [null, true, true]),
      // They do not stop a script that is already in the HTML, so the first fact is not true.
      ('Trusted Types alone', 'Content-Security-Policy', "require-trusted-types-for 'script'", [null, true, true]),
      ('policy that only reports', 'Content-Security-Policy-Report-Only', strict, [false, false, false]),
    ]) {
      site.headers = {?header: policy};
      final result = await _open(name, {'facts': facts.join(',')});
      final values = result['facts'] as Map<String, Object?>? ?? const {};
      _expect(name, '${[for (final fact in facts) values[fact]]}' == '$answers', values);
    }
    site.headers = const {};
  }

  /// The headers of `doc/web.md`, with no change.
  Future<void> _template() async {
    site.headers = _headersOfDocument();
    const facts = ['secureContext', 'crossOriginIsolated', 'installedAsApp', 'storagePersistent', 'passkeyDevice', //
      'timeZone', 'serviceWorker', 'contactedHosts'];
    final result = await _open('template', {'origins': _own, 'frames': '', 'facts': facts.join(',')});
    _expectAnswer('template', result, 'appIntegrity', ['clean']);
    _expect('template, facts', (result['facts'] as Map<String, Object?>?)?.length == facts.length, result['facts']);
    await site.next('flutter-first-frame');
    // A font or another late load can also break the policy.
    await Future<void>.delayed(const Duration(seconds: 3));
    _expect('template, violations', site.violations.isEmpty, site.violations);

    // The proof that this test sees a violation, and that the policy works.
    await _open('template with a policy test', {'facts': 'inlineScriptBlocked'});
    await Future<void>.delayed(const Duration(seconds: 1));
    _expect('template, planted violation', site.violations.isNotEmpty, site.violations);
    site.headers = const {};
  }

  static Map<String, String> _headersOfDocument() {
    // Git can write the lines of Windows.
    final text = File('doc/web.md').readAsStringSync().replaceAll('\r\n', '\n');
    final block = text.split('<!-- tested by tool/start_web -->\n```\n')[1].split('\n```').first;
    return {
      for (final line in block.split('\n')) line.split(': ').first: line.substring(line.indexOf(': ') + 2),
    };
  }

  Future<void> _print() async {
    final result = await _open('print', {'print': ''});
    _expect('print, setPrintHidden', result['print'] == true, result['print']);
    if (!browser.canPreviewPrint) return stdout.writeln('not tested: this driver has no print preview');
    final display = [
      for (final media in ['screen', 'print']) await browser.displayOn(media),
    ];
    _expect('print, display', '$display' == '[block, none]', display);
  }
}

/// One build on two addresses.
class _Site {
  _Site._(this._folder, this._servers);

  static Future<_Site> open(String folder) async {
    final site = _Site._(folder, [for (var i = 0; i < 2; i++) await HttpServer.bind(InternetAddress.loopbackIPv4, 0)]);
    for (final server in site._servers) {
      // One of them forbids each frame.
      server.defaultResponseHeaders.clear();
      server.listen((request) => unawaited(site._answer(request)));
    }
    return site;
  }

  final String _folder;
  final List<HttpServer> _servers;
  final _arrived = StreamController<void>.broadcast();

  /// What the page sent in this case.
  final List<Map<String, Object?>> messages = [];
  String _case = '';

  void begin(String name) {
    _case = name;
    messages.clear();
  }

  /// The headers of each answer.
  Map<String, String> headers = const {};

  /// False removes the service worker from the start of Flutter.
  bool hasWorkerSettings = true;

  String get first => 'http://127.0.0.1:${_servers.first.port}';
  String get second => 'http://127.0.0.1:${_servers.last.port}';

  List<Object?> get violations => [
        for (final message in messages)
          if (message['event'] == 'violation') message['text'],
      ];

  /// The message [event] of this case, also when it is already there.
  Future<Map<String, Object?>> next(String event) async {
    final end = DateTime.now().add(const Duration(seconds: 90));
    while (true) {
      for (final message in messages) {
        if (message['event'] == event) return message;
      }
      final left = end.difference(DateTime.now());
      await _arrived.stream.first.timeout(left, onTimeout: () => throw TimeoutException('no $event. Got $messages'));
    }
  }

  Future<void> close() => Future.wait([for (final server in _servers) server.close(force: true)]);

  Future<void> _answer(HttpRequest request) async {
    final response = request.response;
    try {
      headers.forEach(response.headers.set);
      response.headers
        ..set('Cache-Control', 'no-store')
        // A frame with a sandbox has no address, so each file is from another site for it.
        ..set('Access-Control-Allow-Origin', '*');
      if (request.method == 'POST') {
        final message = jsonDecode(await utf8.decodeStream(request)) as Map<String, Object?>;
        // The page of the case before can still send something.
        if (message['case'] == _case) {
          messages.add(message);
          _arrived.add(null);
        }
      } else {
        final (type, bytes) = _page(request.uri);
        response.headers.set('Content-Type', type);
        response.add(bytes);
      }
    } on FileSystemException {
      response.statusCode = HttpStatus.notFound;
    }
    await response.close();
  }

  (String, List<int>) _page(Uri address) {
    const html = 'text/html; charset=utf-8';
    switch (address.path) {
      case '/frame' || '/sandbox':
        final sandbox = address.path == '/sandbox' ? 'sandbox="allow-scripts"' : '';
        final app = const HtmlEscape().convert(address.queryParameters['app']!);
        return (html, utf8.encode('<!DOCTYPE html><iframe $sandbox width="600" height="400" src="$app"></iframe>'));
      case '/probe.js':
        return ('text/javascript', utf8.encode(_probe));
      case '/flutter_bootstrap.js' when !hasWorkerSettings:
        final code = File('$_folder/flutter_bootstrap.js').readAsStringSync();
        return ('text/javascript', utf8.encode(code.replaceFirst('  serviceWorkerSettings:', '  notUsed:')));
      case '/':
        final page = File('$_folder/index.html').readAsStringSync();
        return (html, utf8.encode(page.replaceFirst('<head>', '<head><script src="/probe.js"></script>')));
    }
    final type = switch (address.path.split('.').last) {
      'js' || 'mjs' => 'text/javascript',
      'wasm' => 'application/wasm',
      'json' => 'application/json',
      'png' => 'image/png',
      _ => 'application/octet-stream',
    };
    return (type, File('$_folder${Uri.decodeComponent(address.path)}').readAsBytesSync());
  }

  /// Tells about the first frame of Flutter and about each violation of the policy.
  static const String _probe = '''
const send = (event, text) => navigator.sendBeacon('/start_web', JSON.stringify(
  {event, text, case: new URLSearchParams(location.search).get('case')}));
addEventListener('flutter-first-frame', () => send('flutter-first-frame'));
document.addEventListener('securitypolicyviolation', (e) =>
  send('violation', [e.disposition, e.effectiveDirective, e.blockedURI].join(' ')));
''';
}

/// A browser with its WebDriver program, or Chrome alone.
class _Browser {
  _Browser._(this._name, this._driver, this._session, [this._profile]);

  static Future<_Browser> open(String name) async {
    if (name == 'headless') return _Browser._(name, null, null, Directory.systemTemp.createTempSync('start_web'));
    final socket = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    final port = socket.port;
    await socket.close();
    final environment = Platform.environment;
    final (program, options) = switch (name) {
      'chrome' => ('${environment['CHROMEWEBDRIVER']}/chromedriver', {
          'browserName': 'chrome',
          'goog:chromeOptions': {
            'args': ['--headless=new'],
            'binary': ?environment['CHROME_EXECUTABLE'],
          },
        }),
      'edge' => ('${environment['EDGEWEBDRIVER']}/msedgedriver', {
          'browserName': 'MicrosoftEdge',
          'ms:edgeOptions': {
            'args': ['--headless=new'],
          },
        }),
      'firefox' => ('${environment['GECKOWEBDRIVER']}/geckodriver', {
          'browserName': 'firefox',
          'moz:firefoxOptions': {
            'args': ['-headless'],
          },
        }),
      'safari' => ('/usr/bin/safaridriver', {'browserName': 'safari'}),
      _ => throw ArgumentError.value(name, 'browser'),
    };
    final driver = await Process.start(program, name == 'safari' ? ['-p', '$port'] : ['--port=$port']);
    unawaited(driver.stdout.drain<void>());
    driver.stderr.listen(stderr.add);
    final browser = _Browser._(name, driver, Uri.parse('http://127.0.0.1:$port/session'));
    try {
      return await browser._start(options);
    } on Object {
      driver.kill();
      rethrow;
    }
  }

  final String _name;
  final Process? _driver;
  final Uri? _session;
  final Directory? _profile;
  final HttpClient _client = HttpClient();
  Process? _alone;

  bool get hasDriver => _driver != null;
  bool get isChromeDriver => _name == 'chrome';
  bool get canPreviewPrint => _name == 'chrome' || _name == 'edge';

  Future<_Browser> _start(Map<String, Object?> options) async {
    for (var i = 0;; i++) {
      try {
        final answer = await _send('POST', _session!, {
          'capabilities': {'alwaysMatch': options},
        });
        final session = answer! as Map<String, Object?>;
        final found = session['capabilities']! as Map<String, Object?>;
        stdout.writeln('browser: ${found['browserName']} ${found['browserVersion']}');
        return _Browser._(_name, _driver, Uri.parse('$_session/${session['sessionId']}'));
      } on SocketException {
        // The driver did not open its port yet.
        if (i == 50) rethrow;
        await Future<void>.delayed(const Duration(milliseconds: 200));
      }
    }
  }

  Future<Object?> _send(String method, Uri address, [Object? body]) async {
    final request = await _client.openUrl(method, address);
    if (body != null) {
      final bytes = utf8.encode(jsonEncode(body));
      // SafariDriver does not read a body in parts.
      request
        ..headers.contentType = ContentType.json
        ..contentLength = bytes.length
        ..add(bytes);
    }
    final response = await request.close();
    final text = await utf8.decodeStream(response);
    if (response.statusCode != HttpStatus.ok) throw HttpException(text, uri: address);
    return (jsonDecode(text) as Map<String, Object?>)['value'];
  }

  Future<void> goTo(Uri address) async {
    if (hasDriver) {
      await _send('POST', Uri.parse('$_session/url'), {'url': '$address'});
    } else {
      final program = Platform.environment['CHROME_EXECUTABLE'] ?? 'google-chrome';
      final alone = _alone = await Process.start(
          program, ['--headless=new', '--no-first-run', '--user-data-dir=${_profile!.path}', '$address']);
      unawaited(alone.stdout.drain<void>());
      unawaited(alone.stderr.drain<void>());
    }
  }

  /// The `display` of the page on `screen` or in `print`.
  Future<Object?> displayOn(String media) async {
    await _send('POST', Uri.parse('$_session/${_name == 'edge' ? 'ms' : 'goog'}/cdp/execute'), {
      'cmd': 'Emulation.setEmulatedMedia',
      'params': {'media': media},
    });
    return run('return getComputedStyle(document.documentElement).display');
  }

  Future<Object?> run(String script) => _send('POST', Uri.parse('$_session/execute/sync'), {
        'script': script,
        'args': <Object?>[],
      });

  Future<void> close() async {
    try {
      if (hasDriver) await _send('DELETE', _session!);
    } finally {
      _client.close(force: true);
      _driver?.kill();
      _alone?.kill();
      await _alone?.exitCode;
      await _deleteProfile();
    }
  }

  /// The helper processes of Chrome can write there for a moment after its end.
  Future<void> _deleteProfile() async {
    for (var i = 0;; i++) {
      try {
        _profile?.deleteSync(recursive: true);
        return;
      } on FileSystemException {
        if (i == 25) rethrow;
        await Future<void>.delayed(const Duration(milliseconds: 200));
      }
    }
  }
}
