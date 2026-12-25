@TestOn('vm')
library;

import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

/// The blocks of `doc/desktop-and-web.md` with the language [name].
List<String> _blocks(String name) => [
      for (final match
          in RegExp('^```$name\n(.*?)^```', multiLine: true, dotAll: true).allMatches(_read('doc/desktop-and-web.md')))
        match[1]!,
    ];

String _read(String path) => File(path).readAsStringSync().replaceAll('\r\n', '\n');

/// The name that GitHub gives to a title.
String _anchor(String title) => title
    .toLowerCase()
    .replaceAllMapped(RegExp(r'\[([^\]]*)\]\([^)]*\)'), (match) => match[1]!)
    .replaceAll(RegExp(r'[^\w\- ]'), '')
    .replaceAll(' ', '-');

void main() {
  test('each Dart sample of doc/desktop-and-web.md is the code that the tests run', () {
    final code = _read('test/guide_samples.dart') + _read('test/guide_samples_web.dart');
    final blocks = _blocks('dart');
    expect(blocks, hasLength(4));
    for (final block in blocks) {
      expect(code, contains(block));
    }
  });

  test('each link between the documents has a target', () {
    final files = [
      File('README.md'),
      for (final file in Directory('doc').listSync().whereType<File>())
        if (file.path.endsWith('.md')) file,
    ];
    final broken = <String>[];
    var count = 0;
    for (final file in files) {
      final text = _read(file.path).replaceAll(RegExp(r'^\s*```.*?^\s*```', multiLine: true, dotAll: true), '');
      for (final match in RegExp(r'\]\((?!https?:)([^)#]*)(?:#([^)]*))?\)').allMatches(text)) {
        count++;
        final target = match[1]!.isEmpty ? file : File.fromUri(file.absolute.uri.resolve(match[1]!));
        final anchor = match[2];
        final isRight = target.existsSync() &&
            (anchor == null ||
                [
                  for (final title in RegExp(r'^#+ (.*)$', multiLine: true).allMatches(_read(target.path))) _anchor(title[1]!),
                ].contains(anchor));
        if (!isRight) broken.add('${file.path}: ${match[0]}');
      }
    }
    expect(count, greaterThan(50));
    expect(broken, isEmpty);
  });

  test('the curl lines of the guide show the difference between a good and a bad server', () async {
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(() => server.close(force: true));
    server.defaultResponseHeaders.clear();
    var isGood = true;
    var hasOldCode = false;
    server.listen((request) {
      final response = request.response;
      final isKnown = const {'/', '/flutter_bootstrap.js', '/main.dart.js', '/canvaskit/canvaskit.wasm', '/login'}.contains(request.uri.path);
      if (isGood) {
        response.headers
          ..set('Content-Security-Policy', "default-src 'self'")
          ..set('Strict-Transport-Security', 'max-age=300')
          ..set('X-Content-Type-Options', 'nosniff')
          ..set('Cache-Control', 'no-cache');
        if (hasOldCode && request.uri.path == '/main.dart.js') {
          response.headers.set('Cache-Control', 'max-age=3600');
        }
        if (!isKnown) response.statusCode = 404;
      }
      if (request.uri.path == '/login') {
        response.headers.add('Set-Cookie', isGood ? 'id=1; HttpOnly; Secure; SameSite=Lax' : 'id=1');
      }
      if (request.method != 'HEAD') response.write('<html>');
      response.close();
    });
    final script = _blocks('sh')
        .singleWhere((block) => block.contains('curl'))
        .replaceAll('https://app.example.com', 'http://127.0.0.1:${server.port}');

    Future<List<String>> run() async {
      final result = await Process.run('sh', ['-c', script], environment: {'no_proxy': '127.0.0.1'});
      return [
        for (final line in '${result.stdout}'.toLowerCase().split('\n'))
          if (line.trim() case final text when text.isNotEmpty) text,
      ];
    }

    expect(await run(), unorderedEquals([
      "content-security-policy: default-src 'self'",
      'strict-transport-security: max-age=300',
      'x-content-type-options: nosniff',
      for (var i = 0; i < 4; i++) 'cache-control: no-cache',
      '404',
      'set-cookie: id=1; httponly; secure; samesite=lax',
    ]));
    hasOldCode = true;
    expect(await run(), contains('cache-control: max-age=3600'), reason: 'a visitor keeps the old code');
    isGood = false;
    expect(await run(), unorderedEquals(['200', 'set-cookie: id=1']));
  }, testOn: '!windows');
}
