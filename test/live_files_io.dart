import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

/// The two scripts of `doc/web.md` that compare the live files with the build.
void main() {
  late Directory folder;
  late Directory build;
  late HttpServer server;
  late String address;
  late File script;
  late Map<String, String> served;

  setUp(() async {
    folder = Directory.systemTemp.createTempSync('live_files_test');
    addTearDown(() => folder.deleteSync(recursive: true));
    build = Directory('${folder.path}/build/web');
    Directory('${folder.path}/temp').createSync();

    served = {
      'index.html': '<html>',
      'main.dart.js': 'code',
      // Each of these signs has another meaning in an address or for curl.
      'assets/a b%20c#d?e[1].txt': 'text',
    };
    served.forEach((name, text) => (File('${build.path}/$name')..createSync(recursive: true)).writeAsStringSync(text));
    File('${build.path}/.last_build_id').writeAsStringSync('not served');

    server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(() => server.close(force: true));
    address = 'http://127.0.0.1:${server.port}';
    server.listen((request) {
      final name = Uri.decodeComponent(request.uri.path.substring(1));
      final text = served[name.isEmpty ? 'index.html' : name];
      if (name == 'index.html') {
        request.response.redirect(Uri(path: '/'));
      } else {
        request.response.statusCode = text == null ? 404 : 200;
        request.response.write(text ?? 'missing');
        request.response.close();
      }
    });

    final document = File('doc/web.md').readAsStringSync();
    final [list, live] = [
      for (final match in RegExp(r'```sh\n(.*?)```', dotAll: true).allMatches(document))
        if (match[1]!.contains('shasum')) match[1]!,
    ];
    script = File('${folder.path}/live.sh')..writeAsStringSync(live);
    final result = Process.runSync('sh', ['-c', list], workingDirectory: folder.path);
    expect(result.exitCode, 0, reason: '${result.stderr}');
  });

  /// [output] has one text for each line, in any order: `find` has its own order.
  Future<void> expectLive(int code, List<String> output, {String list = 'release.sha256'}) async {
    final result = await Process.run('sh', [script.path, list, address],
        workingDirectory: folder.path, environment: {'TMPDIR': '${folder.path}/temp', 'no_proxy': '127.0.0.1'});
    expect(result.exitCode, code, reason: '${result.stdout}${result.stderr}');
    expect(const LineSplitter().convert(result.stdout as String), unorderedEquals(output));
    expect(Directory('${folder.path}/temp').listSync(), isEmpty);
  }

  test('equal files give 0', () => expectLive(0, []));

  test('a changed file gives 1, also when another file is missing', () async {
    served['main.dart.js'] = 'other code';
    await expectLive(1, ['different: ./main.dart.js']);
    served.remove('assets/a b%20c#d?e[1].txt');
    await expectLive(1, ['different: ./main.dart.js', 'not read: ./assets/a b%20c#d?e[1].txt']);
  });

  test('a missing file gives 2', () async {
    served.remove('main.dart.js');
    await expectLive(2, ['not read: ./main.dart.js']);
  });

  test('a server that stopped gives 2', () async {
    await server.close(force: true);
    File('${folder.path}/release.sha256').writeAsStringSync('00  ./index.html\n');
    await expectLive(2, ['not read: ./index.html']);
  });

  test('a list with no line end reads its last line too', () async {
    File('${folder.path}/short').writeAsStringSync('00  ./index.html');
    await expectLive(1, ['different: ./index.html'], list: 'short');
  });

  test('a list that is empty, missing, a folder or not readable gives 2', () async {
    File('${folder.path}/empty').createSync();
    File('${folder.path}/closed').writeAsStringSync('00  ./index.html\n');
    Process.runSync('chmod', ['000', '${folder.path}/closed']);
    for (final list in ['empty', 'missing', 'build', 'closed']) {
      await expectLive(2, ['no list'], list: list);
    }
  });
}
