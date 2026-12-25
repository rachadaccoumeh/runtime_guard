import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/src/certificate_table.dart';
import 'package:runtime_guard/src/secrets_file.dart';

import '../bin/check_build.dart';

const _bootstrap = 'let i=_flutter.buildConfig;\n'
    '_flutter.buildConfig = {"builds":[{"compileTarget":"dart2js"}],"useLocalCanvasKit":true};\n';

/// The header of a program for x64 ([plus]) or x86, with a certificate table of
/// [certificate] bytes at its end. A table starts with its [length] and [type].
Uint8List _program(
    {int certificate = 0, int? address, int? length, int type = 2, bool plus = true, int directories = 16}) {
  const start = 0x80;
  final tables = start + 24 + (plus ? 112 : 96);
  final end = tables + 16 * 8;
  final file = ByteData(end + certificate)
    ..setUint16(0, 0x5a4d, Endian.little)
    ..setUint32(0x3c, start, Endian.little)
    ..setUint32(start, 0x4550, Endian.little)
    ..setUint16(start + 24, plus ? 0x20b : 0x10b, Endian.little)
    ..setUint32(tables - 4, directories, Endian.little);
  if (certificate > 0) {
    file
      ..setUint32(tables + 32, address ?? end, Endian.little)
      ..setUint32(tables + 36, certificate, Endian.little)
      ..setUint32(end, length ?? certificate, Endian.little)
      ..setUint16(end + 4, 0x200, Endian.little)
      ..setUint16(end + 6, type, Endian.little);
  }
  return file.buffer.asUint8List();
}

void main() {
  late Directory folder;
  setUp(() => folder = Directory.systemTemp.createTempSync('check_build_test'));
  tearDown(() => folder.deleteSync(recursive: true));

  void add(String name, [Object content = '']) {
    final file = File('${folder.path}/$name')..createSync(recursive: true);
    file.writeAsBytesSync(content is String ? utf8.encode(content) : content as List<int>);
  }

  void addWeb() {
    add('index.html');
    add('flutter_bootstrap.js', _bootstrap);
    add('flutter_service_worker.js');
    add('flutter.js.map', '{"mappings":"AA"}');
    add('assets/AssetManifest.bin.json', '"AA=="');
  }

  void addWindows() {
    add('flutter_windows.dll', _program(certificate: 16));
    add('app.exe', _program(certificate: 16, plus: false));
    add('data/app.so');
  }

  /// Compares the exit code and the start of each line, without the last line.
  Future<void> expectLines(int code, List<String> starts, {String? path, String codesign = '/no/codesign'}) async {
    final lines = <String>[];
    final result = await checkBuild([path ?? folder.path], lines.add,
        codesign: codesign, timeLimit: const Duration(seconds: 2));
    expect(result, code, reason: lines.join('\n'));
    expect(lines.removeLast(), startsWith('check_build: '));
    expect(lines, [for (final start in starts) startsWith(start)]);
  }

  group('wrong use gives 2 and one text:', () {
    Future<int> run(List<String> args) async {
      final lines = <String>[];
      final code = await checkBuild(args, lines.add);
      expect(lines, hasLength(1));
      return code;
    }

    test('no path, two paths, an option', () async {
      expect(await run([]), 2);
      expect(await run(['a', 'b']), 2);
      expect(await run(['--help']), 2);
      expect(await run(['']), 2);
    });

    test('a missing folder, a file, a folder that is no build, a build for iOS', () async {
      expect(await run(['${folder.path}/missing']), 2);
      add('file.txt');
      expect(await run(['${folder.path}/file.txt']), 2);
      expect(await run([folder.path]), 2);
      add('Runner.app/Info.plist');
      expect(await run(['${folder.path}/Runner.app']), 2);
    });
  });

  test('a reader that closes the output does not change the exit code', () async {
    addWindows();
    for (var index = 0; index < 3000; index++) {
      add('data/$index.p12');
    }
    final dart = '${Platform.environment['FLUTTER_ROOT']}/bin/dart';
    final process = await Process.start(dart, ['bin/check_build.dart', folder.path]);
    await process.stdout.first;
    expect(await process.stderr.transform(utf8.decoder).join(), isEmpty);
    expect(await process.exitCode, 1);
  }, skip: Platform.isWindows ? 'needs a pipe that closes' : false);

  test('a folder that is not readable, and a path with line breaks', () async {
    Future<String> text(String path) async {
      final lines = <String>[];
      expect(await checkBuild([path], lines.add), 2);
      return lines.single;
    }

    expect(await text('x\n::error::\u009b\u2028'), endsWith(': x?::error::??'));
    Directory('${folder.path}/a\nb').createSync();
    expect(await text('${folder.path}/a\nb'), contains('/a?b\n'));
    addWeb();
    Process.runSync('chmod', ['000', folder.path]);
    addTearDown(() => Process.runSync('chmod', ['700', folder.path]));
    expect(await text(folder.path), startsWith('The folder is missing or not readable'));
  }, skip: Platform.isWindows ? 'no such name' : false);

  group('web:', () {
    test('a good build has no line', () async {
      addWeb();
      await expectLines(0, []);
    });

    test('a source map of the app', () async {
      addWeb();
      const names = ['main.dart.0a1b2c.js.map', 'main.dart.js.MAP', 'main.dart.js_1.part.js.map', 'main.dart.wasm.map'];
      names.forEach(add);
      await expectLines(1, [for (final name in names) 'FAIL  $name: ']);
    });

    test('a source map of a library, and a .map file that is none', () async {
      addWeb();
      add('assets/level1.map', '####..##');
      add('assets/library.js.map', '{"version":3, "mappings" : "AA"}');
      await expectLines(0, ['WARN  assets/library.js.map: ']);
    });

    test('the names and the code from --dump-info', () async {
      addWeb();
      add('main.dart.js.info.json');
      await expectLines(1, ['FAIL  main.dart.js.info.json: ']);
    });

    test('JavaScript with all names, from a debug or profile build', () async {
      addWeb();
      add('main.dart.js', '(function dartProgram(){"// Generated by dart2js"');
      await expectLines(0, []);
      const start = '// Generated by dart2js (, csp), the Dart to JavaScript compiler version: 3.14.3';
      add('main.dart.js', start);
      add('main.dart.0a1b2c.js', start);
      add('assets/other.js', start);
      await expectLines(0, ['WARN  main.dart.0a1b2c.js: ', 'WARN  main.dart.js: ']);
    });

    test('no flutter_bootstrap.js', () async {
      addWeb();
      File('${folder.path}/flutter_bootstrap.js').deleteSync();
      await expectLines(1, ['FAIL  flutter_bootstrap.js: ']);
    });

    test('flutter_bootstrap.js that only reads the build settings', () async {
      addWeb();
      add('flutter_bootstrap.js', 'let i=_flutter.buildConfig;');
      await expectLines(1, ['FAIL  flutter_bootstrap.js: ']);
    });

    test('no service worker', () async {
      addWeb();
      File('${folder.path}/flutter_service_worker.js').deleteSync();
      await expectLines(0, ['WARN  flutter_service_worker.js: ']);
    });

    test('the engine from www.gstatic.com and a WebAssembly build', () async {
      addWeb();
      add('flutter_bootstrap.js', '_flutter.buildConfig = {"builds":[{"compileTarget":"dart2wasm"}]};');
      await expectLines(0, ['INFO  flutter_bootstrap.js: ', 'INFO  flutter_bootstrap.js: ']);
    });

    test('the hidden values of this package', () async {
      addWeb();
      add('assets/secrets.env', sealSecrets(const {'KEY': 'value'}));
      await expectLines(0, ['WARN  assets/secrets.env: ']);
    });
  });

  group('Windows:', () {
    test('a good build has no line', () async {
      addWindows();
      await expectLines(0, []);
    });

    test('a program and a library with no signature', () async {
      addWindows();
      add('app.exe', _program());
      add('plugin.dll', _program(plus: false, directories: 4));
      await expectLines(0, ['WARN  app.exe: ', 'WARN  plugin.dll: ']);
    });

    test('a debug build', () async {
      addWindows();
      File('${folder.path}/data/app.so').deleteSync();
      await expectLines(1, ['FAIL  data/app.so: ']);
    });

    test('a profile build', () async {
      addWindows();
      add('data/app.so', '\x00${'0a' * 16}product no-asan ');
      await expectLines(0, []);
      add('data/app.so', '\x00${'0a' * 16}release no-asan ');
      await expectLines(1, ['FAIL  data/app.so: this is a profile build']);
    });

    test('a data folder that is not readable is not a debug build', () async {
      addWindows();
      Process.runSync('chmod', ['000', '${folder.path}/data']);
      addTearDown(() => Process.runSync('chmod', ['700', '${folder.path}/data']));
      await expectLines(2, ['NOT CHECKED  data: ']);
    }, skip: Platform.isWindows ? 'needs chmod' : false);

    test('symbols', () async {
      addWindows();
      add('app.pdb');
      await expectLines(0, ['WARN  app.pdb: ']);
    });

    test('an MSIX manifest that does not ask Windows to compare the files', () async {
      addWindows();
      String manifest(String integrity) => '<Package><Properties>$integrity</Properties></Package>';
      const content = '<uap10:Content Enforcement="on" />';
      add('AppxManifest.xml',
          manifest('<uap10:PackageIntegrity>\r\n    <!-- text -->$content\r\n</uap10:PackageIntegrity>'));
      await expectLines(0, []);
      for (final wrong in [
        '',
        '<uap10:PackageIntegrity />',
        '<uap10:PackageIntegrity></uap10:PackageIntegrity>',
        '<uap10:PackageIntegrity><uap10:Content Enforcement="off" /></uap10:PackageIntegrity>',
        '<!-- <uap10:PackageIntegrity>\n$content</uap10:PackageIntegrity> -->',
      ]) {
        add('AppxManifest.xml', manifest(wrong));
        await expectLines(0, ['INFO  AppxManifest.xml: Windows does not compare']);
      }
    });

    test('a program that is cut at each length is not checked', () async {
      final program = _program(certificate: 16);
      final readable = <int>[];
      for (var length = 0; length < program.length; length++) {
        add('cut.dll', program.sublist(0, length));
        try {
          hasCertificateTable(File('${folder.path}/cut.dll'));
          readable.add(length);
        } on FormatException {
          // Correct.
        }
      }
      expect(readable, isEmpty);

      addWindows();
      await expectLines(2, ['NOT CHECKED  cut.dll: ']);
    });

    test('a broken certificate table is not checked', () async {
      addWindows();
      final broken = {
        'a.dll': _program(certificate: 16, address: 0),
        'b.dll': _program(certificate: 16, address: 2),
        'c.dll': _program(certificate: 16, length: 0),
        'd.dll': _program(certificate: 16, length: 17),
        'e.dll': _program(certificate: 16, type: 0),
      };
      broken.forEach(add);
      await expectLines(2, [for (final name in broken.keys) 'NOT CHECKED  $name: the certificate table']);
    });

    test('hidden values are not a plain secret', () async {
      addWindows();
      add('data/flutter_assets/secrets.env', sealSecrets(const {'KEY': 'value'}));
      await expectLines(0, []);
    });
  });

  group('Linux:', () {
    void addLinux() {
      add('app');
      add('lib/libflutter_linux_gtk.so');
      add('lib/libapp.so', '\x00${'0a' * 16}product no-asan ');
      add('data/flutter_assets/AssetManifest.bin');
    }

    test('a good build has no line', () async {
      addLinux();
      await expectLines(0, []);
    });

    test('a debug build', () async {
      addLinux();
      File('${folder.path}/lib/libapp.so').deleteSync();
      await expectLines(1, ['FAIL  lib/libapp.so: missing']);
      add('data/flutter_assets/kernel_blob.bin');
      await expectLines(1, ['FAIL  data/flutter_assets/kernel_blob.bin: ', 'FAIL  lib/libapp.so: missing']);
    });

    test('a profile build, and a file with a key', () async {
      addLinux();
      add('data/flutter_assets/id.p12');
      add('lib/libapp.so', '\x00${'0a' * 16}release no-asan ');
      await expectLines(1, ['FAIL  data/flutter_assets/id.p12: ', 'FAIL  lib/libapp.so: this is a profile build']);
    });
  });

  group('all kinds:', () {
    test('the names of the code from --split-debug-info, but not the files of the web engine', () async {
      addWeb();
      add('canvaskit/canvaskit.js.symbols');
      await expectLines(0, []);
      add('assets/app.web.symbols');
      await expectLines(0, ['WARN  assets/app.web.symbols: ']);
    });

    test('files with a key, and never their content', () async {
      addWindows();
      const names = ['.env', '.env.production', 'a.p12', 'c.pfx', 'd.jks', 'e.keystore', 'secrets.env'];
      for (final name in names) {
        add('data/$name', 'KEY=never-print-this');
      }
      final lines = <String>[];
      expect(await checkBuild([folder.path], lines.add), 1);
      expect(lines.take(names.length), [for (final name in names) startsWith('FAIL  data/$name: ')]);
      expect(lines.join(), isNot(contains('never-print-this')));
    });

    test('a private key in a text file, but not a public certificate', () async {
      addWindows();
      const names = ['a.PEM', 'b.key', 'c.p8', 'd.crt', 'e.cer', 'id_ed25519', 'id_rsa'];
      const kinds = ['', 'RSA ', 'EC ', 'ENCRYPTED ', 'OPENSSH ', '', 'RSA '];
      for (final (index, name) in names.indexed) {
        add('data/$name', 'text\n-----BEGIN ${kinds[index]}PRIVATE KEY-----\nAA==\n');
      }
      add('data/roots.pem', '-----BEGIN CERTIFICATE-----\nAA==\n-----BEGIN PUBLIC KEY-----\n');
      add('data/level.key', 'door 1');
      await expectLines(1, [for (final name in names) 'FAIL  data/$name: ']);
    });

    test('an asset with a hash in its name, from --web-content-hash', () async {
      addWindows();
      for (final name in ['id_rsa.1a2b3c4d', 'server.1a2b3c4d.pem']) {
        add('data/$name', '-----BEGIN PRIVATE KEY-----\nAA==\n');
      }
      for (final name in ['.env.1a2b3c4d', '.env.1a2b3c4d.example']) {
        add('data/$name', 'KEY=1');
      }
      await expectLines(1, [
        for (final name in ['.env.1a2b3c4d', 'id_rsa.1a2b3c4d', 'server.1a2b3c4d.pem']) 'FAIL  data/$name: ',
      ]);
    });

    test('a template of an .env file', () async {
      addWindows();
      add('data/.env.example', 'API_URL=');
      add('data/.env.sample');
      add('data/.env.template');
      await expectLines(0, []);
    });

    test('a JSON file with a private key, also over the border of two reads', () async {
      addWindows();
      add('data/a.json', '{"private_key" : "-----BEGIN PRIVATE KEY-----"}');
      add('data/b.json', '${' ' * ((1 << 20) - 5)}{"private_key":"-----BEGIN PRIVATE KEY-----"}');
      add('data/c.json', r'{"privateKey":"-----BEGIN RSA PRIVATE KEY-----\nAA=="}');
      add('data/en.json', '{"private_key":"Private key","private_key_id":"x"}');
      await expectLines(1, ['FAIL  data/a.json: ', 'FAIL  data/b.json: ', 'FAIL  data/c.json: ']);
    });

    test('a file and a folder that are not readable', () async {
      addWindows();
      add('data/closed.txt');
      add('data/closed/file.txt');
      final names = ['${folder.path}/data/closed', '${folder.path}/data/closed.txt'];
      Process.runSync('chmod', ['000', ...names]);
      addTearDown(() => Process.runSync('chmod', ['700', ...names]));
      await expectLines(2, ['NOT CHECKED  data/closed: ', 'NOT CHECKED  data/closed.txt: ']);
      add('data/.env');
      await expectLines(1, ['FAIL  data/.env: ', 'NOT CHECKED', 'NOT CHECKED']);
    }, skip: Platform.isWindows ? 'needs chmod' : false);

    test('a link stays in the folder', () async {
      final outside = Directory.systemTemp.createTempSync('check_build_test');
      addTearDown(() => outside.deleteSync(recursive: true));
      File('${outside.path}/.env').createSync();
      addWindows();
      Link('${folder.path}/data/loop').createSync(folder.path);
      await expectLines(0, []);
      Link('${folder.path}/data/outside').createSync(outside.path);
      Link('${folder.path}/data/broken').createSync('missing');
      await expectLines(2, ['NOT CHECKED  data/broken: ', 'NOT CHECKED  data/outside: ']);
    }, skip: Platform.isWindows ? 'needs a right to make links' : false);

    test('a link inside the folder has its own name', () async {
      addWindows();
      add('data/config.txt', 'KEY=value');
      Link('${folder.path}/data/.env').createSync('config.txt');
      await expectLines(1, ['FAIL  data/.env: ']);
    }, skip: Platform.isWindows ? 'needs a right to make links' : false);

    test('a link out of the folder is never read', () async {
      final outside = Directory.systemTemp.createTempSync('check_build_test');
      addTearDown(() => outside.deleteSync(recursive: true));
      File('${outside.path}/x').writeAsStringSync('_flutter.buildConfig = {};');
      addWeb();
      File('${folder.path}/flutter_bootstrap.js').deleteSync();
      Link('${folder.path}/flutter_bootstrap.js').createSync('${outside.path}/x');
      await expectLines(2, ['NOT CHECKED  flutter_bootstrap.js: the link leaves']);
    }, skip: Platform.isWindows ? 'needs a right to make links' : false);

    test('a named pipe is not a file', () async {
      addWindows();
      expect(Process.runSync('mkfifo', ['${folder.path}/data/pipe']).exitCode, 0);
      await expectLines(2, ['NOT CHECKED  data/pipe: ']);
    }, skip: Platform.isWindows ? 'needs mkfifo' : false);

    test('a file name cannot start a new line', () async {
      addWindows();
      add('data/a\n::error::.env');
      await expectLines(1, ['FAIL  data/a?::error::.env: ']);
    }, skip: Platform.isWindows ? 'no such name' : false);
  });

  group('macOS build mode:', () {
    const framework = 'Contents/Frameworks/App.framework/Versions/A';

    test('a debug build', () async {
      add('App.app/$framework/Resources/flutter_assets/kernel_blob.bin');
      await expectLines(1, ['FAIL  $framework/Resources/flutter_assets/kernel_blob.bin: ', 'NOT CHECKED  App.app: '],
          path: '${folder.path}/App.app');
    });

    test('a profile build', () async {
      add('App.app/$framework/App', '${'0a' * 16}release no-asan ');
      await expectLines(1, ['FAIL  $framework/App: ', 'NOT CHECKED  App.app: '], path: '${folder.path}/App.app');
    });
  });

  group('macOS signature:', () {
    // The form of real answers of codesign.
    String details(
            {String path = '/x/My App.app/Contents/MacOS/x',
            String flags = '0x10000(runtime)',
            String team = 'ABCDE12345',
            String signature = 'size=9048',
            String authority = 'Developer ID Application: X (ABCDE12345)',
            String time = 'Timestamp=25 Dec 2026 at 1:00:00 AM'}) =>
        'Executable=$path\n'
        'Identifier=com.example.app\n'
        'CodeDirectory v=20500 size=400 flags=$flags hashes=2+7 location=embedded\n'
        'Signature${signature == 'adhoc' ? '=' : ' '}$signature\n'
        '${signature == 'adhoc' ? '' : 'Authority=$authority\nAuthority=Apple Root CA\n$time\n'}'
        'TeamIdentifier=$team\n';
    String rights(List<String> names) => '<plist version="1.0"><dict>'
        '${[for (final name in names) '<key>$name</key><true/>'].join()}</dict></plist>';

    final signed = [startsWith('INFO: for appIntegrity in MacosGuardConfig'), startsWith('INFO: after the notarization')];

    List<String> check({bool? verified = true, String? text, String? entitlements = ''}) => [
          for (final (level, message) in signatureFindings(verified, text ?? details(), entitlements))
            '${level.label}: $message',
        ];

    test('a good signature gives only the lines for the configuration', () {
      expect(check(), [
        "INFO: for appIntegrity in MacosGuardConfig: teamIds: ['ABCDE12345'], bundleIds: ['com.example.app'].",
        startsWith('INFO: after the notarization'),
      ]);
    });

    test('a changed app', () {
      expect(check(verified: false), [startsWith('FAIL: codesign does not accept the signature'), ...signed]);
    });

    test('a development certificate', () {
      for (final kind in ['Apple Development', 'Mac Developer']) {
        expect(check(text: details(authority: '$kind: X (ABCDE12345)', time: 'Signed Time=25 Dec 2026')),
            [startsWith('FAIL: the certificate is for development'), signed.first]);
      }
    });

    test('no secure time stamp, which a store build does not need', () {
      const time = 'Signed Time=25 Dec 2026 at 1:00:00 AM';
      expect(check(text: details(time: time)), [startsWith('WARN: no secure time stamp'), ...signed]);
      expect(check(text: details(authority: 'Apple Distribution: X (ABCDE12345)', time: time)), [signed.first]);
    });

    test('macOS or codesign with no access is not checked', () {
      expect(check(verified: false, text: details(authority: '(unavailable)')),
          [startsWith('NOT CHECKED: macOS did not answer about the certificate'), signed.first]);
      expect(check(verified: null), [startsWith('NOT CHECKED: codesign cannot read each file'), ...signed]);
    });

    test('a path with line breaks gives no facts', () {
      const path = '/x\nIdentifier=evil\nCodeDirectory flags=0x10000\nTeamIdentifier=EVIL';
      final text = details(path: path, flags: '0x2(adhoc)', team: 'not set', signature: 'adhoc');
      expect(check(text: text), [startsWith('FAIL: the signature is ad hoc'), startsWith('WARN: the Hardened Runtime')]);
    });

    test('no signature', () {
      const text = '/x/My App.app: code object is not signed at all\n';
      expect(check(verified: false, text: text, entitlements: null), [startsWith('FAIL: it has no signature')]);
    });

    test('an ad hoc signature with no Hardened Runtime', () {
      final text = details(flags: '0x2(adhoc)', team: 'not set', signature: 'adhoc');
      expect(check(text: text), [startsWith('FAIL: the signature is ad hoc'), startsWith('WARN: the Hardened Runtime')]);
    });

    test('a certificate that is not from Apple', () {
      expect(check(text: details(team: 'not set', authority: 'My certificate')),
          [startsWith('WARN: the signature has no Apple team')]);
    });

    test('debug right and foreign libraries', () {
      const debug = 'com.apple.security.get-task-allow';
      const libraries = 'com.apple.security.cs.disable-library-validation';
      expect(check(entitlements: rights([debug, libraries])), [
        startsWith('FAIL: the entitlement $debug '),
        startsWith('WARN: the entitlement $libraries '),
        ...signed,
      ]);
      expect(check(entitlements: '<key>$debug</key><false/><key>$libraries</key>\n<false/>'), signed);
    });

    test('the rights that open the memory of the app', () {
      const variables = 'com.apple.security.cs.allow-dyld-environment-variables';
      const memory = 'com.apple.security.cs.allow-unsigned-executable-memory';
      const jit = 'com.apple.security.cs.allow-jit';
      expect(check(entitlements: rights([jit, memory, variables])), [
        startsWith('WARN: the entitlement $variables '),
        startsWith('WARN: the entitlement $memory '),
        allOf(startsWith('INFO: the entitlement $jit '), contains("ignoredReasons: {'mac_unnamed_executable_memory'}")),
        ...signed,
      ]);
    });

    test('an answer with an other form is not checked', () {
      expect(check(text: 'new form'), [startsWith('NOT CHECKED: ')]);
      expect(check(entitlements: null), [startsWith('NOT CHECKED: '), ...signed]);
    });

    test('with no codesign, the files are checked and the signature is not', () async {
      add('App.app/Contents/Info.plist');
      final path = '${folder.path}/App.app';
      await expectLines(2, ['NOT CHECKED  App.app: '], path: path);
      add('App.app/Contents/Resources/.env');
      await expectLines(1, ['FAIL  Contents/Resources/.env: ', 'NOT CHECKED  App.app: '], path: path);
    });

    test('a codesign that hangs, crashes or refuses its arguments gave no answer', () async {
      add('App.app/Contents/Info.plist');
      for (final command in ['exec sleep 30', 'kill -SEGV \$\$', 'exit 2']) {
        add('codesign', '#!/bin/sh\n$command\n');
        Process.runSync('chmod', ['700', '${folder.path}/codesign']);
        await expectLines(2, ['NOT CHECKED  App.app: codesign gave no answer'],
            path: '${folder.path}/App.app', codesign: '${folder.path}/codesign');
      }
    }, skip: Platform.isWindows ? 'needs a shell script' : false);

    group('a program inside the app:', () {
      const main = 'Contents/MacOS/x';
      const dartCode = 'Contents/Frameworks/App.framework/Versions/A/App';
      const helper = 'Contents/Helpers/helper';
      const debug = '<key>com.apple.security.get-task-allow</key><true/>';
      final adHoc = details(flags: '0x2(adhoc)', team: 'not set', signature: 'adhoc');
      late String app;

      void sign(String program, String text, [String entitlements = '']) {
        add('App.app/$program', [0xcf, 0xfa, 0xed, 0xfe]);
        add('App.app/$program.signer', text);
        add('App.app/$program.rights', entitlements);
      }

      setUp(() {
        app = '${folder.resolveSymbolicLinksSync()}/App.app';
        add('App.app.signer', details(path: '$app/$main'));
        add('App.app.rights');
        sign(main, details(path: '$app/$main'));
        sign(dartCode, details());
        sign(helper, details());
        // It gives the answers of the files beside the program.
        add('codesign', '#!/bin/sh\nfor path; do :; done\n'
            'case \$1 in --verify) ;; -dvv) cat "\$path.signer" >&2 ;; *) cat "\$path.rights" ;; esac\n');
        Process.runSync('chmod', ['700', '${folder.path}/codesign']);
      });

      Future<void> expectPrograms(int code, List<String> starts) =>
          expectLines(code, ['INFO  App.app: ', 'INFO  App.app: ', ...starts],
              path: app, codesign: '${folder.path}/codesign');

      test('the signer of the app', () => expectPrograms(0, []));

      test('Dart code with another signer, an ad hoc signature or none', () async {
        for (final text in [details(team: 'OTHER12345'), adHoc, '$app: code object is not signed at all\n']) {
          sign(dartCode, text);
          await expectPrograms(1, ['FAIL  $dartCode: it does not have the Apple team of the app']);
        }
      });

      test('a helper with another signer is permitted, one with an ad hoc signature is not', () async {
        sign(helper, details(team: 'OTHER12345'));
        await expectPrograms(0, []);
        sign(helper, adHoc);
        await expectPrograms(1, ['FAIL  $helper: the signature is ad hoc']);
      });

      test('a helper that permits a debugger, also in a file for two processor types', () async {
        sign(helper, details(), debug);
        add('App.app/$helper', [0xca, 0xfe, 0xba, 0xbe]);
        await expectPrograms(1, ['FAIL  $helper: the entitlement com.apple.security.get-task-allow']);
      });

      test('an app in the app has its own Dart code and its own signer', () async {
        sign('Contents/Helpers/Other.app/$dartCode', details(team: 'OTHER12345'));
        await expectPrograms(0, []);
      });

      test('codesign that gives no answer for a program', () async {
        sign(helper, 'new form');
        await expectPrograms(2, ['NOT CHECKED  $helper: codesign gave no answer']);
        final script = File('${folder.path}/codesign').readAsStringSync();
        for (final (program, failure) in [
          (helper, 'exit 2'),
          (helper, 'echo "\$path: internal error" >&2; exit 1'),
          (helper, 'case \$1 in -d) exit 1 ;; esac'),
          (dartCode, 'echo "\$path: internal error" >&2; exit 1'),
        ]) {
          sign(helper, details());
          add('codesign', script.replaceFirst('done\n', 'done\ncase \$path in */$program) $failure ;; esac\n'));
          await expectPrograms(2, ['NOT CHECKED  $program: codesign gave no answer']);
        }
      });

      test('a link to a program gives one line', () async {
        sign(helper, adHoc);
        Link('$app/Contents/Helpers/a').createSync('helper');
        await expectPrograms(1, ['FAIL  $helper: ']);
      });
    }, skip: Platform.isWindows ? 'needs a shell script' : false);

    test('a real app: no signature, ad hoc, debug right, changed', () async {
      // codesign writes the letter ü in another form.
      final app = '${folder.path}/Mü App.app';
      add('Mü App.app/Contents/Info.plist', '<plist version="1.0"><dict><key>CFBundleExecutable</key><string>x</string>'
          '<key>CFBundleIdentifier</key><string>com.example.app</string></dict></plist>');
      add('Mü App.app/Contents/Resources/r.txt');
      Directory('$app/Contents/MacOS').createSync();
      File('/usr/bin/true').copySync('$app/Contents/MacOS/x');
      void codesign(List<String> args) {
        final result = Process.runSync('codesign', [...args, app]);
        expect(result.exitCode, 0, reason: '${result.stderr}');
      }

      Future<void> expectApp(List<String> starts) =>
          expectLines(1, [for (final start in starts) '$start Mü App.app: '], path: app, codesign: '/usr/bin/codesign');

      codesign(['--remove-signature']);
      await expectApp(['FAIL ']);
      codesign(['-s', '-']);
      await expectApp(['FAIL ', 'WARN ']);
      add('rights.plist', rights(['com.apple.security.get-task-allow']));
      Process.runSync('chmod', ['000', '$app/Contents/Resources/r.txt']);
      await expectLines(1, ['NOT CHECKED  Contents/Resources/r.txt: ', 'NOT CHECKED  Mü App.app: ', 'FAIL ', 'WARN '],
          path: app, codesign: '/usr/bin/codesign');
      Process.runSync('chmod', ['700', '$app/Contents/Resources/r.txt']);
      codesign(['-f', '-s', '-', '--options', 'runtime', '--entitlements', '${folder.path}/rights.plist']);
      await expectApp(['FAIL ', 'FAIL ']);
      File('$app/Contents/Info.plist').writeAsStringSync('\n', mode: FileMode.append);
      await expectApp(['FAIL ', 'FAIL ', 'FAIL ']);

      File('/usr/bin/true').copySync('$app/Contents/MacOS/helper');
      Process.runSync('codesign',
          ['-f', '-s', '-', '--entitlements', '${folder.path}/rights.plist', '$app/Contents/MacOS/helper']);
      codesign(['-f', '-s', '-', '--options', 'runtime']);
      await expectLines(1, ['FAIL  Mü App.app: ', 'FAIL  Contents/MacOS/helper: the entitlement'],
          path: app, codesign: '/usr/bin/codesign');
    }, skip: Platform.isMacOS ? false : 'needs a Mac');
  });
}
