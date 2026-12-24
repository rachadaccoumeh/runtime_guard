@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/src/secrets_file.dart';

import '../bin/check_build.dart';

const _bootstrap = 'let i=_flutter.buildConfig;\n'
    '_flutter.buildConfig = {"builds":[{"compileTarget":"dart2js"}],"useLocalCanvasKit":true};\n';

/// The header of a program for x64 ([plus]) or x86, with a certificate table of
/// [certificate] bytes at its end.
Uint8List _program({int certificate = 0, bool plus = true, int directories = 16}) {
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
      ..setUint32(tables + 32, end, Endian.little)
      ..setUint32(tables + 36, certificate, Endian.little);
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
    add('flutter.js.map');
    add('assets/AssetManifest.bin.json', '"AA=="');
  }

  void addWindows() {
    add('flutter_windows.dll', _program(certificate: 8));
    add('app.exe', _program(certificate: 8, plus: false));
    add('data/app.so');
  }

  /// Compares the exit code and the start of each line, without the last line.
  void expectLines(int code, List<String> starts, {String? path, String codesign = '/no/codesign'}) {
    final lines = <String>[];
    expect(checkBuild([path ?? folder.path], lines.add, codesign: codesign), code, reason: lines.join('\n'));
    expect(lines.removeLast(), startsWith('check_build: '));
    expect(lines, [for (final start in starts) startsWith(start)]);
  }

  group('wrong use gives 2 and one text:', () {
    int run(List<String> args) {
      final lines = <String>[];
      final code = checkBuild(args, lines.add);
      expect(lines, hasLength(1));
      return code;
    }

    test('no path, two paths, an option', () {
      expect(run([]), 2);
      expect(run(['a', 'b']), 2);
      expect(run(['--help']), 2);
      expect(run(['']), 2);
    });

    test('a missing folder, a file, a folder that is no build, a build for iOS', () {
      expect(run(['${folder.path}/missing']), 2);
      add('file.txt');
      expect(run(['${folder.path}/file.txt']), 2);
      expect(run([folder.path]), 2);
      add('Runner.app/Info.plist');
      expect(run(['${folder.path}/Runner.app']), 2);
    });
  });

  group('web:', () {
    test('a good build has no line', () {
      addWeb();
      expectLines(0, []);
    });

    test('a source map, also in a folder and with an other case', () {
      addWeb();
      add('assets/flutter.js.map');
      add('main.dart.js.MAP');
      expectLines(1, ['FAIL  assets/flutter.js.map: ', 'FAIL  main.dart.js.MAP: ']);
    });

    test('no flutter_bootstrap.js', () {
      addWeb();
      File('${folder.path}/flutter_bootstrap.js').deleteSync();
      expectLines(1, ['FAIL  flutter_bootstrap.js: ']);
    });

    test('flutter_bootstrap.js that only reads the build settings', () {
      addWeb();
      add('flutter_bootstrap.js', 'let i=_flutter.buildConfig;');
      expectLines(1, ['FAIL  flutter_bootstrap.js: ']);
    });

    test('no service worker', () {
      addWeb();
      File('${folder.path}/flutter_service_worker.js').deleteSync();
      expectLines(0, ['WARN  flutter_service_worker.js: ']);
    });

    test('the engine from www.gstatic.com and a WebAssembly build', () {
      addWeb();
      add('flutter_bootstrap.js', '_flutter.buildConfig = {"builds":[{"compileTarget":"dart2wasm"}]};');
      expectLines(0, ['INFO  flutter_bootstrap.js: ', 'INFO  flutter_bootstrap.js: ']);
    });

    test('the hidden values of this package', () {
      addWeb();
      add('assets/secrets.env', sealSecrets(const {'KEY': 'value'}));
      expectLines(0, ['WARN  assets/secrets.env: ']);
    });
  });

  group('Windows:', () {
    test('a good build has no line', () {
      addWindows();
      expectLines(0, []);
    });

    test('a program and a library with no signature', () {
      addWindows();
      add('app.exe', _program());
      add('plugin.dll', _program(plus: false, directories: 4));
      expectLines(0, ['WARN  app.exe: ', 'WARN  plugin.dll: ']);
    });

    test('a debug build', () {
      addWindows();
      File('${folder.path}/data/app.so').deleteSync();
      expectLines(1, ['FAIL  data/app.so: ']);
    });

    test('symbols', () {
      addWindows();
      add('app.pdb');
      expectLines(0, ['WARN  app.pdb: ']);
    });

    test('a program that is cut at each length is not checked', () {
      final program = _program(certificate: 8);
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
      expectLines(2, ['NOT CHECKED  cut.dll: ']);
    });

    test('hidden values are not a plain secret', () {
      addWindows();
      add('data/flutter_assets/secrets.env', sealSecrets(const {'KEY': 'value'}));
      expectLines(0, []);
    });
  });

  group('all kinds:', () {
    test('files with a key, and never their content', () {
      addWindows();
      const names = ['.env', '.env.production', 'a.p12', 'c.pfx', 'd.jks', 'e.keystore', 'secrets.env'];
      for (final name in names) {
        add('data/$name', 'KEY=never-print-this');
      }
      final lines = <String>[];
      expect(checkBuild([folder.path], lines.add), 1);
      expect(lines.take(names.length), [for (final name in names) startsWith('FAIL  data/$name: ')]);
      expect(lines.join(), isNot(contains('never-print-this')));
    });

    test('a private key in a text file, but not a public certificate', () {
      addWindows();
      const names = ['a.PEM', 'b.key', 'c.p8', 'd.crt', 'e.cer', 'id_ed25519', 'id_rsa'];
      const kinds = ['', 'RSA ', 'EC ', 'ENCRYPTED ', 'OPENSSH ', '', 'RSA '];
      for (final (index, name) in names.indexed) {
        add('data/$name', 'text\n-----BEGIN ${kinds[index]}PRIVATE KEY-----\nAA==\n');
      }
      add('data/roots.pem', '-----BEGIN CERTIFICATE-----\nAA==\n-----BEGIN PUBLIC KEY-----\n');
      add('data/level.key', 'door 1');
      expectLines(1, [for (final name in names) 'FAIL  data/$name: ']);
    });

    test('a template of an .env file', () {
      addWindows();
      add('data/.env.example', 'API_URL=');
      add('data/.env.sample');
      add('data/.env.template');
      expectLines(0, []);
    });

    test('a JSON file with a private key, also over the border of two reads', () {
      addWindows();
      add('data/a.json', '{"private_key" : "-----BEGIN PRIVATE KEY-----"}');
      add('data/b.json', '${' ' * ((1 << 20) - 5)}{"private_key":"-----BEGIN PRIVATE KEY-----"}');
      add('data/en.json', '{"private_key":"Private key","private_key_id":"x"}');
      expectLines(1, ['FAIL  data/a.json: ', 'FAIL  data/b.json: ']);
    });

    test('a file and a folder that are not readable', () {
      addWindows();
      add('data/closed.txt');
      add('data/closed/file.txt');
      final names = ['${folder.path}/data/closed', '${folder.path}/data/closed.txt'];
      Process.runSync('chmod', ['000', ...names]);
      addTearDown(() => Process.runSync('chmod', ['700', ...names]));
      expectLines(2, ['NOT CHECKED  data/closed: ', 'NOT CHECKED  data/closed.txt: ']);
      add('data/.env');
      expectLines(1, ['FAIL  data/.env: ', 'NOT CHECKED', 'NOT CHECKED']);
    }, skip: Platform.isWindows ? 'needs chmod' : false);

    test('a link stays in the folder', () {
      final outside = Directory.systemTemp.createTempSync('check_build_test');
      addTearDown(() => outside.deleteSync(recursive: true));
      File('${outside.path}/.env').createSync();
      addWindows();
      Link('${folder.path}/data/loop').createSync(folder.path);
      expectLines(0, []);
      Link('${folder.path}/data/outside').createSync(outside.path);
      Link('${folder.path}/data/broken').createSync('missing');
      expectLines(2, ['NOT CHECKED  data/broken: ', 'NOT CHECKED  data/outside: ']);
    }, skip: Platform.isWindows ? 'needs a right to make links' : false);

    test('a file name cannot start a new line', () {
      addWindows();
      add('data/a\n::error::.env');
      expectLines(1, ['FAIL  data/a?::error::.env: ']);
    }, skip: Platform.isWindows ? 'no such name' : false);
  });

  group('macOS signature:', () {
    // The form of real answers of codesign.
    String details({String flags = '0x10000(runtime)', String team = 'ABCDE12345', String signature = 'size=9048'}) =>
        'Executable=/x/My App.app/Contents/MacOS/x\n'
        'Identifier=com.example.app\n'
        'CodeDirectory v=20500 size=400 flags=$flags hashes=2+7 location=embedded\n'
        'Signature${signature == 'adhoc' ? '=' : ' '}$signature\n'
        'TeamIdentifier=$team\n';
    String rights(List<String> names) => '<plist version="1.0"><dict>'
        '${[for (final name in names) '<key>$name</key><true/>'].join()}</dict></plist>';

    final signed = [startsWith('INFO: use MacosGuardConfig'), startsWith('INFO: after the notarization')];

    List<String> check({bool verified = true, String? text, String? entitlements = ''}) => [
          for (final (level, message) in signatureFindings(verified, text ?? details(), entitlements))
            '${level.label}: $message',
        ];

    test('a good signature gives only the lines for the configuration', () {
      expect(check(), [
        "INFO: use MacosGuardConfig(teamIds: ['ABCDE12345'], bundleIds: ['com.example.app']).",
        startsWith('INFO: after the notarization'),
      ]);
    });

    test('a changed app', () {
      expect(check(verified: false), [startsWith('FAIL: '), ...signed]);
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
      expect(check(text: details(team: 'not set')), [startsWith('WARN: the signature has no Apple team')]);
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

    test('an answer with an other form is not checked', () {
      expect(check(text: 'new form'), [startsWith('NOT CHECKED: ')]);
      expect(check(entitlements: null), [startsWith('NOT CHECKED: '), ...signed]);
    });

    test('with no codesign, the files are checked and the signature is not', () {
      add('App.app/Contents/Info.plist');
      final path = '${folder.path}/App.app';
      expectLines(2, ['NOT CHECKED  App.app: '], path: path);
      add('App.app/Contents/Resources/.env');
      expectLines(1, ['FAIL  Contents/Resources/.env: ', 'NOT CHECKED  App.app: '], path: path);
    });

    test('a real app: no signature, ad hoc, debug right, changed', () {
      final app = '${folder.path}/My App.app';
      add('My App.app/Contents/Info.plist', '<plist version="1.0"><dict><key>CFBundleExecutable</key><string>x</string>'
          '<key>CFBundleIdentifier</key><string>com.example.app</string></dict></plist>');
      Directory('$app/Contents/MacOS').createSync();
      File('/usr/bin/true').copySync('$app/Contents/MacOS/x');
      void codesign(List<String> args) {
        final result = Process.runSync('codesign', [...args, app]);
        expect(result.exitCode, 0, reason: '${result.stderr}');
      }

      void expectApp(List<String> starts) =>
          expectLines(1, [for (final start in starts) '$start My App.app: '], path: app, codesign: '/usr/bin/codesign');

      codesign(['--remove-signature']);
      expectApp(['FAIL ']);
      codesign(['-s', '-']);
      expectApp(['FAIL ', 'WARN ']);
      add('rights.plist', rights(['com.apple.security.get-task-allow']));
      codesign(['-f', '-s', '-', '--options', 'runtime', '--entitlements', '${folder.path}/rights.plist']);
      expectApp(['FAIL ', 'FAIL ']);
      File('$app/Contents/Info.plist').writeAsStringSync('\n', mode: FileMode.append);
      expectApp(['FAIL ', 'FAIL ', 'FAIL ']);
    }, skip: Platform.isMacOS ? false : 'needs a Mac');
  });
}
