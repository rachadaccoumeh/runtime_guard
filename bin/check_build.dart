/// Reads a finished build and prints release mistakes before a user sees them:
///
/// ```sh
/// dart run runtime_guard:check_build build/web
/// ```
///
/// It changes nothing, has no network code and never prints the content of a
/// file. For a macOS app it starts the tool codesign. See doc/build-check.md.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:runtime_guard/src/certificate_table.dart';
import 'package:runtime_guard/src/secrets_file.dart';

const _usage = 'Use: dart run runtime_guard:check_build <path>\n'
    'The path is a finished build: build/web, build/macos/Build/Products/Release/<name>.app,\n'
    'build/windows/x64/runner/Release or build/linux/x64/release/bundle.';

enum Level {
  fail('FAIL'),
  warn('WARN'),
  info('INFO'),
  notChecked('NOT CHECKED');

  const Level(this.label);

  final String label;
}

Future<void> main(List<String> args) async {
  // A reader can close the output early, for example `| head`.
  stdout.done.ignore();
  exitCode = await checkBuild(args, stdout.writeln);
}

/// Writes one line for each point. Returns 1 when a point is a FAIL, 2 for a
/// wrong use or when a part was not checked, and else 0. A [codesign] that gives
/// no answer in the [timeLimit] is stopped.
Future<int> checkBuild(List<String> args, void Function(String line) write,
    {String codesign = '/usr/bin/codesign', Duration timeLimit = const Duration(minutes: 2)}) async {
  if (args.length != 1 || args.single.startsWith('-')) {
    write(_usage);
    return 2;
  }
  final _BuildCheck check;
  try {
    final folder = Directory(args.single)..listSync();
    check = _BuildCheck(folder.resolveSymbolicLinksSync(), codesign, timeLimit);
  } on FileSystemException {
    write('The folder is missing or not readable: ${_oneLine(args.single)}');
    return 2;
  }
  if (!await check.run()) {
    write('This folder is not a finished build for web, macOS, Windows or Linux: ${_oneLine(args.single)}\n$_usage');
    return 2;
  }
  final counts = {for (final level in Level.values) level: 0};
  for (final (level, name, text) in check.findings) {
    counts[level] = counts[level]! + 1;
    write(_oneLine('${level.label}  $name: $text'));
  }
  write('check_build: ${counts.entries.map((entry) => '${entry.value} ${entry.key.label}').join(', ')}');
  if (counts[Level.fail]! > 0) return 1;
  return counts[Level.notChecked]! > 0 ? 2 : 0;
}

/// A name can have line breaks, and CI reads a line with `::` as a command.
String _oneLine(String text) => text.replaceAll(RegExp(r'[\x00-\x1f\x7f-\x9f\u2028\u2029]'), '?');

class _BuildCheck {
  _BuildCheck(this.root, this.codesign, this.timeLimit);

  /// The full path, so it never starts with `-` as an argument of codesign.
  final String root;
  final String codesign;
  final Duration timeLimit;
  final List<(Level, String name, String text)> findings = [];

  /// The programs and libraries of a macOS app.
  final Set<String> _macosPrograms = {};

  /// Returns false when the folder is no build that this command knows.
  Future<bool> run() async {
    if (root.toLowerCase().endsWith('.app') && Directory('$root/Contents').existsSync()) {
      _checkFiles(Directory(root), _checkMacosFile);
      await _checkSignature();
    } else if (_file('flutter_windows.dll').existsSync()) {
      _checkFiles(Directory(root), _checkWindowsFile);
      if (_isMissing('data/app.so')) {
        _add(Level.fail, 'data/app.so', 'missing, so this is a debug build. Build with --release.');
      }
    } else if (_file('lib/libflutter_linux_gtk.so').existsSync()) {
      _checkFiles(Directory(root), _checkLinuxFile);
      if (_isMissing('lib/libapp.so')) {
        _add(Level.fail, 'lib/libapp.so', 'missing, so this is a debug build. Build with --release.');
      }
    } else if (_file('flutter_bootstrap.js').existsSync() || _file('index.html').existsSync()) {
      _checkFiles(Directory(root), _checkWebFile);
      if (_isMissing('flutter_bootstrap.js')) {
        _add(Level.fail, 'flutter_bootstrap.js', 'missing. Build again with flutter build web.');
      }
      if (_isMissing('flutter_service_worker.js')) {
        _add(Level.warn, 'flutter_service_worker.js', 'missing. A visitor of an old version can keep the old app.');
      }
    } else {
      return false;
    }
    return true;
  }

  File _file(String name) => File('$root/$name');

  /// False for a file with no right to read it: that has its own line.
  bool _isMissing(String name) {
    try {
      _file(name).lengthSync();
    } on FileSystemException catch (error) {
      return error is PathNotFoundException;
    }
    return false;
  }

  void _add(Level level, String name, String text) => findings.add((level, name, text));

  String _name(FileSystemEntity entity) =>
      entity.path.substring(root.length + 1).replaceAll(Platform.pathSeparator, '/');

  /// Looks for secrets in each file and gives it to [checkFile]. It follows a
  /// link only to a file inside the folder, because the link has its own name.
  void _checkFiles(Directory folder, void Function(File file, String name) checkFile) {
    final List<FileSystemEntity> entities;
    try {
      entities = folder.listSync(followLinks: false)..sort((a, b) => a.path.compareTo(b.path));
    } on FileSystemException {
      _add(Level.notChecked, folder.path == root ? '.' : _name(folder), 'the folder is not readable.');
      return;
    }
    for (final entity in entities) {
      final name = _name(entity);
      try {
        switch (entity) {
          case Directory():
            _checkFiles(entity, checkFile);
          case File() when entity.statSync().type != FileSystemEntityType.file:
            _add(Level.notChecked, name, 'not a normal file.');
          case File():
            _checkSecret(entity, name);
            checkFile(entity, name);
          case Link():
            final target = File(entity.resolveSymbolicLinksSync());
            if (!'${target.path}${Platform.pathSeparator}'.startsWith('$root${Platform.pathSeparator}')) {
              _add(Level.notChecked, name, 'the link leaves the folder. Replace it with a copy of the file.');
            } else if (FileSystemEntity.isFileSync(target.path)) {
              _checkSecret(target, name);
              checkFile(target, name);
            }
        }
      } on FileSystemException {
        _add(Level.notChecked, name, 'not readable.');
      } on FormatException catch (error) {
        _add(Level.notChecked, name, error.message);
      }
    }
  }

  /// Looks for keys, and for the names of the code.
  void _checkSecret(File file, String name) {
    if (_isSealed(file)) return;
    // `flutter build web --web-content-hash` puts a hash into the name of each asset.
    final base = name.split('/').last.toLowerCase().replaceFirst(RegExp(r'\.[0-9a-f]{8}(?=(\.[^.]*)?$)'), '');
    if (RegExp(r'^\.env\.(?!(example|sample|template)$)|\.env$').hasMatch(base)) {
      _add(Level.fail, name, 'values as readable text. Each person with the build can read them. Remove the file.');
    } else if (RegExp(r'\.(p12|pfx|jks|keystore)$').hasMatch(base)) {
      _add(Level.fail, name, 'a file type for keys. Remove it.');
    } else if (RegExp(r'\.(pem|key|p8|crt|cer)$|^id_(rsa|dsa|ecdsa|ed25519)$').hasMatch(base) &&
            _contains(file, RegExp('-----BEGIN ([A-Z0-9]+ )*PRIVATE KEY-----')) ||
        base.endsWith('.json') && _contains(file, RegExp(r'"private_key"\s*:\s*"-----BEGIN'))) {
      _add(Level.fail, name, 'it has a private key. Remove the file and replace the key at its provider.');
    } else if (base.endsWith('.symbols') && !name.startsWith('canvaskit/')) {
      // The files in canvaskit/ are from Flutter and have only the names of the web engine.
      _add(Level.warn, name, 'it can have the names of your code, which --obfuscate hides. Keep the file, but do not '
          'ship it.');
    }
  }

  void _checkWebFile(File file, String name) {
    final lower = name.toLowerCase();
    if (name == 'flutter_bootstrap.js') {
      _checkWebStart(file, name);
    } else if (RegExp(r'^main\.dart\..*\.map$').hasMatch(lower)) {
      _add(Level.fail, name, 'a source map shows the names and the file paths of your code to each visitor. '
          'Build without --source-maps.');
    } else if (lower == 'main.dart.js.info.json') {
      _add(Level.fail, name, 'it shows the names and the code of your app to each visitor. Build without --dump-info.');
    } else if (lower.endsWith('.map') && name != 'flutter.js.map' && _contains(file, RegExp(r'"mappings"\s*:'))) {
      _add(Level.warn, name, 'a source map. If it is of your own code, remove it.');
    } else if (RegExp(r'^main\.dart(\.[a-f0-9]+)?\.js$').hasMatch(lower) &&
        latin1.decode(_start(file, 23)) == '// Generated by dart2js') {
      _add(Level.warn, name, 'it has all names of your code. This is a debug or profile build, or a build with '
          '--no-minify-js. Build with --release.');
    }
    if (_isSealed(file)) {
      _add(Level.warn, name, 'hidden values of runtime_guard. On web, each visitor gets the file and its key.');
    }
  }

  void _checkWebStart(File file, String name) {
    // flutter.js is a part of this file and also has the name, so look for the `=`.
    if (!_contains(file, RegExp(r'_flutter\.buildConfig\s*=\s*\{'))) {
      _add(Level.fail, name, 'it has no build settings. Build again with flutter build web.');
      return;
    }
    if (!_contains(file, RegExp(r'"useLocalCanvasKit"\s*:\s*true'))) {
      _add(Level.info, name, 'the engine files can come from www.gstatic.com. Permit this host in your '
          'Content-Security-Policy, or build with --no-web-resources-cdn.');
    }
    if (_contains(file, RegExp(r'"compileTarget"\s*:\s*"dart2wasm"'))) {
      _add(Level.info, name, 'the build has WebAssembly. Serve .wasm as application/wasm, and test the '
          'JavaScript build too.');
    }
  }

  void _checkMacosFile(File file, String name) {
    if (_start(file, 4) case [0xcf, 0xfa, 0xed, 0xfe] || [0xca, 0xfe, 0xba, 0xbe || 0xbf]) {
      _macosPrograms.add(file.path);
    }
    if (name.endsWith('/flutter_assets/kernel_blob.bin')) {
      _add(Level.fail, name, 'this is a debug build. Build with --release.');
    } else if (name.endsWith('/App.framework/Versions/A/App')) {
      _checkProfileBuild(file, name);
    }
  }

  void _checkLinuxFile(File file, String name) {
    if (name == 'data/flutter_assets/kernel_blob.bin') {
      _add(Level.fail, name, 'it has the Dart code of a debug build. Build with --release.');
    } else if (name == 'lib/libapp.so') {
      _checkProfileBuild(file, name);
    }
  }

  /// The compiled Dart code has the text `<hash>product ...` in a release build.
  void _checkProfileBuild(File file, String name) {
    if (_contains(file, RegExp('[0-9a-f]{32}release '))) {
      _add(Level.fail, name, 'this is a profile build. Build with --release.');
    }
  }

  void _checkWindowsFile(File file, String name) {
    final lower = name.toLowerCase();
    if (lower == 'data/app.so') {
      _checkProfileBuild(file, name);
    } else if (lower.endsWith('.pdb')) {
      _add(Level.warn, name, 'symbols help a person who studies the program. Keep them, but do not ship them.');
    } else if ((lower.endsWith('.exe') || lower.endsWith('.dll')) && !hasCertificateTable(file)) {
      _add(Level.warn, name, 'no signature. Sign it before you make the installer. An MSIX package can be without '
          'it: the signature of the package covers its files.');
    } else if (lower == 'appxmanifest.xml' && !_hasPackageIntegrity(file)) {
      _add(Level.info, name, 'Windows does not compare the files of the package at the start. Add to <Properties>: '
          '<uap10:PackageIntegrity><uap10:Content Enforcement="on" /></uap10:PackageIntegrity>. The full lines are in '
          'doc/platform-setup.md.');
    }
  }

  Future<void> _checkSignature() async {
    final name = root.split(Platform.pathSeparator).last;
    try {
      final verify = await _askCodesign(['--verify', '--deep', '--strict'], root);
      if (verify.exitCode != 0 && verify.exitCode != 1) {
        _add(Level.notChecked, name, 'codesign gave no answer.');
        return;
      }
      final closed = (verify.stderr as String).contains('Permission denied');
      final details = (await _askCodesign(['-dvv'], root)).stderr as String;
      final entitlements = await _askCodesign(_entitlements, root);
      for (final (level, text) in signatureFindings(closed ? null : verify.exitCode == 0, details,
          entitlements.exitCode == 0 ? entitlements.stdout as String : null)) {
        _add(level, name, text);
      }
      for (final program in _macosPrograms) {
        await _checkMacosProgram(program, details);
      }
    } on ProcessException {
      _add(Level.notChecked, name, 'the signature needs a Mac with the tool codesign.');
    }
  }

  /// Looks at a program inside the app. [appDetails] is the `-dvv` text of the app.
  Future<void> _checkMacosProgram(String program, String appDetails) async {
    final name = _name(File(program));
    final answer = await _askCodesign(['-dvv'], program);
    final entitlements = await _askCodesign(_entitlements, program);
    final details = answer.stderr as String;
    // The main program has the text of the app, and its lines are written already.
    if (details == appDetails) return;
    if (!_isUnsigned(details) && (answer.exitCode != 0 || entitlements.exitCode != 0 || _teamOf(details) == null)) {
      _add(Level.notChecked, name, 'codesign gave no answer.');
      return;
    }
    final appTeam = _teamOf(appDetails);
    if (name == 'Contents/Frameworks/App.framework/Versions/A/App' && appTeam != null && _teamOf(details) != appTeam) {
      _add(Level.fail, name, 'it does not have the Apple team of the app, so checkFiles of MacosGuardConfig reports '
          'the app of each user. Sign App.framework with the certificate of the app.');
    } else if (appTeam != null && appTeam != 'not set' && _isAdHoc(details)) {
      _add(Level.fail, name, 'the signature is ad hoc. Sign it with the certificate of the app.');
    }
    if (_allows(entitlements.stdout as String, _debugRight)) _add(Level.fail, name, _debugRightText);
  }

  static const _entitlements = ['-d', '--entitlements', '-', '--xml'];

  /// `Process.run` has no time limit. A stopped tool has a negative exit code.
  Future<ProcessResult> _askCodesign(List<String> args, String path) async {
    final process = await Process.start(codesign, [...args, path]);
    final timer = Timer(timeLimit, () => process.kill(ProcessSignal.sigkill));
    final (output, errors, code) = await (
      process.stdout.transform(latin1.decoder).join(),
      process.stderr.transform(latin1.decoder).join(),
      process.exitCode,
    ).wait;
    timer.cancel();
    return ProcessResult(process.pid, code, output, errors);
  }
}

const _debugRight = 'com.apple.security.get-task-allow';
const _debugRightText = 'the entitlement $_debugRight permits a debugger. Remove it.';

/// The first value of [pattern] in the text of `codesign -dvv`.
String? _fact(String details, String pattern) {
  // The text before this line is a path, and a path can have line breaks.
  final facts = details.substring(max(0, details.lastIndexOf('\nIdentifier=')));
  return RegExp('^$pattern', multiLine: true).firstMatch(facts)?[1];
}

String? _teamOf(String details) => _fact(details, r'TeamIdentifier=(.+)$');

bool _isUnsigned(String details) => details.contains('code object is not signed at all');

bool _isAdHoc(String details) => _fact(details, 'Signature=(adhoc)') != null;

bool _allows(String? entitlements, String name) =>
    RegExp('<key>${RegExp.escape(name)}</key>\\s*<true\\s*/>').hasMatch(entitlements ?? '');

/// The points in the answers of codesign: the result of `--verify`, or null when
/// it could not read each file, the text of `-dvv`, and the entitlements, or
/// null when codesign gave none because of an error.
List<(Level, String text)> signatureFindings(bool? verified, String details, String? entitlements) {
  if (_isUnsigned(details)) {
    return const [(Level.fail, 'it has no signature. Sign it with a certificate of your Apple team.')];
  }
  String? value(String pattern) => _fact(details, pattern);
  final identifier = value(r'Identifier=(.+)$');
  final flags = int.tryParse(value(r'CodeDirectory .*\bflags=(0x[0-9a-f]+)') ?? '');
  final team = _teamOf(details);
  // The first one is the certificate of the app, the next ones are its issuers.
  final authority = value(r'Authority=(.+)$') ?? '';
  final developerId = authority.startsWith('Developer ID Application:');
  final adHoc = _isAdHoc(details);
  return [
    if (authority == '(unavailable)')
      (Level.notChecked, 'macOS did not answer about the certificate. Run this command outside a sandbox.')
    else if (verified == null)
      (Level.notChecked, 'codesign cannot read each file.')
    else if (!verified)
      (
        Level.fail,
        'codesign does not accept the signature. For the reason, run: '
            'codesign --verify --deep --strict --verbose=4 <path of the app>'
      ),
    if (identifier == null || flags == null || team == null)
      (Level.notChecked, 'the answer of codesign has an unknown form.')
    else ...[
      if (adHoc) (Level.fail, 'the signature is ad hoc. Sign it with a certificate of your Apple team.'),
      if (RegExp('^(Apple Development|Mac Developer):').hasMatch(authority))
        (
          Level.fail,
          'the certificate is for development. Sign with Developer ID Application, or for the Mac App Store with '
              'Apple Distribution.'
        ),
      if (developerId && value('(Timestamp)=') == null)
        (Level.warn, 'no secure time stamp, so Apple refuses the notarization. Sign with --timestamp.'),
      if (flags & 0x10000 == 0)
        (Level.warn, 'the Hardened Runtime is off. Sign with --options runtime. A Mac App Store build can be without it.'),
      if (entitlements == null) (Level.notChecked, 'codesign did not give the entitlements.'),
      if (_allows(entitlements, _debugRight)) (Level.fail, _debugRightText),
      if (_allows(entitlements, 'com.apple.security.cs.disable-library-validation'))
        (
          Level.warn,
          'the entitlement com.apple.security.cs.disable-library-validation permits libraries of other teams. '
              'Remove it if your app loads none.'
        ),
      if (_allows(entitlements, 'com.apple.security.cs.allow-dyld-environment-variables'))
        (
          Level.warn,
          'the entitlement com.apple.security.cs.allow-dyld-environment-variables permits a library in the app by an '
              'environment variable. Remove it.'
        ),
      if (_allows(entitlements, 'com.apple.security.cs.allow-unsigned-executable-memory'))
        (
          Level.warn,
          'the entitlement com.apple.security.cs.allow-unsigned-executable-memory permits code in the memory with no '
              'signature. A Flutter release build does not need it.'
        ),
      if (_allows(entitlements, 'com.apple.security.cs.allow-jit'))
        (
          Level.info,
          'the entitlement com.apple.security.cs.allow-jit is for an app that makes code while it runs. Remove it if '
              "your app does not. If it does and you use hooks, add ignoredReasons: {'mac_unnamed_executable_memory'}."
        ),
      if (team != 'not set')
        (Level.info, "for appIntegrity in MacosGuardConfig: teamIds: ['$team'], bundleIds: ['$identifier'].")
      else if (!adHoc)
        (Level.warn, 'the signature has no Apple team. Other Macs can refuse the app.'),
      if (developerId) (Level.info, 'after the notarization, test it on your Mac: spctl -a -vv <path of the app>'),
    ],
  ];
}

/// True when the MSIX manifest asks Windows to compare the files of the package.
bool _hasPackageIntegrity(File file) =>
    RegExp(r"""<uap10:PackageIntegrity\s*>\s*<uap10:Content\s+Enforcement\s*=\s*["']on["']""")
        .hasMatch(latin1.decode(file.readAsBytesSync()).replaceAll(RegExp('<!--.*?-->', dotAll: true), ''));

bool _isSealed(File file) => isSealed(_start(file, 4));

Uint8List _start(File file, int length) {
  final input = file.openSync();
  try {
    return input.readSync(length);
  } finally {
    input.closeSync();
  }
}

/// Reads in parts, so the size of the file does not matter. [pattern] must
/// match less than 200 characters.
bool _contains(File file, RegExp pattern) {
  final input = file.openSync();
  try {
    var text = '';
    while (true) {
      final bytes = input.readSync(1 << 20);
      if (bytes.isEmpty) return false;
      text = text.substring(max(0, text.length - 200)) + latin1.decode(bytes);
      if (pattern.hasMatch(text)) return true;
    }
  } finally {
    input.closeSync();
  }
}
