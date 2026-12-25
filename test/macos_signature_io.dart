import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/src/guard_config.dart';
import 'package:runtime_guard/src/macos_signature.dart';
import 'package:runtime_guard/src/macos_signature_rules.dart';
import 'package:runtime_guard/src/messages.g.dart';
import 'package:runtime_guard/src/slow_reads.dart';
import 'package:runtime_guard/src/system_call.dart';
import 'package:runtime_guard/src/system_checks_macos.dart';

import 'answer_text.dart';

const _team = 'ABCDE12345';
const _runtime = 0x10000;
const _notMet = -67050;

MacSigningInfo _info({String? team = _team, int flags = _runtime, bool debugger = false, bool libraries = false}) =>
    (team: team, flags: flags, allowsDebugger: debugger, allowsLibraries: libraries);

/// The answers of [checkMacSigner] for a Developer ID app of the correct team.
MacSignature _signer({
  int? validity = 0,
  int permitted = 0,
  int development = _notMet,
  int developerId = 0,
  MacSigningInfo? info = (team: _team, flags: _runtime, allowsDebugger: false, allowsLibraries: false),
}) =>
    (
      validity: validity,
      answers: {
        if (validity == 0) ...{
          MacRequirement.permitted: permitted,
          MacRequirement.permittedDevelopment: development,
          MacRequirement.developerId: developerId,
        },
      },
      info: info,
    );

/// The answers for `installSource()`: only [met] is true.
MacSignature _source(Set<MacRequirement> met, {int? validity = 0, MacSigningInfo? info}) => (
      validity: validity,
      answers: {
        if (validity == 0)
          for (final key in macSourceRequirements.keys) key: met.contains(key) ? 0 : _notMet,
      },
      info: info ?? _info(),
    );

void _sleep() => sleep(const Duration(seconds: 5));

void main() {
  tearDown(() => failingSystemCall = null);

  group('the signer', () {
    String check(MacSignature signature) => textOf(checkMacSigner(signature, const [_team]));

    test('of a permitted copy is clean', () {
      expect(check(_signer()), 'clean');
      expect(check(_signer(developerId: _notMet, info: _info(flags: 0))), 'clean', reason: 'a store copy');
    });

    test('of another copy is detected', () {
      expect(check(_signer(permitted: _notMet)), 'detected mac_signature_mismatch');
      expect(check(_signer(permitted: _notMet, development: 0)), 'detected mac_development_build');
      expect(check(_signer(developerId: _notMet, info: _info(team: 'OTHER12345'))), 'detected mac_signature_mismatch');
    });

    test('has one answer for each status of macOS, and an unknown status is never clean', () {
      for (final MapEntry(key: status, value: answer) in {
        -67050: 'detected mac_signature_mismatch',
        -67062: 'detected mac_signature_mismatch',
        -67063: 'detected mac_code_invalid',
        -67034: 'unknown mac_changed_while_running',
        -67068: 'unknown mac_changed_while_running',
        -67065: 'unknown mac_changed_while_running',
        100002: 'unknown mac_changed_while_running',
        -67061: 'unknown mac_signature_status:-67061',
        -1: 'unknown mac_signature_status:-1',
        1: 'unknown mac_signature_status:1',
      }.entries) {
        expect(check(_signer(validity: status, info: null)), answer);
        expect(check(_signer(permitted: _notMet, development: status)), answer);
        if (status != _notMet) expect(check(_signer(permitted: status)), answer);
      }
    });

    test('that could not be read is unknown', () {
      expect(check(_signer(validity: null)), 'unknown mac_code_not_found');
      expect(check(_signer(info: null)), 'unknown mac_signing_info_unreadable');
      expect(check(_signer(developerId: _notMet, info: _info(team: null))), 'unknown mac_team_unavailable');
    });

    test('names each mistake of the release', () {
      expect(check(_signer(info: _info(debugger: true))), 'detected mac_debug_entitlement');
      expect(check(_signer(info: _info(libraries: true, flags: 0))),
          'detected mac_library_validation_off mac_hardened_runtime_off');
    });
  });

  test('a wrong value never goes into the text of a requirement', () {
    for (final team in ['', 'abcde12345', 'ABCDE1234', '$_team"', '$_team\n']) {
      expect(macSignerRequirements([_team, team], const []), isNull, reason: team);
    }
    for (final bundle in ['', 'com.example"', 'com example', 'com.example\n']) {
      expect(macSignerRequirements(const [_team], [bundle]), isNull, reason: bundle);
    }
    expect(
      macSignerRequirements(const [_team, 'OTHER12345'], const ['com.a', 'com.b'])![MacRequirement.permittedDevelopment],
      'anchor apple generic and (identifier "com.a" or identifier "com.b") and '
      '(certificate leaf[subject.OU] = "$_team" or certificate leaf[subject.OU] = "OTHER12345")',
    );
  });

  test('the team is a signer only when Apple gave the certificate', () {
    MacSignature signature(int apple, {String? team = _team}) =>
        (validity: 0, answers: {MacRequirement.apple: apple}, info: _info(team: team));
    expect(macSigners(signature(0)), [_team]);
    expect(macSigners(signature(0, team: null)), isEmpty);
    expect(macSigners(signature(_notMet)), isEmpty);
    expect(macSigners((validity: null, answers: const {}, info: null)), isEmpty);
  });

  group('the source', () {
    String source(MacSignature signature, {String bundle = '/Applications/A.app', bool quarantined = false}) {
      final InstallSourceMessage(:kind, :signals) =
          macInstallSource((signature: signature, isQuarantined: quarantined, isTranslated: false), bundle);
      return [kind.name, ...signals].join(' ');
    }

    test('is the kind of the certificate', () {
      expect(source(_source({MacRequirement.appStore})), 'appStore');
      expect(source(_source({MacRequirement.testFlight})), 'testFlight');
      expect(source(_source({MacRequirement.developerId, MacRequirement.notarized})), 'developerId mac_notarized');
      expect(source(_source({MacRequirement.development})), 'development');
      expect(source(_source({}, info: _info(team: null, flags: 2))), 'localBuild');
      expect(source(_source({}, validity: -67062)), 'localBuild');
    });

    test('is unknown for another certificate and for a failed read', () {
      expect(source(_source({})), 'unknown mac_signature_status:-67050');
      expect(source(_source({}, validity: -67034)), 'unknown mac_signature_status:-67034');
      expect(source(_source({}, validity: null)), 'unknown mac_code_not_found');
    });

    test('has the signals of the place', () {
      final store = _source({MacRequirement.appStore});
      expect(source(store, bundle: '/Users/a/Applications/B/A.app'), 'appStore');
      expect(source(store, bundle: '/Users/a/Downloads/A.app', quarantined: true),
          'appStore mac_quarantined mac_outside_applications');
      expect(source(store, bundle: '/private/var/folders/a/T/AppTranslocation/b/d/A.app'),
          'appStore mac_translocated mac_outside_applications');
    });

    test('the folder of the app comes from the path of its program', () {
      expect(macBundleOf('/Applications/My App.app/Contents/MacOS/my'), '/Applications/My App.app');
      expect(macBundleOf('/usr/local/bin/tool'), '/usr/local/bin/tool');
    });
  });

  group('checkFiles', () {
    late Duration now;
    late MacFiles files;
    late int reads;
    late MacFileCheck check;
    setUp(() {
      now = Duration.zero;
      reads = 0;
      check = MacFileCheck((_) async {
        reads++;
        return files;
      }, () => now);
    });

    MacFiles seal(int framework, {int control = 0, bool altered = false}) => (
          signature: _source({MacRequirement.developerId}),
          seal: (control: control, framework: framework, isAltered: altered),
        );
    Future<String> look() async => textOf(await check.check(const Duration(seconds: 1)));

    test('an equal seal says nothing more and is read one time', () async {
      files = seal(0);
      expect((await look(), await look(), reads), ('none', 'none', 1));
    });

    test('its sign that the app ignores leaves the answer about the signer', () {
      const changed = (state: CheckState.detected, reasons: ['mac_files_changed']);
      const none = (state: CheckState.notSupported, reasons: ['mac_not_configured']);
      const mismatch = (state: CheckState.detected, reasons: ['mac_signature_mismatch']);
      expect(MacFileCheck.join(none, null), none);
      expect(textOf(MacFileCheck.join(none, changed)), 'detected mac_files_changed ~mac_not_configured');
      expect(textOf(MacFileCheck.join(mismatch, changed)), 'detected mac_signature_mismatch mac_files_changed');
      expect(textOf(MacFileCheck.join(none, (state: CheckState.unknown, reasons: ['mac_files_unreadable']))),
          'unknown mac_files_unreadable');
    });

    test('a difference counts only when it is there one minute later too', () async {
      for (final (status, altered) in [(-67054, true), (-67061, false), (-67050, false)]) {
        now = Duration.zero;
        reads = 0;
        check = MacFileCheck((_) async => (++reads, files).$2, () => now);
        files = seal(status, altered: altered);
        expect(await look(), 'unknown mac_file_check_again');
        now += const Duration(seconds: 59);
        expect((await look(), reads), ('unknown mac_file_check_again', 1));
        now += const Duration(seconds: 1);
        expect(await look(), 'detected mac_files_changed');
        expect((await look(), reads), ('detected mac_files_changed', 2));
      }
    });

    test('two scans with one read are one look', () async {
      files = seal(-67061);
      expect(await Future.wait([look(), look()]), everyElement('unknown mac_file_check_again'));
    });

    test('the end of an update is no difference, and another status starts again', () async {
      files = seal(-67061);
      await look();
      now += const Duration(minutes: 2);
      files = seal(-67050);
      expect(await look(), 'unknown mac_file_check_again');
      now += const Duration(minutes: 2);
      files = seal(0);
      expect(await look(), 'none');
    });

    test('a failed control, an added file and each other status stay unknown', () async {
      for (final (value, answer) in [
        (seal(-67061, control: -67061), 'unknown mac_trust_unavailable'),
        (seal(-67054), 'unknown mac_files_unreadable:-67054'),
        (seal(-67068), 'unknown mac_files_unreadable:-67068'),
        (seal(100013), 'unknown mac_files_unreadable:100013'),
        ((signature: _source({}, validity: -67034), seal: null), 'unknown mac_changed_while_running'),
        ((signature: _source({}, validity: null), seal: null), 'unknown mac_code_not_found'),
        ((signature: _source({MacRequirement.appStore}), seal: null), 'unknown mac_files_store_copy'),
        ((signature: _source({MacRequirement.testFlight}), seal: null), 'unknown mac_files_store_copy'),
      ]) {
        files = value;
        expect((await look(), await look()), (answer, answer));
        now += const Duration(minutes: 2);
      }
    });

    test('an app with no team has nothing to compare', () async {
      files = (signature: _source({}, info: _info(team: null, flags: 2)), seal: null);
      expect(await look(), 'none');
    });
  });

  group('on a real Mac', () {
    test('a failure of each call throws or gives no answer that looks good', () {
      final bundle = macBundleOf(Platform.resolvedExecutable);
      for (final name in [
        'SecCodeCopySelf', 'SecCodeCheckValidity', 'SecRequirementCreateWithString', 'SecCodeCopySigningInformation', //
        'CFDictionaryGetValue', 'CFNumberGetValue', 'CFStringCreateWithCString', 'CFStringGetCString', 'calloc', //
      ]) {
        failingSystemCall = name;
        String signer;
        try {
          signer = checkMacSigner(readMacSignature(macSignerRequirements(const [_team], const [])!), const [_team])
              .state
              .name;
        } on Object {
          signer = 'error';
        }
        // This program has another signer or none, so a real answer is "detected".
        expect(signer, anyOf('unknown', 'error', 'detected'), reason: name);
        if (name.startsWith('SecCodeC') && name != 'SecCodeCopySigningInformation') expect(signer, 'unknown');
        try {
          expect(macSigners(readMacSignature(macTeamRequirements)), isEmpty, reason: name);
        } on Error catch (error) {
          expect(error, isNot(isA<TestFailure>()));
        }
      }
      failingSystemCall = 'getxattr';
      expect(isQuarantined(bundle), isFalse);
      failingSystemCall = 'sysctlbyname';
      expect(() => readMacOrigin(bundle, macSourceRequirements), returnsNormally);
    });

    test('a slow read of the files does not take the answer about the signer', () async {
      final checks = MacosChecks(const MacosGuardConfig(
        checks: {Threat.appIntegrity},
        teamIds: [_team],
        checkFiles: true,
      ));
      const limit = Duration(seconds: 4);
      Future<String> check() async => textOf(await checks.check(Threat.appIntegrity, limit: limit).timeout(limit));

      final blocks = SlowReads.shared.run('block', _sleep, limit: const Duration(seconds: 10));
      await expectLater(check(), throwsA(isA<TimeoutException>()), reason: 'the signer is not known yet');
      await blocks;
      // Now the signer is known, and the scan has its answer before the end of its time.
      expect(await check(), startsWith('detected mac_signature_mismatch'));
      final blocksAgain = SlowReads.shared.run('block', _sleep, limit: const Duration(seconds: 10));
      expect(await check(), startsWith('detected mac_signature_mismatch'));
      await blocksAgain;
    });

    test('the mark of a download is read', () {
      final folder = Directory.systemTemp.createTempSync('runtime_guard_quarantine');
      addTearDown(() => folder.deleteSync(recursive: true));
      expect(isQuarantined(folder.path), isFalse);
      expect(Process.runSync('xattr', ['-w', 'com.apple.quarantine', '0081;0;Test;', folder.path]).exitCode, 0);
      expect(isQuarantined(folder.path), isTrue);
    });

    test('the Dart VM with its Developer ID meets its own team, and no other one', () async {
      final sdk = '${Platform.environment['FLUTTER_ROOT']}/bin/cache/dart-sdk/bin';
      final details = Process.runSync('codesign', ['-dvv', '$sdk/dartvm']).stderr as String;
      String value(String name) => RegExp('^$name=(.+)\$', multiLine: true).firstMatch(details)![1]!;
      final (team, identifier) = (value('TeamIdentifier'), value('Identifier'));

      Future<MacSignature> read(Map<MacRequirement, String> requirements) async {
        final result = await Process.run('$sdk/dart', [
          'test/macos_signature_probe.dart',
          for (final MapEntry(:key, :value) in requirements.entries) ...[key.name, value],
        ]);
        expect(result.exitCode, 0, reason: '${result.stderr}');
        final json = jsonDecode(result.stdout as String) as Map<String, Object?>;
        return (
          validity: json['validity'] as int?,
          answers: {
            for (final MapEntry(:key, :value) in (json['answers']! as Map<String, Object?>).entries)
              MacRequirement.values.byName(key): value! as int,
          },
          info: (
            team: json['team'] as String?,
            flags: json['flags']! as int,
            allowsDebugger: json['allowsDebugger']! as bool,
            allowsLibraries: json['allowsLibraries']! as bool,
          ),
        );
      }

      Future<String> signer(String team, String identifier) async =>
          textOf(checkMacSigner(await read(macSignerRequirements([team], [identifier])!), [team]));

      // The Dart VM permits foreign libraries, so it has this one mistake.
      final rights = Process.runSync('codesign', ['-d', '--entitlements', '-', '$sdk/dartvm']).stdout as String;
      expect(await signer(team, identifier),
          rights.contains('disable-library-validation') ? 'detected mac_library_validation_off' : 'clean');
      expect(await signer(_team, identifier), 'detected mac_signature_mismatch');
      expect(await signer(team, 'com.example.other'), 'detected mac_signature_mismatch');
      expect(macSigners(await read(macTeamRequirements)), [team]);
      final source = macInstallSource(
        (signature: await read(macSourceRequirements), isQuarantined: false, isTranslated: false),
        '/Applications/A.app',
      );
      // This program cannot carry the ticket of Apple, so only a Mac that asked for it knows the notarization.
      final isKnown = Process.runSync('codesign', ['-v', '-R=notarized', '$sdk/dartvm']).exitCode == 0;
      expect((source.kind, '${source.signals}'), (InstallSourceKind.developerId, isKnown ? '[mac_notarized]' : '[]'));
    }, timeout: const Timeout(Duration(minutes: 3)));

    group('the seal', () {
      late Directory folder;
      late String framework;
      const rule = 'identifier "com.example.framework"';

      void sign(String path, String identifier) {
        final result = Process.runSync('codesign', ['-f', '-s', '-', '-i', identifier, path]);
        expect(result.exitCode, 0, reason: '${result.stderr}');
      }

      setUp(() {
        folder = Directory.systemTemp.createTempSync('runtime_guard_seal');
        framework = '${folder.path}/A.app/Contents/Frameworks/App.framework';
        const plist = '<plist version="1.0"><dict><key>CFBundleExecutable</key><string>App</string>'
            '<key>CFBundleIdentifier</key><string>com.example.framework</string></dict></plist>';
        void add(String path, String text) => (File(path)..createSync(recursive: true)).writeAsStringSync(text);
        add('$framework/Versions/A/Resources/Info.plist', plist);
        add('$framework/Versions/A/Resources/a.txt', 'a');
        File('/usr/bin/true').copySync('$framework/Versions/A/App');
        Link('$framework/Versions/Current').createSync('A');
        Link('$framework/App').createSync('Versions/Current/App');
        Link('$framework/Resources').createSync('Versions/Current/Resources');
        sign('$framework/Versions/A', 'com.example.framework');
        add('${folder.path}/A.app/Contents/Info.plist', plist);
        Directory('${folder.path}/A.app/Contents/MacOS').createSync();
        File('/usr/bin/true').copySync('${folder.path}/A.app/Contents/MacOS/App');
        sign('${folder.path}/A.app', 'com.example.framework');
      });
      tearDown(() => folder.deleteSync(recursive: true));

      MacSeal read() => readMacSeal('${folder.path}/A.app', rule);
      final asset = 'Versions/A/Resources/a.txt';

      test('names the state of App.framework', () {
        expect(read(), (control: 0, framework: 0, isAltered: false));
        File('$framework/Versions/A/Resources/._a').createSync();
        expect(read(), (control: 0, framework: -67054, isAltered: false), reason: 'an added file');
        File('$framework/$asset').writeAsStringSync('b');
        expect(read(), (control: 0, framework: -67054, isAltered: true), reason: 'also a changed file');
        File('$framework/$asset').deleteSync();
        expect(read(), (control: 0, framework: -67054, isAltered: true), reason: 'a missing file');
        sign('$framework/Versions/A', 'com.example.other');
        expect(read(), (control: 0, framework: -67050, isAltered: false), reason: 'another signer');
        Directory(framework).deleteSync(recursive: true);
        expect(read().framework, isNot(anyOf(0, -67054, -67061, -67050)), reason: 'no framework');
      });

      test('a failure of each call is no equal seal and no difference', () {
        File('$framework/$asset').writeAsStringSync('b');
        for (final name in ['SecStaticCodeCreateWithPath', 'SecStaticCodeCheckValidityWithErrors']) {
          failingSystemCall = name;
          expect(read(), (control: -1, framework: -1, isAltered: false), reason: name);
        }
        failingSystemCall = 'CFErrorCopyUserInfo';
        expect(read(), (control: 0, framework: -67054, isAltered: false));
        for (final name in ['CFURLCreateWithFileSystemPath', 'SecRequirementCreateWithString', 'calloc']) {
          failingSystemCall = name;
          expect(read, throwsA(isA<Error>()), reason: name);
        }
      });
    });
  }, skip: Platform.isMacOS ? false : 'needs a Mac');
}
