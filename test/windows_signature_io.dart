import 'dart:ffi';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/src/messages.g.dart';
import 'package:runtime_guard/src/system_call.dart';
import 'package:runtime_guard/src/windows_signature.dart';
import 'package:runtime_guard/src/windows_signature_rules.dart';

import 'answer_text.dart';
import 'process_usage.dart';

const _name = 'CN=Example Ltd; O=Example Ltd';
const _family = 'Example.App_8wekyb3d8bbwe';
const _folder = r'C:\Program Files\WindowsApps\Example.App_1.0.0.0_x64__8wekyb3d8bbwe';
const _package = (fullName: 'Example.App_1.0.0.0_x64__8wekyb3d8bbwe', family: _family, folder: _folder);

WindowsCopy _signed(int? status, [String? signer = _name, WindowsPackage? package]) =>
    (package: package, signature: (status: status, signer: signer));

void main() {
  tearDown(() => failingSystemCall = null);

  group('the signer', () {
    String check(WindowsCopy copy) => textOf(checkWindowsSigner(copy, const [_name, _family]));

    test('has one answer for each status of Windows, and an unknown status is never clean', () {
      for (final (status, signer, answer) in [
        (0, _name, 'clean win_only_exe_checked'),
        (0, 'CN=Other', 'detected win_other_signer'),
        (0, null, 'unknown win_signer_unreadable'),
        (null, null, 'detected win_not_signed'),
        (0x80096010, null, 'detected win_signature_broken'),
        (0x80096010, _name, 'detected win_signature_broken'),
        for (final noRoot in [0x800B0109, 0x800B010A]) ...[
          (noRoot, 'CN=Other', 'detected win_other_signer'),
          (noRoot, _name, 'unknown win_root_missing'),
          (noRoot, null, 'unknown win_root_missing'),
        ],
        // An error of the call, an expired and a revoked certificate, and a number that nobody knows.
        for (final other in [0xFFFFFFFF, 0x800B0100, 0x800B0101, 0x800B010C, 0x80092026, 1])
          (other, _name, 'unknown win_signer_unreadable'),
      ]) {
        expect(check(_signed(status, signer)), answer, reason: '$status $signer');
      }
    });

    test('of an MSIX package is its family name', () {
      expect(check((package: _package, signature: null)), 'clean');
      expect(
        textOf(checkWindowsSigner((package: _package, signature: null), const [_name])),
        'detected win_other_package',
      );
    });

    test('of a program that is not in the folder of its package is a threat only when the program is changed', () {
      expect(check(_signed(null, null, _package)), 'unknown win_signer_unreadable');
      expect(check(_signed(0, _name, _package)), 'clean win_only_exe_checked');
      for (final status in [0, 0x800B0109, 0x800B010A]) {
        expect(check(_signed(status, 'CN=Other', _package)), 'unknown win_signer_unreadable', reason: '$status');
      }
      expect(check(_signed(0x80096010, 'CN=Other', _package)), 'detected win_signature_broken');
    });

    test('is a value for the app only when Windows trusts it', () {
      expect(windowsSigners(_signed(0)), [_name]);
      expect(windowsSigners((package: _package, signature: null)), [_family]);
      for (final copy in [_signed(0, null), _signed(0x800B0109), _signed(0x80096010), _signed(null, null)]) {
        expect(windowsSigners(copy), isEmpty);
      }
    });
  });

  group('the source', () {
    test('has one kind for each origin of Windows', () {
      for (final (origin, kind) in [
        (0, 'unknown [win_origin:0]'),
        (1, 'development []'),
        (2, 'unknown [win_origin:2]'),
        (3, 'microsoftStore []'),
        (4, 'development []'),
        (5, 'packageFile []'),
        (6, 'enterprise []'),
        (7, 'unknown [win_origin:7]'),
      ]) {
        final source = windowsInstallSource(origin);
        expect('${source.kind.name} ${source.signals}', kind);
      }
      final source = windowsInstallSource(null);
      expect('${source.kind.name} ${source.signals}', 'unknown [win_no_package]');
    });

    test('with a list, a copy with no package is not from a permitted source', () {
      String check(int? origin, [Set<InstallSourceKind> allowed = const {InstallSourceKind.microsoftStore}]) =>
          textOf(checkWindowsSource(windowsInstallSource(origin), allowed));
      expect(check(3), 'clean');
      expect(check(5), 'detected win_source_not_allowed:packageFile');
      expect(check(5, {InstallSourceKind.packageFile}), 'clean');
      expect(check(null), 'detected win_source_not_allowed:no_package');
      expect(check(2), 'unknown win_source_unreadable');
      expect(check(2, {InstallSourceKind.unknown}), 'unknown win_source_unreadable');
    });
  });

  test('a program is in the package only below its folder', () {
    for (final (program, isInside) in [
      ('$_folder\\app.exe', true),
      ('${_folder.toUpperCase()}\\bin\\APP.EXE', true),
      ('$_folder-other\\app.exe', false),
      (_folder, false),
      (r'C:\Program Files\Example\app.exe', false),
    ]) {
      expect(isInWindowsFolder(program, _folder), isInside, reason: program);
      expect(isInWindowsFolder(program, '$_folder\\'), isInside, reason: program);
    }
  });

  test('the structures have the size of Windows', () {
    expect(windowsSignatureSizes, (file: 32, data: 88));
  }, skip: sizeOf<IntPtr>() == 8 ? false : 'needs a 64-bit system');

  group('on a real computer', () {
    const microsoft = 'CN=Microsoft Corporation; O=Microsoft Corporation';

    test('the signer of a program of Microsoft is read', () {
      final signature = readWindowsSignature(signedProgram);
      expect(signature, (status: 0, signer: microsoft));
    });

    test('a changed program is broken, and one with no table has no signature', () {
      final folder = Directory.systemTemp.createTempSync('runtime_guard_signature');
      addTearDown(() => folder.deleteSync(recursive: true));
      final copy = File('${folder.path}\\copy.exe');
      final bytes = File(signedProgram).readAsBytesSync();
      bytes[bytes.length ~/ 2] ^= 1;
      copy.writeAsBytesSync(bytes);
      expect(readWindowsSignature(copy.path).status, 0x80096010);
      // Windows keeps the signature of this one in a catalog.
      expect(readWindowsSignature(r'C:\Windows\System32\notepad.exe'), (status: null, signer: null));
      expect(() => readWindowsSignature('${folder.path}\\missing.exe'), throwsA(isA<FileSystemException>()));
    });

    test('this test program has no package', () {
      expect(readWindowsPackage(), isNull);
      expect(windowsInstallSource(readWindowsOrigin()).signals, ['win_no_package']);
    });

    test('a failure of each call throws or gives an answer that is never clean, and leaves nothing open', () {
      final wrong = {
        'GetCurrentPackageFamilyName': 'error',
        'WinVerifyTrust': 'unknown win_signer_unreadable',
        'WTHelperProvDataFromStateData': 'unknown win_signer_unreadable',
        'WTHelperGetProvSignerFromChain': 'unknown win_signer_unreadable',
        'WTHelperGetProvCertFromChain': 'unknown win_signer_unreadable',
        'CertGetNameStringW': 'unknown win_signer_unreadable',
        'LocalAlloc': 'error',
      };
      String check() {
        try {
          return textOf(checkWindowsSigner(readWindowsCopy(signedProgram), const [microsoft]));
        } on Object {
          return 'error';
        }
      }

      expect(check(), 'clean win_only_exe_checked');
      final handles = openHandles();
      for (final MapEntry(:key, :value) in wrong.entries) {
        failingSystemCall = key;
        for (var i = 0; i < 20; i++) {
          expect(check(), value, reason: key);
        }
      }
      expect(openHandles() - handles, lessThan(20));
    });
  }, skip: Platform.isWindows ? false : 'needs Windows');
}
