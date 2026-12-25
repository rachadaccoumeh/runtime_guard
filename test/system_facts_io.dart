import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/src/linux_facts.dart';
import 'package:runtime_guard/src/macos_facts.dart';
import 'package:runtime_guard/src/macos_process.dart';
import 'package:runtime_guard/src/no_such_fact.dart';
import 'package:runtime_guard/src/system_call.dart';
import 'package:runtime_guard/src/system_checks_linux.dart';
import 'package:runtime_guard/src/system_checks_macos.dart';
import 'package:runtime_guard/src/system_checks_windows.dart';
import 'package:runtime_guard/src/system_fact.dart';
import 'package:runtime_guard/src/system_fact_reads.dart';
import 'package:runtime_guard/src/windows_app_code.dart';
import 'package:runtime_guard/src/windows_facts.dart';
import 'package:runtime_guard/src/windows_native.dart';

import 'process_usage.dart';

final Matcher _throwsNoFact = throwsA(isA<NoSuchFact>());

bool _yes() => true;
Never _fails() => throw ArgumentError('no such function');
Never _hasNone() => throw const NoSuchFact();
bool _hangs() {
  sleep(const Duration(milliseconds: 400));
  return true;
}

void main() {
  tearDown(() => failingSystemCall = null);

  group('the reads', () {
    const reads = {
      SystemFact.secureBoot: _yes,
      SystemFact.sandbox: _fails,
      SystemFact.antivirusActive: _hasNone,
      SystemFact.screenLocked: _hangs,
    };

    test('a failed read is null, and a fact that is not there has no key', () async {
      expect(await readFacts(const {}, reads), isEmpty);
      expect(await readFacts({SystemFact.secureBoot}, reads), {SystemFact.secureBoot: true});
      final all = {SystemFact.timeZone, SystemFact.sandbox, SystemFact.antivirusActive, SystemFact.secureBoot};
      const answer = {SystemFact.sandbox: null, SystemFact.secureBoot: true};
      expect(await readFacts(all, reads), answer);
      expect(await readFacts(all, reads, inMain: all), answer);
    });

    test('a read that hangs is null and does not take the other facts', () async {
      expect(
        await readFacts(reads.keys.toSet(), reads, limit: const Duration(milliseconds: 300)),
        {SystemFact.secureBoot: true, SystemFact.sandbox: null, SystemFact.screenLocked: null},
      );
      // The next test starts with an empty queue.
      await Future<void>.delayed(const Duration(milliseconds: 400));
    });
  });

  test('each fact has a reader on a system or is one of the page', () {
    const page = {
      SystemFact.secureContext, SystemFact.crossOriginIsolated, SystemFact.installedAsApp, //
      SystemFact.storagePersistent, SystemFact.passkeyDevice, SystemFact.timeZone, SystemFact.serviceWorker, //
      SystemFact.contactedHosts, SystemFact.inlineScriptBlocked, SystemFact.evalBlocked, //
      SystemFact.trustedTypesRequired, //
    };
    expect(
      {...windowsFacts.keys, ...macosFacts.keys, ...linuxFacts.keys},
      SystemFact.values.toSet().difference(page),
    );
  });

  group('Windows', _windows);
  group('Linux', _linux);
  group('macOS', _macos);
}

void _windows() {
  test('the answer about the TPM', () {
    expect(isWindowsTpm2(0, 2), isTrue);
    expect(isWindowsTpm2(0, 1), isFalse);
    expect(isWindowsTpm2(0x8028400f, 0), isFalse);
    expect(isWindowsTpm2(0x80284008, 0), isNull);
    expect(isWindowsTpm2(0, 0), isNull);
  });

  test('the answer about the antivirus', () {
    expect(isAntivirusGood(0, 0), isTrue);
    expect(isAntivirusGood(0, 2), isFalse);
    expect(isAntivirusGood(0, 3), isFalse);
    // Windows does not look at the antivirus.
    expect(isAntivirusGood(0, 1), isNull);
    // The service does not run, and then Windows always says "poor".
    expect(isAntivirusGood(1, 2), isNull);
    expect(isAntivirusGood(-1, 0), isNull);
  });

  test('a library from outside the app and Windows has only its name', () {
    List<String>? foreign(List<String> paths) => foreignWindowsLibraries(
          [r'C:\Users\a\App\app.exe', ...paths],
          programs: [r'C:\Users\a\app\App.exe'],
          windowsFolder: r'C:\Windows',
        );
    expect(
      foreign([
        r'c:\WINDOWS\System32\ntdll.dll',
        r'C:\Users\a\App\flutter_windows.dll',
        r'\\?\C:\Users\a\App\plugins\b.dll',
        r'C:\Program Files\WindowsApps\Microsoft.VCLibs_1\vcruntime.dll',
        r'D:\WindowsApps\Microsoft.VCLibs_1\vcruntime.dll',
      ]),
      isEmpty,
    );
    // Folders that each user can write or make.
    expect(
      foreign([
        r'C:\Users\a\AppData\Local\Microsoft\WindowsApps\a.dll',
        r'C:\Windows\Temp\b.dll',
        r'D:\x\windowsapps\c.dll',
        r'C:\WindowsApps\d.dll',
      ]),
      ['a.dll', 'b.dll', 'c.dll', 'd.dll'],
    );
    // Somebody started the app through a link, so Windows and Dart name two folders.
    expect(
      foreignWindowsLibraries(
        const [r'D:\app\current\app.exe', r'D:\app\current\a.dll', r'D:\app\1.2\b.dll', r'D:\app\c.dll'],
        programs: const [r'D:\app\1.2\app.exe', r'D:\app\current\app.exe'],
        windowsFolder: r'C:\Windows',
      ),
      ['c.dll'],
    );
    expect(
      foreign([r'C:\Program Files\Any\tool.dll', r'C:\Users\a\App2\x.dll', r'C:\Windows2\y.dll', r'D:\any\TOOL.dll']),
      ['tool.dll', 'x.dll', 'y.dll', 'TOOL.dll'],
    );
    expect(foreign([for (var i = 0; i < 20; i++) 'D:\\$i.dll']), hasLength(10));
    // The list does not have the app itself, so it is not the list of this app.
    expect(foreignWindowsLibraries(const ['D:\\x.dll'], programs: const [r'C:\app.exe'], windowsFolder: r'C:\Windows'), isNull);
  });

  test('the code of a program is in the parts that run and that nobody writes', () {
    final image = ByteData(0x400)
      ..setUint16(0, 0x5a4d, Endian.little)
      ..setUint32(60, 0x80, Endian.little)
      ..setUint32(0x80, 0x4550, Endian.little)
      ..setUint16(0x86, 3, Endian.little)
      ..setUint16(0x94, 0xf0, Endian.little);
    for (final (index, (size, start, rights)) in [
      (0x1800, 0x1000, 0x60000020), // .text
      (0x100, 0x3000, 0xc0000040), // .data
      (0x100, 0x4000, 0xe0000020), // a part that also permits a write
    ].indexed) {
      final section = 0x80 + 24 + 0xf0 + index * 40;
      image
        ..setUint32(section + 8, size, Endian.little)
        ..setUint32(section + 12, start, Endian.little)
        ..setUint32(section + 36, rights, Endian.little);
    }
    ByteData? read(int offset, int length) =>
        offset + length > image.lengthInBytes ? null : ByteData.sublistView(image, offset, offset + length);
    expect(codePagesOf(read), [0x1000, 0x2000]);
    expect(codePagesOf((offset, length) => null), isNull);
    expect(codePagesOf((offset, length) => offset > 0x100 ? null : read(offset, length)), isNull);
    image.setUint32(0x80, 0, Endian.little);
    expect(codePagesOf(read), isNull);
    image.setUint16(0, 0, Endian.little);
    expect(codePagesOf(read), isNull);
  });

  test('a page of the code that is not shared was changed', () {
    const shared = 0x8001;
    expect(hasChangedPage(const [shared, shared]), isFalse);
    expect(hasChangedPage(const [shared, 0x0001]), isTrue);
    // A page that is not in the memory says nothing.
    expect(hasChangedPage(const [shared, 0]), isNull);
    expect(hasChangedPage(const [0, 0x0001]), isTrue);
    expect(hasChangedPage(const [0, 0]), isNull);
    expect(hasChangedPage(const []), isNull);
  });

  group('on a real computer', () {
    test('each fact answers, and no value is a path', () async {
      final facts = await WindowsCalls().systemFacts(windowsFacts.keys.toSet());
      printOnFailure('$facts');
      expect(facts.keys, containsAll(windowsFacts.keys.toSet().difference({SystemFact.antivirusActive})));
      expect(facts[SystemFact.memoryIntegrity], isA<bool>());
      expect(facts[SystemFact.developerMode], isA<bool>());
      expect(facts[SystemFact.remoteSession], isA<bool>());
      expect(facts[SystemFact.sandbox], '');
      expect(facts[SystemFact.emulatedProcessor], Abi.current() == Abi.windowsX64 ? isA<bool>() : isFalse);
      expect(facts[SystemFact.foreignLibraries], isA<List<String>>());
      expect(facts[SystemFact.foreignLibraries].toString(), isNot(contains(r'\')));
      // The test program does not have the library of Flutter for Windows.
      expect(facts[SystemFact.changedAppCode], isNull);
    });

    test('a library of the user is a foreign one', () {
      final folder = Directory.systemTemp.createTempSync('runtime_guard_facts');
      final file = File(r'C:\Windows\System32\version.dll').copySync('${folder.path}\\rg_other.dll');
      final library = DynamicLibrary.open(file.path);
      try {
        expect(readForeignWindowsLibraries(), contains('rg_other.dll'));
      } finally {
        library.close();
        folder.deleteSync(recursive: true);
      }
      expect(readForeignWindowsLibraries(), isNot(contains('rg_other.dll')));
    });

    test('the code of this program is not changed, and one written byte is found', () {
      final folder = Directory.systemTemp.createTempSync('runtime_guard_facts');
      File(r'C:\Windows\System32\version.dll').copySync('${folder.path}\\rg_code.dll');
      final library = DynamicLibrary.open('${folder.path}\\rg_code.dll');
      final kernel32 = DynamicLibrary.open('kernel32.dll');
      final protect = kernel32.lookupFunction<Int32 Function(Pointer<Uint8>, Size, Uint32, Pointer<Uint32>),
          int Function(Pointer<Uint8>, int, int, Pointer<Uint32>)>('VirtualProtect');
      final handle = kernel32.lookupFunction<Pointer<Uint8> Function(Pointer<Uint16>),
          Pointer<Uint8> Function(Pointer<Uint16>)>('GetModuleHandleW');
      try {
        expect(readChangedWindowsCode(const [null, 'rg_code.dll']), isEmpty);
        withMemory((memory) {
          final start = handle(memory.wide('rg_code.dll'));
          final code = start + codePagesOf((offset, length) => ByteData.sublistView((start + offset).asTypedList(length)))!.first;
          final old = memory<Uint32>(4);
          expect(protect(code, 1, 0x40, old), isNot(0));
          code.value = code.value;
          expect(protect(code, 1, old.value, old), isNot(0));
        });
        expect(readChangedWindowsCode(const [null, 'rg_code.dll']), ['rg_code.dll']);
      } finally {
        library.close();
        folder.deleteSync(recursive: true);
      }
      expect(readChangedWindowsCode(const ['rg_missing.dll']), isNull);
    });

    test('a failure of each call is null or an error, never false, and leaves nothing open', () {
      final handles = openHandles();
      for (var i = 0; i < 20; i++) {
        for (final (name, facts) in [
          ('RegGetValueW', [SystemFact.secureBoot, SystemFact.developerMode]),
          ('NtQuerySystemInformation', [SystemFact.memoryIntegrity]),
          ('Tbsi_GetDeviceInfo', [SystemFact.secureHardware]),
          ('WscGetSecurityProviderHealth', [SystemFact.antivirusActive]),
          ('CertOpenStore', [SystemFact.addedRootCertificates]),
          ('WTSQuerySessionInformationW', [SystemFact.screenLocked]),
          ('IsWow64Process2', [SystemFact.emulatedProcessor]),
          ('GetTokenInformation', [SystemFact.sandbox, SystemFact.appFolderWritable]),
          ('K32EnumProcessModulesEx', [SystemFact.foreignLibraries]),
          ('GetModuleHandleW', [SystemFact.changedAppCode]),
        ]) {
          for (final fact in facts) {
            Object? value;
            try {
              failingSystemCall = name;
              value = windowsFacts[fact]!();
            } on NoSuchFact {
              value = null;
            } finally {
              failingSystemCall = null;
            }
            expect(value, isNull, reason: '$name, $fact');
          }
        }
        for (final name in ['K32QueryWorkingSetEx', 'ReadProcessMemory']) {
          failingSystemCall = name;
          expect(readChangedWindowsCode(const [null]), isNull, reason: name);
        }
        failingSystemCall = null;
      }
      expect(openHandles() - handles, lessThan(20));
    });
  }, skip: Platform.isWindows ? false : 'needs Windows');
}

const _maps = '55d0-55d1 r-xp 00001000 08:01 11    /home/a/app/app name\n'
    '7f00-7f01 r--p 00000000 08:01 12    /home/a/data.bin\n'
    '7f01-7f02 r-xp 00001000 08:01 13    /usr/lib/x86_64-linux-gnu/libgtk-3.so.0\n'
    '7f02-7f03 r-xp 00001000 08:01 14    /home/a/app/lib/libapp.so\n'
    '7f03-7f04 r-xp 00001000 08:01 15    /lib64/ld-linux-x86-64.so.2\n'
    '7f04-7f05 r-xp 00001000 00:00 0     [vdso]\n'
    '7f05-7f06 rwxp 00000000 00:00 0 \n';

void _linux() {
  test('a library from outside the app and Linux has only its name', () {
    List<String>? foreign(String more) =>
        foreignLinuxLibraries('$_maps$more', program: '/home/a/app/app name', folders: const ['/home/a/app']);
    expect(foreign(''), isEmpty);
    expect(
      foreign('7f10-7f11 r-xp 0 08:01 16    /home/a/.steam/overlay.so\n'
          '7f11-7f12 r-xp 0 08:01 16    /home/a/.steam/overlay.so\n'
          '7f12-7f13 r-xp 0 08:01 17    /opt/any/lib one.so (deleted)\n'
          '7f13-7f14 r-xp 0 00:01 18    /memfd:made.so (deleted)\n'
          '7f14-7f15 r-xp 0 08:01 19    /home/a/app2/near.so\n'),
      ['overlay.so', 'lib one.so', 'made.so', 'near.so'],
    );
    for (final folder in ['/app/lib', '/snap/gnome-46/1', '/var/lib/snapd/snap/core22/1', '/nix/store/x', '/gnu/store/x', '/lib/x86_64-linux-gnu']) {
      expect(foreign('7f10-7f11 r-xp 0 08:01 16    $folder/x.so\n'), isEmpty, reason: folder);
    }
    expect(foreign([for (var i = 0; i < 20; i++) '7f10-7f11 r-xp 0 08:01 16    /x/$i.so\n'].join()), hasLength(10));
    // The list does not have the app itself, so it is not the list of this app.
    expect(foreignLinuxLibraries(_maps, program: '/home/a/other', folders: const ['/home/a']), isNull);
    expect(foreignLinuxLibraries('', program: '/home/a/other', folders: const ['/home/a']), isNull);
  });

  test('the mount of a folder is the longest one, and the last of two', () {
    const mounts = '22 1 253:0 / / rw,relatime shared:1 - ext4 /dev/mapper/root rw\n'
        '30 22 0:40 / /home rw shared:2 - btrfs /dev/mapper/old rw\n'
        '31 22 0:41 / /home rw shared:2 master:4 - btrfs /dev/mapper/home rw\n'
        r'32 22 8:1 / /home/a\040b rw - ext4 /dev/sda\0401 rw' '\n'
        '33 22 0:5 / /dev rw - devtmpfs udev rw\n';
    expect(linuxDeviceOf('/home/x', mounts), (path: '/dev/mapper/home', isBtrfs: true));
    expect(linuxDeviceOf('/homework', mounts), (path: '/dev/mapper/root', isBtrfs: false));
    expect(linuxDeviceOf('/home/a b/c', mounts), (path: '/dev/sda 1', isBtrfs: false));
    expect(linuxDeviceOf('/dev/shm', mounts), isNull);
    expect(linuxDeviceOf('/home/x', ''), isNull);
    expect(linuxDeviceOf('/home/x', 'text\n'), isNull);
  });

  test('the names of the variables, with no value', () {
    List<String> names(Map<String, String> environment) => readLoaderVariables(environment, preloadFile: '/no/file');
    expect(names(const {'LD_PRELOAD': '/home/a/secret.so', 'LD_LIBRARY_PATH': '/x', 'LD_AUDIT': '', 'PATH': '/bin'}),
        ['LD_PRELOAD', 'LD_LIBRARY_PATH']);
    expect(names(const {}), isEmpty);
  });

  group('with files', () {
    late Directory folder;
    setUp(() => folder = Directory(Directory.systemTemp.createTempSync('runtime_guard_facts').resolveSymbolicLinksSync()));
    tearDown(() => folder.deleteSync(recursive: true));

    void write(String name, Object content) {
      final file = File('${folder.path}/$name')..createSync(recursive: true);
      content is String ? file.writeAsStringSync(content) : file.writeAsBytesSync(content as List<int>);
    }

    test('Secure Boot needs both values of the firmware', () {
      bool? read() => readLinuxSecureBoot(firmware: '${folder.path}/efi');
      expect(read, _throwsNoFact);
      Directory('${folder.path}/efi').createSync();
      // The folder of the values is not there.
      expect(read, throwsA(isA<FileSystemException>()));
      const id = '8be4df61-93ca-11d2-aa0d-00e098032b8c';
      for (final (secure, setup, answer) in [
        ([6, 0, 0, 0, 1], [6, 0, 0, 0, 0], true),
        ([6, 0, 0, 0, 0], [6, 0, 0, 0, 0], false),
        ([6, 0, 0, 0, 1], [6, 0, 0, 0, 1], false),
        ([6, 0, 0, 0], [6, 0, 0, 0, 0], null),
        ([6, 0, 0, 0, 7], [6, 0, 0, 0, 0], null),
        ([6, 0, 0, 0, 1], <int>[], null),
      ]) {
        write('efi/efivars/SecureBoot-$id', secure);
        write('efi/efivars/SetupMode-$id', setup);
        expect(read(), answer, reason: '$secure $setup');
      }
    });

    test('a TPM counts only with version 2', () {
      bool read() => readLinuxTpm(folder: '${folder.path}/tpm');
      // Linux with no driver for it says nothing about the computer.
      expect(read, throwsA(isA<FileSystemException>()));
      Directory('${folder.path}/tpm').createSync();
      expect(read(), isFalse);
      write('tpm/tpm0/tpm_version_major', '1\n');
      expect(read(), isFalse);
      write('tpm/tpm1/tpm_version_major', '2\n');
      expect(read(), isTrue);
      Directory('${folder.path}/tpm/tpm2').createSync();
      expect(read, throwsA(isA<FileSystemException>()));
    });

    test('the sandbox has one name', () {
      write('snap/app/12/app', '');
      String read([Map<String, String> environment = const {}]) => readLinuxSandbox(
            '${folder.path}/snap/app/12/app',
            environment: environment,
            flatpakInfo: '${folder.path}/flatpak-info',
            podmanMark: '${folder.path}/containerenv',
            dockerMark: '${folder.path}/dockerenv',
          );
      expect(read(), '');
      write('dockerenv', '');
      expect(read(), 'docker');
      write('containerenv', '');
      expect(read(), 'podman');
      expect(read({'SNAP': '${folder.path}/snap/app/12'}), 'snap');
      write('flatpak-info', '');
      expect(read({'SNAP': '${folder.path}/snap/app/12'}), 'flatpak');
    });

    test('a file with libraries for each program counts as a variable', () {
      write('preload', '');
      List<String> read() => readLoaderVariables(const {}, preloadFile: '${folder.path}/preload');
      expect(read(), isEmpty);
      write('preload', '/home/a/x.so\n');
      expect(read(), ['ld.so.preload']);
    });

    test('a program that an update removed is replaced', () {
      final link = Link('${folder.path}/exe')..createSync('/usr/bin/app');
      expect(isLinuxProgramReplaced(program: link.path), isFalse);
      link.updateSync('/usr/bin/app (deleted)');
      expect(isLinuxProgramReplaced(program: link.path), isTrue);
    });

    test('the app can be changed when one of its parts can', () {
      write('app/app', '');
      write('app/lib/libapp.so', '');
      final program = '${folder.path}/app/app';
      expect(isLinuxAppWritable(program, user: 1000), isTrue);
      // The root user can write each file, so nobody knows it for the normal user.
      expect(isLinuxAppWritable(program, user: 0), isNull);
      expect(isLinuxAppWritable(program, user: null), isNull);
      addTearDown(() => Process.runSync('chmod', ['-R', 'u+w', folder.path]));
      Process.runSync('chmod', ['-R', 'a-w', '${folder.path}/app']);
      expect(isLinuxAppWritable(program, user: 1000), isFalse);
      Process.runSync('chmod', ['u+w', '${folder.path}/app/lib/libapp.so']);
      expect(isLinuxAppWritable(program, user: 1000), isTrue);
      Process.runSync('chmod', ['-R', 'u+w', '${folder.path}/app']);
      File('${folder.path}/app/lib/libapp.so').deleteSync();
      Process.runSync('chmod', ['-R', 'a-w', '${folder.path}/app']);
      expect(() => isLinuxAppWritable(program, user: 1000), throwsStateError);
    });

    test('a disk is encrypted when each part below it is, and else nobody knows it', () {
      bool? read(String device, {bool isBtrfs = false}) => isLinuxDeviceEncrypted(
            '${folder.path}/dev/$device',
            isBtrfs: isBtrfs,
            blocks: '${folder.path}/block',
            volumes: '${folder.path}/btrfs',
          );
      for (final name in ['dm-0', 'dm-1', 'dm-2', 'sda1', 'md0']) {
        write('dev/$name', '');
      }
      Link('${folder.path}/dev/root').createSync('dm-1');
      write('block/dm-0/dm/uuid', 'CRYPT-LUKS2-0a0a-luks\n');
      expect(read('dm-0'), isTrue);
      // A volume on the encrypted one.
      write('block/dm-1/dm/uuid', 'LVM-x\n');
      expect(read('root'), isNull);
      write('block/dm-1/slaves/dm-0/x', '');
      expect(read('root'), isTrue);
      write('block/dm-1/slaves/sda1/x', '');
      expect(read('root'), isNull);
      for (final kind in ['CRYPT-VERITY-0a-x', 'CRYPT-INTEGRITY-x', 'LVM-CRYPT-LUKS2-x', '']) {
        write('block/dm-2/dm/uuid', kind);
        expect(read('dm-2'), isNull, reason: kind);
      }
      expect(read('sda1'), isNull);

      // The mount of a Btrfs volume names only one of its disks.
      expect(() => read('dm-0', isBtrfs: true), throwsA(isA<FileSystemException>()));
      write('btrfs/features/x', '');
      write('btrfs/id-a/devices/sda1', '');
      expect(read('dm-0', isBtrfs: true), isNull);
      write('btrfs/id-b/devices/dm-0', '');
      expect(read('dm-0', isBtrfs: true), isTrue);
      write('btrfs/id-b/devices/sda1', '');
      expect(read('dm-0', isBtrfs: true), isNull);
      expect(() => read('missing'), throwsA(isA<FileSystemException>()));
    });
  }, skip: Platform.isWindows ? 'needs the paths of Linux' : false);

  group('on a real computer', () {
    test('each fact answers, and no value is a path', () async {
      final facts = await LinuxCalls().systemFacts(linuxFacts.keys.toSet());
      printOnFailure('$facts');
      // A computer with no UEFI has no Secure Boot.
      expect(facts.keys, containsAll(linuxFacts.keys.toSet().difference({SystemFact.secureBoot})));
      expect(facts[SystemFact.sandbox], isA<String>());
      expect(facts[SystemFact.programReplaced], isFalse);
      expect(facts[SystemFact.storageEncrypted], isNot(isFalse));
      expect(facts[SystemFact.foreignLibraries], isA<List<String>>());
      for (final fact in [SystemFact.foreignLibraries, SystemFact.loaderVariables]) {
        expect('${facts[fact]}', isNot(contains('/')));
      }
      // The test program has no window of GTK.
      expect(facts[SystemFact.displayServer], isNull);
    });
  }, skip: Platform.isLinux ? false : 'needs Linux');
}

void _macos() {
  test('a file with code from outside the app and macOS is a foreign one', () {
    const own = '/Applications/My App.app/Contents/MacOS/app';
    List<String>? foreign(List<String> paths) => foreignMacPaths(paths, 'app');
    expect(
      foreign([
        own, '/usr/lib/dyld', '/System/Library/x', '/Applications/My App.app/Contents/Frameworks/a', '/Users/a/b.dylib', //
        '/System/Volumes/Preboot/Cryptexes/OS/a', '/System/Volumes/Data/c.dylib',
      ]),
      ['/Users/a/b.dylib', '/System/Volumes/Data/c.dylib'],
    );
    expect(foreign(const ['/usr/lib/dyld']), isNull);
  });

  test('the sandbox has one name', () {
    expect(readMacSandbox(const {}), '');
    expect(readMacSandbox(const {'APP_SANDBOX_CONTAINER_ID': ''}), '');
    expect(readMacSandbox(const {'APP_SANDBOX_CONTAINER_ID': 'com.example.app'}), 'app_sandbox');
  });

  test('a certificate with the result "not trusted" does not count', () {
    expect(isTrustResult(null), isTrue, reason: 'macOS leaves out the normal value');
    expect([for (final result in [1, 2, 3, 4, 0]) isTrustResult(result)], [true, true, false, false, false]);
  });

  group('on a real Mac', () {
    test('each fact answers and agrees with the tools of macOS', () async {
      final facts = await MacosCalls().systemFacts(macosFacts.keys.toSet());
      printOnFailure('$facts');
      expect(facts.keys, containsAll(macosFacts.keys.toSet().difference({SystemFact.microphoneInUse})));
      final chip = Process.runSync('ioreg', ['-rc', 'AppleSEPManager', '-d1']).stdout as String;
      expect(facts[SystemFact.secureHardware], chip.trim().isNotEmpty);
      expect(facts[SystemFact.sandbox], '');
      expect(facts[SystemFact.emulatedProcessor], isFalse);
      expect(facts[SystemFact.remoteSession], isA<bool?>());
      expect(facts[SystemFact.foreignLibraries], isA<List<String>>());
      expect('${facts[SystemFact.foreignLibraries]}', isNot(contains('/')));
      expect(facts[SystemFact.addedRootCertificates], anyOf(isNull, _trustedRoots()));
    });

    test('a failure of each call is null or an error, never an answer', () {
      for (final (name, facts) in [
        ('IOServiceMatching', [SystemFact.secureHardware]),
        ('IOServiceGetMatchingService', [SystemFact.secureHardware]),
        ('SecTrustSettingsCopyCertificates', [SystemFact.addedRootCertificates]),
        ('CGSessionCopyCurrentDictionary', [SystemFact.remoteSession]),
        ('AudioObjectGetPropertyData', [SystemFact.microphoneInUse]),
        ('sysctlbyname', [SystemFact.emulatedProcessor]),
        ('proc_pidinfo', [SystemFact.foreignLibraries]),
      ]) {
        for (final fact in facts) {
          Object? value;
          try {
            failingSystemCall = name;
            value = macosFacts[fact]!();
          } on StateError {
            value = null;
          } finally {
            failingSystemCall = null;
          }
          expect(value, isNull, reason: '$name, $fact');
        }
      }
    });
  }, skip: Platform.isMacOS ? false : 'needs macOS');
}

/// The certificates that the user or an administrator added, by the tool of macOS. It
/// prints a certificate that is not trusted too, so this is the largest right answer.
Matcher _trustedRoots() {
  int count(List<String> arguments) => RegExp('^Cert ', multiLine: true)
      .allMatches(Process.runSync('security', ['dump-trust-settings', ...arguments]).stdout as String)
      .length;
  return lessThanOrEqualTo(count(const []) + count(const ['-d']));
}
