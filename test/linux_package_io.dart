import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/src/linux_package.dart';
import 'package:runtime_guard/src/linux_package_rules.dart';
import 'package:runtime_guard/src/system_call.dart';

import 'answer_text.dart';

void main() => group('Linux', _tests, skip: Platform.isWindows ? 'needs the paths of Linux' : false);

void _tests() {
  late Directory folder;
  setUp(() => folder = Directory(Directory.systemTemp.createTempSync('runtime_guard_package').resolveSymbolicLinksSync()));
  tearDown(() {
    failingSystemCall = null;
    folder.deleteSync(recursive: true);
  });

  String add(String path) => (File('${folder.path}/$path')..createSync(recursive: true)).path;
  LinuxPackage read(String program, {Map<String, String> environment = const {}, String? flatpak}) {
    final info = File('${folder.path}/flatpak-info');
    if (flatpak != null) info.writeAsStringSync(flatpak);
    return readLinuxPackage(program, environment: environment, flatpakInfo: info.path);
  }

  test('a Flatpak has its name in the file of the sandbox', () {
    final program = add('app/bin/app');
    for (final (text, name) in [
      ('[Application]\nname=com.example.App\nruntime=runtime/org.gnome.Platform\n', 'com.example.App'),
      ('[Instance]\nname=wrong\n\n[Application]\nruntime=a\nname=com.example.App\n', 'com.example.App'),
      ('[Runtime]\nname=wrong\n', null),
      ('[Application]\nruntime=a\n[Instance]\nname=wrong\n', null),
      ('[Application]\nname=\n', null),
      ('', null),
    ]) {
      expect(read(program, flatpak: text), (format: LinuxFormat.flatpak, name: name), reason: text);
    }
    expect(
      read(program, flatpak: '[Application]\nname=com.example.App', environment: {'SNAP': '${folder.path}/app'}).format,
      LinuxFormat.flatpak,
    );
  });

  test('a Snap is a program below the folder of the Snap', () {
    final program = add('snap/example/12/bin/app');
    final local = add('snap/example/x3/bin/app');
    final other = add('elsewhere/app');
    Map<String, String> snap(String revision) =>
        {'SNAP': '${folder.path}/snap/example/$revision', 'SNAP_NAME': 'example'};
    expect(read(program, environment: snap('12')), (format: LinuxFormat.snap, name: 'example'));
    expect(read(local, environment: snap('x3')), (format: LinuxFormat.localSnap, name: 'example'));
    // A program that another Snap started has the values of that one.
    expect(read(other, environment: snap('12')).format, LinuxFormat.none);
    expect(read(program, environment: snap('1')).format, LinuxFormat.none);
    expect(read(program, environment: {'SNAP': '${folder.path}/snap/example/12'}).name, isNull);
    // A link to the folder of the revision.
    Link('${folder.path}/snap/example/current').createSync('x3');
    expect(read(local, environment: snap('current')).format, LinuxFormat.localSnap);
  });

  test('an AppImage is a program below the folder of the open image', () {
    final program = add('mount/usr/bin/app');
    final values = {'APPIMAGE': '/home/a/App.AppImage', 'APPDIR': '${folder.path}/mount'};
    expect(read(program, environment: values), (format: LinuxFormat.appImage, name: null));
    expect(read(add('elsewhere/app'), environment: values).format, LinuxFormat.none);
    expect(read(program, environment: {'APPDIR': '${folder.path}/mount'}).format, LinuxFormat.none);
  });

  test('a package of the system is a program in a folder of the system that the user cannot write', () {
    expect(read('/usr/bin/env').format, LinuxFormat.system);
    expect(read(add('usr/bin/app')).format, LinuxFormat.none);
    expect(isInSystemFolder('/opt/example/app'), isTrue);
    expect(isInSystemFolder('/usr/lib/example/app'), isTrue);
    expect(isInSystemFolder('/usr/local/bin/app'), isFalse);
    expect(isInSystemFolder('/home/a/usr/app'), isFalse);
    expect(isInSystemFolder('/usrx/app'), isFalse);
    expect(isReadOnly('/usr/bin/env'), isTrue);
    expect(isReadOnly(add('own/app')), isFalse);
    expect(() => isReadOnly('/usr/bin/runtime_guard_missing'), throwsStateError);
    // Without the first question, a failure would look like a folder that nobody can write.
    failingSystemCall = 'access';
    expect(() => read('/usr/bin/env'), throwsStateError);
  }, skip: Platform.environment['USER'] == 'root' ? 'root can write each file' : false);

  test('the signer is the name of a Flatpak or a Snap', () {
    String check(LinuxFormat format, String? name) =>
        textOf(checkLinuxPackage((format: format, name: name), const ['com.example.App']));
    for (final format in [LinuxFormat.flatpak, LinuxFormat.snap, LinuxFormat.localSnap]) {
      expect(check(format, 'com.example.App'), 'clean');
      expect(check(format, 'com.example.Other'), 'detected linux_other_package');
      expect(check(format, null), 'unknown linux_package_unreadable');
    }
    for (final format in [LinuxFormat.appImage, LinuxFormat.system, LinuxFormat.none]) {
      expect(check(format, null), 'notSupported linux_not_configured');
    }
  });

  test('the source has one kind for each format', () {
    expect({
      for (final format in LinuxFormat.values)
        if (linuxInstallSource((format: format, name: null)) case final source)
          format.name: '${source.kind.name} ${source.signals}',
    }, {
      'flatpak': 'flatpak []',
      'snap': 'snap []',
      'localSnap': 'development [linux_snap_local]',
      'appImage': 'appImage []',
      'system': 'systemPackage []',
      'none': 'unknown [linux_no_package]',
    });
  });
}
