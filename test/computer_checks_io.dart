import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/src/guard_config.dart';
import 'package:runtime_guard/src/linux_computer.dart';
import 'package:runtime_guard/src/linux_computer_rules.dart';
import 'package:runtime_guard/src/macos_computer.dart';
import 'package:runtime_guard/src/macos_computer_rules.dart';
import 'package:runtime_guard/src/messages.g.dart';
import 'package:runtime_guard/src/system_call.dart';
import 'package:runtime_guard/src/system_checks_linux.dart';
import 'package:runtime_guard/src/system_checks_macos.dart';
import 'package:runtime_guard/src/system_checks_windows.dart';
import 'package:runtime_guard/src/virtual_machine.dart';
import 'package:runtime_guard/src/windows_computer.dart';
import 'package:runtime_guard/src/windows_computer_rules.dart';

import 'answer_text.dart';
import 'process_usage.dart';

const _limit = Duration(seconds: 20);

void main() {
  tearDown(() => failingSystemCall = null);

  test('a virtual machine has one name, and a real computer has none', () {
    for (final (values, name) in [
      (['Microsoft Corporation', 'Virtual Machine'], 'hyper_v'),
      (['Hyper-V UEFI Release v4.1'], 'hyper_v'),
      (['VMware, Inc.', 'VMware20,1'], 'vmware'),
      (['innotek GmbH', 'VirtualBox'], 'virtualbox'),
      (['QEMU', 'Standard PC (Q35 + ICH9, 2009)', 'SeaBIOS'], 'qemu'),
      (['Parallels International GmbH.', 'Parallels ARM Virtual Machine'], 'parallels'),
      (['Xen', 'HVM domU'], 'xen'),
      (['Red Hat', 'KVM'], 'kvm'),
      (['Apple Inc.', 'Apple Virtualization Generic Platform'], 'apple'),
      (['Google', 'Google Compute Engine'], 'cloud'),
      (['Alibaba Cloud', 'Alibaba Cloud ECS'], 'cloud'),
      // The maker of Hyper-V also makes real computers.
      (['Microsoft Corporation', 'Surface Pro 9'], null),
      (['Example', 'Virtual Machine'], null),
      // These two also sell real servers with their name.
      (['Amazon EC2', 'm5.metal'], null),
      (['Amazon EC2', 'm7i.metal-24xl'], null),
      (['Amazon EC2'], null),
      (['Amazon EC2', 't3.large'], 'cloud'),
      (['Oracle Corporation', 'ORACLE SERVER X8-2'], null),
      (['LENOVO', 'ThinkPad with VMware sticker', 'qemu'], null),
      (<String>[], null),
    ]) {
      expect(virtualMachineIn(values), name, reason: '$values');
    }
  });

  group('Windows', _windows);
  group('Linux', _linux);
  group('macOS', _macos);
}

void _windows() {
  test('an app with administrator rights is detected, and a failed read is unknown', () {
    expect(textOf(checkWindowsElevation(true)), 'detected win_process_elevated');
    expect(textOf(checkWindowsElevation(false)), 'clean');
    expect(textOf(checkWindowsElevation(null)), 'unknown win_token_unreadable');
  });

  test('each bit of the start state has one answer', () {
    String check(int? options) => textOf(checkWindowsBoot(options));
    expect(check(0x01), 'clean');
    // Memory integrity is on.
    expect(check(0x401), 'clean');
    expect(check(0x03), 'detected win_test_signing');
    expect(check(0x81), 'detected win_kernel_debugger');
    expect(check(0x00), 'detected win_code_integrity_off');
    expect(check(0x82), 'detected win_test_signing win_kernel_debugger win_code_integrity_off');
    expect(check(null), 'unknown win_boot_state_unreadable');
  });

  test('a virtual machine is found by the names of the computer, and a missing name is never clean', () {
    String check(String? maker, String? product, {String? firmware, String? user = 'a'}) =>
        textOf(checkWindowsHardware((maker: maker, product: product, firmware: firmware), user: user));
    expect(check('Microsoft Corporation', 'Virtual Machine'), 'detected win_virtual_machine:hyper_v');
    expect(check('Microsoft Corporation', 'Surface Laptop'), 'clean');
    expect(check('LENOVO', '20XW', firmware: 'LENOVO'), 'clean');
    expect(check('Amazon EC2', 't3.large'), 'detected win_virtual_machine:cloud');
    expect(check(null, null, firmware: 'innotek GmbH'),
        'detected win_virtual_machine:virtualbox ?win_hardware_name_unreadable');
    expect(check('Microsoft Corporation', null), 'unknown win_hardware_name_unreadable');
    expect(check(null, 'Virtual Machine'), 'unknown win_hardware_name_unreadable');
    expect(check(null, null), 'unknown win_hardware_name_unreadable');
    expect(
      check('Microsoft Corporation', 'Virtual Machine', user: 'WDAGUtilityAccount'),
      'detected win_virtual_machine:hyper_v win_windows_sandbox',
    );
    expect(check(null, null, user: 'WDAGUtilityAccount'),
        'detected win_windows_sandbox ?win_hardware_name_unreadable');
    expect(check('LENOVO', '20XW', user: null), 'clean');
  });

  test('a program is reported only with the name of the own list', () {
    String check(List<String> watched, WindowsPrograms Function()? programs) =>
        textOf(checkWindowsPrograms(watched, programs?.call()));
    const watched = ['AnyTool.exe', 'other.exe'];
    expect(check(const [], null), 'notSupported win_not_configured');
    expect(check(watched, () => (isContained: false, running: const [])), 'clean');
    expect(
      check(watched, () => (isContained: false, running: const ['AnyTool.exe'])),
      'detected win_watched_program:AnyTool.exe',
    );
    expect(check(watched, () => (isContained: false, running: null)), 'unknown win_program_list_unreadable');
    expect(check(watched, () => (isContained: null, running: null)), 'unknown win_program_list_unreadable');
    expect(check(watched, () => (isContained: true, running: null)), 'notSupported win_app_container');
  });

  test('the names are compared with no look at the letter case, and no other name leaves the read', () {
    expect(watchedIn(const ['AnyTool.exe', 'b.exe'], ['private.exe', 'ANYTOOL.EXE']), ['AnyTool.exe']);
    expect([for (final session in [2, 0, null, 3]) isSessionSeen(session, own: 2)], [true, true, true, false]);
    expect(isSessionSeen(3, own: null), isTrue);
    expect(watchedIn(const ['b.exe'], ['private.exe', 'ab.exe', 'b.exe.exe']), isEmpty);
  });

  test('the structures have the size of Windows', () {
    expect(windowsProgramSize, 568);
  });

  group('on a real computer', () {
    test('each read gives an answer', () {
      expect(isWindowsElevated(), isNotNull);
      expect(isInWindowsAppContainer(), isFalse);
      expect(readWindowsBoot(), isNotNull);
      final hardware = readWindowsHardware();
      expect([hardware.maker, hardware.product], everyElement(isNotEmpty));
    });

    test('this program is in the list of the programs, and one that does not run is not', () {
      final own = Platform.resolvedExecutable.split(r'\').last;
      final read = readWindowsPrograms([own.toUpperCase(), 'runtime_guard_missing.exe']);
      expect(read.running, [own.toUpperCase()]);
    });

    test('a failure of each call is unknown or an error, never clean, and leaves nothing open', () {
      final handles = openHandles();
      for (var i = 0; i < 20; i++) {
        failingSystemCall = 'GetTokenInformation';
        expect(textOf(checkWindowsElevation(isWindowsElevated())), 'unknown win_token_unreadable');
        failingSystemCall = 'NtQuerySystemInformation';
        expect(textOf(checkWindowsBoot(readWindowsBoot())), 'unknown win_boot_state_unreadable');
        failingSystemCall = 'RegGetValueW';
        expect(
          textOf(checkWindowsHardware(readWindowsHardware(), user: null)),
          'unknown win_hardware_name_unreadable',
        );
        for (final name in ['GetTokenInformation', 'CreateToolhelp32Snapshot', 'Process32FirstW']) {
          failingSystemCall = name;
          final read = readWindowsPrograms(const ['a.exe']);
          expect(textOf(checkWindowsPrograms(const ['a.exe'], read)), 'unknown win_program_list_unreadable');
        }
        // The list ends after the first program, which is one of Windows itself.
        failingSystemCall = 'Process32NextW';
        expect(textOf(checkWindowsPrograms(const ['a.exe'], readWindowsPrograms(const ['a.exe']))),
            'unknown win_program_list_unreadable');
        failingSystemCall = 'LocalAlloc';
        expect(isWindowsElevated, throwsA(isA<OutOfMemoryError>()));
      }
      expect(openHandles() - handles, lessThan(20));
    });

    test('the checks answer', () async {
      final checks = WindowsChecks(const WindowsGuardConfig(watchedPrograms: ['runtime_guard_missing.exe']));
      Future<String> check(Threat threat) async => textOf(await checks.check(threat, limit: _limit));
      expect(await check(Threat.privilegedAccess), anyOf('clean', 'detected win_process_elevated'));
      expect(await check(Threat.simulator), anyOf('clean', startsWith('detected win_virtual_machine:')));
      expect(await check(Threat.bootloader), isNot(startsWith('unknown')));
      expect(await check(Threat.malware), 'clean');
      expect(textOf(await WindowsChecks(const WindowsGuardConfig()).check(Threat.malware, limit: _limit)),
          'notSupported win_not_configured');
    });
  }, skip: Platform.isWindows ? false : 'needs Windows');
}

String _status(Object uid) => 'Name:\tapp\nTracerPid:\t0\nUid:\t1000\t$uid\t0\t0\nGid:\t5\t6\t7\t8\n';

const _wholeSystem = '         0          0 4294967295\n';

void _linux() {
  test('only the root user of the whole computer is detected', () {
    String check(int? user, String? map) => textOf(checkLinuxUser((user: user, map: map)));
    expect(check(0, _wholeSystem), 'detected linux_runs_as_root');
    expect(check(1000, _wholeSystem), 'clean');
    expect(check(1000, null), 'clean');
    // A container gives its first user the number 0.
    expect(check(0, '         0       1000          1\n'), 'clean');
    expect(check(0, '0 0 4294967295\n1 1 1\n'), 'clean');
    expect(check(0, null), 'unknown linux_status_unreadable');
    expect(check(0, ''), 'unknown linux_status_unreadable');
    expect(check(null, _wholeSystem), 'unknown linux_status_unreadable');
  });

  test('the user is the second number of its own line', () {
    expect(linuxUserOf(_status(0)), 0);
    expect(linuxUserOf(_status(1000)), 1000);
    for (final text in ['', 'Uid:\t1\n', _status('x'), _status(''), 'Name:\tUid:\t1\t0\t0\t0\n']) {
      expect(linuxUserOf(text), isNull, reason: text);
    }
  });

  test('a virtual machine has one answer for each kind of read', () {
    String check(LinuxHardware read) => textOf(checkLinuxHardware(read));
    const none = (names: <String>[], hasFolder: false, release: 'Linux 6.8.0-1017-azure #20', isSnap: false);
    expect(check(none), 'notSupported linux_no_dmi');
    expect(check((names: ['LENOVO', '20XW'], hasFolder: true, release: none.release, isSnap: false)), 'clean');
    expect(
      check((names: ['QEMU'], hasFolder: true, release: none.release, isSnap: true)),
      'detected linux_virtual_machine:qemu',
    );
    expect(check((names: const [], hasFolder: true, release: none.release, isSnap: false)), 'unknown linux_dmi_unreadable');
    // Null is a name that Linux refused: nobody knows if it is the one of a virtual machine.
    expect(
      check((names: ['Microsoft Corporation', null], hasFolder: true, release: none.release, isSnap: false)),
      'unknown linux_dmi_unreadable',
    );
    expect(
      check((names: ['QEMU', null], hasFolder: true, release: none.release, isSnap: false)),
      'detected linux_virtual_machine:qemu ?linux_dmi_unreadable',
    );
    expect(check((names: const [], hasFolder: true, release: none.release, isSnap: true)), 'notSupported linux_sandbox');
    for (final release in ['Linux 5.15.153.1-microsoft-standard-WSL2 #1', 'Linux 4.4.0-19041-Microsoft #1']) {
      expect(check((names: const [], hasFolder: false, release: release, isSnap: false)), 'detected linux_wsl ~linux_no_dmi');
    }
  });

  group('with files', () {
    late Directory folder;
    setUp(() => folder = Directory(Directory.systemTemp.createTempSync('runtime_guard_dmi').resolveSymbolicLinksSync()));
    tearDown(() => folder.deleteSync(recursive: true));

    test('the user comes from two files, and a missing one is null', () {
      final status = File('${folder.path}/status');
      final map = File('${folder.path}/uid_map');
      LinuxUser read() => readLinuxUser(status: status.path, map: map.path);
      expect(read(), (user: null, map: null));
      status.writeAsStringSync(_status(0));
      map.writeAsStringSync(_wholeSystem);
      expect(textOf(checkLinuxUser(read())), 'detected linux_runs_as_root');
    });

    test('the names come from the files that can be read', () {
      final hardware = Directory('${folder.path}/id');
      LinuxHardware read([Map<String, String> environment = const {}]) => readLinuxHardware(
            '${folder.path}/snap/app/12/app',
            environment: environment,
            folder: hardware.path,
          );
      expect(read().hasFolder, isFalse);
      hardware.createSync();
      expect(read().names, isEmpty);
      expect(read().hasFolder, isTrue);
      File('${hardware.path}/sys_vendor').writeAsStringSync('Microsoft Corporation\n');
      File('${hardware.path}/product_name').writeAsStringSync('Virtual Machine\n');
      File('${hardware.path}/product_version').writeAsStringSync('\n');
      File('${hardware.path}/product_serial').writeAsStringSync('secret\n');
      expect(read().names, unorderedEquals(['Microsoft Corporation', 'Virtual Machine']));
      // The root user can read each file.
      if (Process.runSync('id', ['-u']).stdout != '0\n') {
        Process.runSync('chmod', ['000', '${hardware.path}/product_name']);
        expect(read().names, unorderedEquals(['Microsoft Corporation', null]));
      }
      expect(read().isSnap, isFalse);
      Directory('${folder.path}/snap/app/12').createSync(recursive: true);
      expect(read({'SNAP': '${folder.path}/snap/app/12'}).isSnap, isTrue);
    });
  }, skip: Platform.isWindows ? 'needs the paths of Linux' : false);

  test('the checks answer on a real computer', () async {
    final checks = LinuxChecks(const LinuxGuardConfig());
    Future<String> check(Threat threat) async => textOf(await checks.check(threat, limit: _limit));
    expect(await check(Threat.privilegedAccess), anyOf('clean', 'detected linux_runs_as_root'));
    expect(await check(Threat.simulator), isNot(startsWith('unknown')));
  }, skip: Platform.isLinux ? false : 'needs Linux');
}

void _macos() {
  test('root, a boot argument and SIP have one answer each', () {
    String check({bool isRoot = false, String? arguments = '', int? protection}) =>
        textOf(checkMacPrivileges((isRoot: isRoot, bootArguments: arguments, protection: protection)));
    expect(check(), 'clean mac_sip_not_checked');
    expect(check(arguments: '-v keepsyms=1 debug=0x100 cs_debug=1'), 'clean mac_sip_not_checked');
    expect(check(isRoot: true), 'detected mac_running_as_root +mac_sip_not_checked');
    expect(check(isRoot: true, arguments: null), 'detected mac_running_as_root ?mac_boot_arguments_unreadable');
    expect(check(arguments: null), 'unknown mac_boot_arguments_unreadable');
    for (final name in [
      'amfi', 'amfi_get_out_of_my_way', 'amfi_allow_any_signature', 'amfi_unrestrict_task_for_pid', 'cs_enforcement_disable', //
    ]) {
      expect(check(arguments: '-v $name=1'), 'detected mac_boot_argument:$name +mac_sip_not_checked');
      expect(check(arguments: '$name=0x1  -v'), 'detected mac_boot_argument:$name +mac_sip_not_checked');
      expect(check(arguments: name), 'detected mac_boot_argument:$name +mac_sip_not_checked');
      for (final off in ['$name=0', '$name=0x0', 'x$name=1', '${name}x=1']) {
        expect(check(arguments: off), 'clean mac_sip_not_checked', reason: off);
      }
    }
    expect(check(protection: 0), 'clean');
    expect(check(protection: 0x10), 'clean');
    expect(check(protection: 0x4), 'detected mac_sip_debug_off');
    expect(check(protection: 0x7f), 'detected mac_sip_debug_off mac_sip_partial');
    for (final bit in [0x1, 0x2, 0x8, 0x20, 0x40, 0x200, 0x400, 0x800]) {
      expect(check(protection: bit), 'detected mac_sip_partial');
    }
  });

  test('a virtual machine is detected, and a failed read is unknown', () {
    expect(textOf(checkMacVirtualMachine(true)), 'detected mac_virtual_machine');
    expect(textOf(checkMacVirtualMachine(false)), 'clean');
    expect(textOf(checkMacVirtualMachine(null)), 'unknown mac_vm_state_unavailable');
  });

  test('a program is reported only with the identifier of the own list', () {
    String check(List<String> watched, [List<String>? running]) => textOf(checkMacPrograms(watched, running));
    expect(check(const []), 'notSupported mac_not_configured');
    expect(check(const ['com.example.a'], const []), 'clean');
    expect(check(const ['com.example.a']), 'unknown mac_program_list_unreadable');
    expect(
      check(const ['com.example.a', 'com.example.b'], const ['com.example.b']),
      'detected mac_watched_program:com.example.b',
    );
  });

  test('only the code for "no password" is detected', () {
    expect(textOf(checkMacPassword(0)), 'clean');
    expect(textOf(checkMacPassword(-5)), 'detected mac_no_password');
    // 4099: the answer in a restricted process.
    for (final code in [null, 4099, -1, -4, -6, -7, 5]) {
      expect(textOf(checkMacPassword(code)), 'unknown mac_password_state_unavailable', reason: '$code');
    }
  });

  group('on a real Mac', () {
    test('the reads agree with the tools of macOS', () {
      final user = Process.runSync('id', ['-u']).stdout as String;
      expect(readMacPrivileges().isRoot, user.trim() == '0');
      final arguments = Process.runSync('sysctl', ['-n', 'kern.bootargs']).stdout as String;
      expect(readMacPrivileges().bootArguments, arguments.trimRight());
      expect(readMacPrivileges().protection, isNull);
      final machine = Process.runSync('sysctl', ['-n', 'kern.hv_vmm_present']).stdout as String;
      expect(isMacVirtualMachine(), machine.trim() == '1');
    });

    test('a running program is found, and one that does not run is not', () {
      expect(readMacPrograms(const ['com.example.missing', 'com.apple.dock', '']), ['com.apple.dock']);
    });

    test('a failure of each call is unknown or an error, never clean', () {
      failingSystemCall = 'sysctlbyname';
      expect(textOf(checkMacPrivileges(readMacPrivileges())), startsWith('unknown'));
      expect(textOf(checkMacVirtualMachine(isMacVirtualMachine())), 'unknown mac_vm_state_unavailable');
      for (final name in ['objc_getClass', 'objc_msgSend']) {
        failingSystemCall = name;
        expect(readMacPrograms(const ['com.apple.dock']), isNull, reason: name);
        expect(textOf(checkMacPassword(readMacPassword())), startsWith('unknown'), reason: name);
      }
      for (final name in ['CFStringCreateWithCString', 'calloc']) {
        failingSystemCall = name;
        expect(() => readMacPrograms(const ['com.apple.dock']), throwsA(isA<Error>()), reason: name);
      }
    });

    test('the checks answer', () async {
      final checks = MacosChecks(const MacosGuardConfig(watchedPrograms: ['com.example.missing']));
      Future<String> check(Threat threat) async => textOf(await checks.check(threat, limit: _limit));
      expect(await check(Threat.privilegedAccess), anyOf('clean mac_sip_not_checked', startsWith('detected mac_')));
      expect(await check(Threat.simulator), anyOf('clean', 'detected mac_virtual_machine'));
      expect(await check(Threat.malware), 'clean');
      // A runner can have an account with no password.
      expect(await check(Threat.passcode), isNot(contains('platform_error')));
      expect(textOf(await MacosChecks(const MacosGuardConfig()).check(Threat.malware, limit: _limit)),
          'notSupported mac_not_configured');
    });
  }, skip: Platform.isMacOS ? false : 'needs macOS');
}
