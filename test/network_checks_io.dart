import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/src/guard_config.dart';
import 'package:runtime_guard/src/linux_network.dart';
import 'package:runtime_guard/src/linux_network_rules.dart';
import 'package:runtime_guard/src/macos_network.dart';
import 'package:runtime_guard/src/macos_network_rules.dart';
import 'package:runtime_guard/src/messages.g.dart';
import 'package:runtime_guard/src/network_route.dart';
import 'package:runtime_guard/src/network_rules.dart';
import 'package:runtime_guard/src/system_call.dart';
import 'package:runtime_guard/src/system_checks_linux.dart';
import 'package:runtime_guard/src/system_checks_macos.dart';
import 'package:runtime_guard/src/system_checks_windows.dart';
import 'package:runtime_guard/src/windows_network.dart';
import 'package:runtime_guard/src/windows_network_rules.dart';

import 'answer_text.dart';
import 'process_usage.dart';

const _limit = Duration(seconds: 20);

void main() {
  tearDown(() => failingSystemCall = null);

  test('two routes have one answer, and a failed one is never clean', () {
    final (vpn, direct, none, failed) =
        (NetworkRoute.vpn, NetworkRoute.direct, NetworkRoute.none, NetworkRoute.unreadable);
    for (final (first, second, answer) in [
      (direct, direct, 'clean'),
      (direct, none, 'clean'),
      (direct, failed, 'unknown failed'),
      (none, none, 'unknown none'),
      (none, failed, 'unknown failed'),
      (failed, failed, 'unknown failed'),
      for (final other in NetworkRoute.values) (vpn, other, other == failed ? 'detected vpn ?failed' : 'detected vpn'),
    ]) {
      for (final routes in [[first, second], [second, first]]) {
        expect(textOf(checkRoutes(routes, vpn: 'vpn', none: 'none', unreadable: 'failed')), answer, reason: '$routes');
      }
    }
  });

  test('the question for the route has an address of a document and the port 9', () {
    expect(documentAddress(2), [2, 0, 0, 9, 192, 0, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
    final long = documentAddress(23, isLong: true);
    expect(long, hasLength(28));
    expect(long.take(4), [23, 0, 0, 9]);
    expect(InternetAddress.fromRawAddress(long.sublist(8, 24)).address, '2001:db8::1');
  });

  test('a proxy variable counts in each letter case, and an empty one does not', () {
    for (final name in ['http_proxy', 'HTTP_PROXY', 'https_proxy', 'HTTPS_PROXY', 'all_proxy', 'ALL_PROXY']) {
      expect(hasProxyVariable({name: 'http://user:secret@127.0.0.1:9'}), isTrue, reason: name);
      expect(hasProxyVariable({name: ' '}), isFalse, reason: name);
    }
    expect(hasProxyVariable(const {'no_proxy': 'localhost', 'ftp_proxy': 'a', 'MY_HTTP_PROXY': 'a'}), isFalse);
  });

  group('Windows', _windows);
  group('Linux', _linux);
  group('macOS', _macos);
}

void _windows() {
  const ethernet = (index: 4, longIndex: 4, type: 6, tunnel: 0);
  String check(List<WindowsRoute> routes, List<WindowsAdapter>? adapters) =>
      textOf(checkWindowsRoutes((routes: routes, adapters: adapters)));

  test('only a route through a VPN adapter is detected', () {
    const route = (status: 0, index: 9);
    expect(check([(status: 0, index: 4), (status: 1231, index: 0)], [ethernet]), 'clean');
    for (final (type, tunnel, answer) in [
      (23, 0, 'detected win_vpn_route'),
      (53, 0, 'detected win_vpn_route'),
      (131, 0, 'detected win_vpn_route'),
      (131, 1, 'detected win_vpn_route'),
      // 6to4, ISATAP, Teredo and IP-HTTPS are parts of Windows.
      (131, 11, 'clean'), (131, 13, 'clean'), (131, 14, 'clean'), (131, 15, 'clean'),
      (6, 0, 'clean'), (71, 0, 'clean'), (243, 0, 'clean'),
    ]) {
      final adapter = (index: 9, longIndex: 0, type: type, tunnel: tunnel);
      expect(check([route], [ethernet, adapter]), answer, reason: '$type $tunnel');
      // The adapter alone is no sign.
      expect(check([(status: 0, index: 4)], [ethernet, adapter]), 'clean', reason: '$type $tunnel');
    }
    expect(check([route], [ethernet, (index: 0, longIndex: 9, type: 53, tunnel: 0)]), 'detected win_vpn_route');
  });

  test('no network, a failed call and a missing adapter are unknown', () {
    for (final status in [50, 1168, 1231, 1232]) {
      expect(check([(status: status, index: 0), (status: status, index: 0)], [ethernet]), 'unknown win_no_route');
    }
    expect(check([(status: 87, index: 0), (status: 1231, index: 0)], [ethernet]), 'unknown win_route_unreadable');
    expect(check([(status: 0, index: 5)], [ethernet]), 'unknown win_route_unreadable');
    expect(check([(status: 0, index: 0)], [(index: 0, longIndex: 0, type: 53, tunnel: 0)]), 'unknown win_route_unreadable');
    expect(check([(status: 0, index: 4)], null), 'unknown win_route_unreadable');
    // The adapter of the computer itself is no way to the internet.
    const loopback = (index: 1, longIndex: 1, type: 24, tunnel: 0);
    expect(check([(status: 0, index: 1), (status: 0, index: 1)], [loopback, ethernet]), 'unknown win_no_route');
    expect(check([(status: 0, index: 4), (status: 0, index: 1)], [loopback, ethernet]), 'clean');
  });

  test('each place of a proxy has its own reason, and the settings with no answer are unknown', () {
    String check({WindowsUserProxy? user, bool? computer = false, Map<String, String> environment = const {}}) =>
        textOf(checkWindowsProxy((user: user, isComputerSet: computer), environment));
    const none = (isSet: false, isAutomatic: false);
    expect(check(user: none), 'clean');
    // Windows also gives an error for a user with no settings.
    expect(check(), 'clean');
    expect(check(user: (isSet: true, isAutomatic: false)), 'detected win_user_proxy');
    expect(check(user: (isSet: false, isAutomatic: true)), 'detected win_automatic_proxy');
    expect(check(computer: true), 'detected win_machine_proxy');
    expect(check(computer: null, environment: {'https_proxy': 'a'}), 'detected win_proxy_variable ?win_proxy_unreadable');
    expect(
      check(user: (isSet: true, isAutomatic: true), computer: true, environment: {'HTTP_PROXY': 'http://secret'}),
      'detected win_user_proxy win_automatic_proxy win_machine_proxy win_proxy_variable',
    );
    expect(check(computer: null), 'unknown win_proxy_unreadable');
    expect(check(user: none, computer: null), 'unknown win_proxy_unreadable');
  });

  test('the structures have the size of Windows', () {
    expect(windowsNetworkSizes, (adapter: 280, userProxy: 32, computerProxy: 24));
  });

  group('on a real computer', () {
    test('the route goes through an adapter of the list', () {
      final read = readWindowsRoutes();
      expect(read.adapters, isNotEmpty);
      expect(textOf(checkWindowsRoutes(read)), isNot('unknown win_route_unreadable'), reason: '$read');
    });

    test('a failure of each call is unknown or an error, never clean, and leaves nothing open', () {
      final handles = openHandles();
      for (var i = 0; i < 20; i++) {
        for (final name in ['GetBestInterfaceEx', 'GetAdaptersAddresses']) {
          failingSystemCall = name;
          expect(textOf(checkWindowsRoutes(readWindowsRoutes())), startsWith('unknown'), reason: name);
        }
        failingSystemCall = 'WinHttpGetDefaultProxyConfiguration';
        expect(readWindowsProxy().isComputerSet, isNull);
        failingSystemCall = 'WinHttpGetIEProxyConfigForCurrentUser';
        expect(readWindowsProxy().user, isNull);
        failingSystemCall = 'LocalAlloc';
        expect(readWindowsProxy, throwsA(isA<OutOfMemoryError>()));
        expect(readWindowsRoutes, throwsA(isA<OutOfMemoryError>()));
      }
      expect(openHandles() - handles, lessThan(20));
    });

    test('the checks answer', () async {
      final checks = WindowsChecks(const WindowsGuardConfig());
      expect(textOf(await checks.check(Threat.systemVPN, limit: _limit)), isNot('unknown win_route_unreadable'));
      expect(textOf(await checks.check(Threat.proxy, limit: _limit)), isNot(startsWith('unknown')));
    });
  }, skip: Platform.isWindows ? false : 'needs Windows');
}

void _linux() {
  test('a route has one answer, and only the environment tells a proxy', () {
    expect(textOf(checkLinuxRoutes([NetworkRoute.vpn])), 'detected linux_vpn_route');
    expect(textOf(checkLinuxRoutes([NetworkRoute.none])), 'unknown linux_no_route');
    expect(textOf(checkLinuxRoutes([NetworkRoute.unreadable])), 'unknown linux_route_unreadable');
    expect(textOf(checkLinuxProxy(const {'https_proxy': 'http://secret'})), 'detected linux_proxy_variable');
    expect(textOf(checkLinuxProxy(const {})), 'clean');
  });

  group('with files', () {
    late Directory folder;
    setUp(() => folder = Directory.systemTemp.createTempSync('runtime_guard_net'));
    tearDown(() => folder.deleteSync(recursive: true));

    NetworkRoute kind(String name) => linuxInterfaceRoute(name, folder: folder.path);
    void create(String name, String event, {String? flags}) {
      Directory('${folder.path}/$name').createSync();
      File('${folder.path}/$name/uevent').writeAsStringSync(event);
      if (flags != null) File('${folder.path}/$name/tun_flags').writeAsStringSync(flags);
    }

    test('only WireGuard and TUN are a VPN', () {
      create('eth0', 'INTERFACE=eth0\nIFINDEX=2\n');
      create('wg0', 'DEVTYPE=wireguard\nINTERFACE=wg0\n');
      create('tun0', 'INTERFACE=tun0\n', flags: '0x1001\n');
      create('tap0', 'INTERFACE=tap0\n', flags: '0x1002\n');
      create('bad0', 'INTERFACE=bad0\n', flags: 'x\n');
      expect(kind('eth0'), NetworkRoute.direct);
      expect(kind('wg0'), NetworkRoute.vpn);
      expect(kind('tun0'), NetworkRoute.vpn);
      // A virtual machine has it.
      expect(kind('tap0'), NetworkRoute.direct);
      expect(kind('bad0'), NetworkRoute.unreadable);
      expect(kind('missing0'), NetworkRoute.unreadable);
    });

    test('a name that leaves the folder is not read', () {
      create('eth0', 'INTERFACE=eth0\n');
      for (final name in ['', '.', '..', '../${folder.path.split('/').last}/eth0', 'eth0/', '/eth0']) {
        expect(kind(name), NetworkRoute.unreadable, reason: name);
      }
      // A second address can have a name of its own.
      expect(kind('eth0:1'), NetworkRoute.direct);
    });

    test('the interface has the local address of the route', () {
      create('eth0', 'INTERFACE=eth0\n');
      create('wg0', 'DEVTYPE=wireguard\n');
      final (first, second) = (InternetAddress('10.0.0.2'), InternetAddress('10.9.0.2'));
      NetworkRoute route(LinuxLocal local, List<LinuxInterface> interfaces) =>
          linuxRouteOf(local, interfaces, folder: folder.path);
      final interfaces = [(name: 'eth0', address: first), (name: 'wg0', address: second)];
      expect(route((isRead: true, address: first), interfaces), NetworkRoute.direct);
      expect(route((isRead: true, address: second), interfaces), NetworkRoute.vpn);
      expect(route((isRead: true, address: null), interfaces), NetworkRoute.none);
      expect(route((isRead: false, address: null), interfaces), NetworkRoute.unreadable);
      expect(route((isRead: true, address: InternetAddress('10.0.0.3')), interfaces), NetworkRoute.unreadable);
      // Two interfaces can have the same address, and then nobody knows which one it is.
      expect(route((isRead: true, address: first), [...interfaces, (name: 'wg0', address: first)]), NetworkRoute.unreadable);
    });
  }, skip: Platform.isWindows ? 'needs the paths of Linux' : false);

  group('on a real computer', () {
    test('the routes are read', () async {
      final routes = await readLinuxRoutes();
      expect(routes, hasLength(2));
      expect(routes, isNot(contains(NetworkRoute.unreadable)));
    });

    test('a failure of each call is unknown, and leaves nothing open', () async {
      final handles = openHandles();
      for (var i = 0; i < 20; i++) {
        for (final name in ['socket', 'connect', 'getsockname']) {
          failingSystemCall = name;
          expect(textOf(checkLinuxRoutes(await readLinuxRoutes())), startsWith('unknown'), reason: name);
        }
      }
      expect(openHandles() - handles, lessThan(20));
    });

    test('the checks answer', () async {
      final checks = LinuxChecks(const LinuxGuardConfig());
      expect(textOf(await checks.check(Threat.systemVPN, limit: _limit)), anyOf('clean', 'unknown linux_no_route'));
      expect(textOf(await checks.check(Threat.proxy, limit: _limit)), anyOf('clean', 'detected linux_proxy_variable'));
    });
  }, skip: Platform.isLinux ? false : 'needs Linux');
}

void _macos() {
  test('only the name of a tunnel is a VPN', () {
    String check(List<String?>? interfaces) => textOf(checkMacRoutes(interfaces));
    expect(check(['en0', null]), 'clean');
    expect(check(['en0', 'bridge0']), 'clean');
    for (final name in ['utun4', 'ipsec0', 'ppp0']) {
      expect(check([name, null]), 'detected mac_vpn_route');
      expect(check(['en0', name]), 'detected mac_vpn_route');
    }
    expect(check([null, null]), 'unknown mac_no_route');
    expect(check(null), 'unknown mac_route_unreadable');
    // A value with no name of an interface.
    expect(check(['', 'en0']), 'unknown mac_route_unreadable');
  });

  test('each kind of proxy has its own reason, and settings with no value are unknown', () {
    String check(MacProxy? read) => textOf(checkMacProxy(read));
    expect(check((isWeb: false, isSocks: false, isAutomatic: false)), 'clean');
    expect(check((isWeb: true, isSocks: false, isAutomatic: false)), 'detected mac_http_proxy');
    expect(check((isWeb: false, isSocks: true, isAutomatic: false)), 'detected mac_socks_proxy');
    expect(check((isWeb: false, isSocks: false, isAutomatic: true)), 'detected mac_automatic_proxy');
    expect(
      check((isWeb: true, isSocks: true, isAutomatic: true)),
      'detected mac_http_proxy mac_socks_proxy mac_automatic_proxy',
    );
    expect(check(null), 'unknown mac_proxy_unreadable');
  });

  test('only a network with no protection or with WEP is detected', () {
    String check(int? security) => textOf(checkMacWifi(security));
    expect(check(0), 'detected mac_open_network');
    expect(check(1), 'detected mac_wep_network');
    expect(check(6), 'detected mac_wep_network');
    for (final security in [2, 3, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15]) {
      expect(check(security), 'clean', reason: '$security');
    }
    for (final security in [null, 0x7fffffffffffffff, -1, 16]) {
      expect(check(security), 'unknown mac_wifi_unavailable', reason: '$security');
    }
  });

  group('on a real Mac', () {
    test('the reads agree with the tools of macOS', () {
      final settings = Process.runSync('scutil', ['--proxy']).stdout as String;
      final read = readMacProxy()!;
      expect(read.isWeb, RegExp('HTTPS?Enable : 1').hasMatch(settings));
      expect(read.isSocks, settings.contains('SOCKSEnable : 1'));
      final route = Process.runSync('sh', ['-c', 'echo "show State:/Network/Global/IPv4" | scutil']).stdout as String;
      expect(readMacRoutes()!.first, RegExp(r'PrimaryInterface : (\S+)').firstMatch(route)?[1]);
    });

    test('a failure of each call is unknown or an error, never clean', () {
      for (final name in ['SCDynamicStoreCreate', 'SCDynamicStoreCopyValue', 'CFDictionaryGetValue', 'CFStringGetCString']) {
        failingSystemCall = name;
        expect(textOf(checkMacRoutes(readMacRoutes())), startsWith('unknown'), reason: name);
      }
      for (final name in ['CFNetworkCopySystemProxySettings', 'CFDictionaryGetCount']) {
        failingSystemCall = name;
        expect(readMacProxy(), isNull, reason: name);
      }
      for (final name in ['objc_getClass', 'objc_msgSend']) {
        failingSystemCall = name;
        expect(readMacWifiSecurity(), isNull, reason: name);
      }
      failingSystemCall = 'calloc';
      expect(readMacRoutes, throwsA(isA<OutOfMemoryError>()));
    });

    test('the checks answer', () async {
      final checks = MacosChecks(const MacosGuardConfig());
      Future<String> check(Threat threat) async => textOf(await checks.check(threat, limit: _limit));
      expect(await check(Threat.systemVPN), isNot('unknown mac_route_unreadable'));
      expect(await check(Threat.proxy), isNot(startsWith('unknown')));
      expect(await check(Threat.unsecureWifi), isNot(contains('platform_error')));
    });
  }, skip: Platform.isMacOS ? false : 'needs macOS');
}
