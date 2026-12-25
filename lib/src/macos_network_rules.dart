import 'macos_network.dart';
import 'messages.g.dart';
import 'network_route.dart';
import 'network_rules.dart';
import 'system_checks.dart';

/// The decisions about the network of a Mac. Each function gets the values that
/// `macos_network.dart` read, so a test has all cases on each computer.

/// Looks if the traffic goes through a tunnel. A tunnel with no route is no sign: a normal
/// Mac has some.
SystemAnswer checkMacRoutes(List<String?>? interfaces) => checkRoutes(
      interfaces?.map(_routeOf).toList() ?? const [NetworkRoute.unreadable],
      vpn: 'mac_vpn_route',
      none: 'mac_no_route',
      unreadable: 'mac_route_unreadable',
    );

NetworkRoute _routeOf(String? interface) => switch (interface) {
      null => NetworkRoute.none,
      '' => NetworkRoute.unreadable,
      _ when RegExp('^(utun|ipsec|ppp)').hasMatch(interface) => NetworkRoute.vpn,
      _ => NetworkRoute.direct,
    };

/// Tells which kind of proxy is on, and never its address.
SystemAnswer checkMacProxy(MacProxy? read) {
  if (read == null) return (state: CheckState.unknown, reasons: const ['mac_proxy_unreadable']);
  final signs = [
    if (read.isWeb) 'mac_http_proxy',
    if (read.isSocks) 'mac_socks_proxy',
    if (read.isAutomatic) 'mac_automatic_proxy',
  ];
  return (state: signs.isEmpty ? CheckState.clean : CheckState.detected, reasons: signs);
}

/// [security] is a `CWSecurity`. 14 and 15 are open networks that still encrypt.
SystemAnswer checkMacWifi(int? security) => switch (security) {
      0 => (state: CheckState.detected, reasons: const ['mac_open_network']),
      1 || 6 => (state: CheckState.detected, reasons: const ['mac_wep_network']),
      != null && >= 2 && <= 15 => (state: CheckState.clean, reasons: const []),
      _ => (state: CheckState.unknown, reasons: const ['mac_wifi_unavailable']),
    };
