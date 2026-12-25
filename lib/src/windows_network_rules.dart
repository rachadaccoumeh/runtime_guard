import 'messages.g.dart';
import 'network_route.dart';
import 'network_rules.dart';
import 'system_checks.dart';
import 'windows_network.dart';

/// The decisions about the network of a Windows computer. Each function gets the values
/// that `windows_network.dart` read, so a test has all cases on each computer.

/// Looks if the traffic goes through the adapter of a VPN. A VPN adapter with no route is
/// no sign.
SystemAnswer checkWindowsRoutes(WindowsRoutes read) => checkRoutes(
      [for (final route in read.routes) _routeOf(route, read.adapters)],
      vpn: 'win_vpn_route',
      none: 'win_no_route',
      unreadable: 'win_route_unreadable',
    );

NetworkRoute _routeOf(WindowsRoute route, List<WindowsAdapter>? adapters) {
  final (:status, :index) = route;
  if (_noRoute.contains(status)) return NetworkRoute.none;
  final adapter = status != 0 || index == 0
      ? null
      : adapters?.where((adapter) => adapter.index == index || adapter.longIndex == index).firstOrNull;
  if (adapter == null) return NetworkRoute.unreadable;
  return switch (adapter.type) {
    // PPP, which the VPN of Windows uses, and "virtual", as WireGuard and OpenVPN have it.
    23 || 53 => NetworkRoute.vpn,
    // A tunnel. The ones with another number are parts of Windows, for example Teredo.
    131 when adapter.tunnel == 0 || adapter.tunnel == 1 => NetworkRoute.vpn,
    // The loopback adapter stays inside the computer.
    24 => NetworkRoute.none,
    _ => NetworkRoute.direct,
  };
}

/// `ERROR_NOT_SUPPORTED` for a kind of address that the computer does not have,
/// `ERROR_NOT_FOUND`, `ERROR_NETWORK_UNREACHABLE` and `ERROR_HOST_UNREACHABLE`.
const Set<int> _noRoute = {50, 1168, 1231, 1232};

/// Tells where a proxy is set, and never its address. "Search the settings by itself" is
/// the normal setting of Windows and no sign.
///
/// Windows gives the same answer for a failed read of the user and for a user with no
/// settings, so only the read of the computer decides about unknown.
SystemAnswer checkWindowsProxy(WindowsProxy read, Map<String, String> environment) {
  final (:user, :isComputerSet) = read;
  final signs = [
    if (user?.isSet ?? false) 'win_user_proxy',
    if (user?.isAutomatic ?? false) 'win_automatic_proxy',
    if (isComputerSet ?? false) 'win_machine_proxy',
    if (hasProxyVariable(environment)) 'win_proxy_variable',
  ];
  if (signs.isNotEmpty) return (state: CheckState.detected, reasons: signs);
  return isComputerSet == null
      ? (state: CheckState.unknown, reasons: const ['win_proxy_unreadable'])
      : (state: CheckState.clean, reasons: const []);
}
