import 'messages.g.dart';
import 'network_route.dart';
import 'network_rules.dart';
import 'system_checks.dart';

/// The decisions about the network of a Linux computer. Each function gets the values that
/// `linux_network.dart` read, so a test has all cases on each computer.

/// Looks if the traffic goes through a VPN. A tunnel with no route is no sign.
SystemAnswer checkLinuxRoutes(List<NetworkRoute> routes) => checkRoutes(
      routes,
      vpn: 'linux_vpn_route',
      none: 'linux_no_route',
      unreadable: 'linux_route_unreadable',
    );

/// Looks only at the environment. The setting of the desktop is not read, because this
/// question can load a file from the network.
SystemAnswer checkLinuxProxy(Map<String, String> environment) => hasProxyVariable(environment)
    ? (state: CheckState.detected, reasons: const ['linux_proxy_variable'])
    : (state: CheckState.clean, reasons: const []);
