import 'network_route.dart';
import 'system_checks.dart';

/// One answer for the routes of the two versions of the internet protocol. The other
/// values are the reasons of the system.
///
/// A computer often has only one of the two, so one route is enough for clean.
SystemAnswer checkRoutes(
  List<NetworkRoute> routes, {
  required String vpn,
  required String none,
  required String unreadable,
}) {
  final isUnreadable = routes.contains(NetworkRoute.unreadable);
  return answerOf(
    [if (routes.contains(NetworkRoute.vpn)) vpn],
    unread: [
      if (isUnreadable) unreadable,
      if (!isUnreadable && routes.every((route) => route == NetworkRoute.none)) none,
    ],
  );
}

/// True when [environment] has a proxy for web traffic. The web client of `dart:io` uses some of
/// these values. The proxy can have a password in its address, so never report the value.
bool hasProxyVariable(Map<String, String> environment) => environment.entries.any(
      (entry) =>
          const {'http_proxy', 'https_proxy', 'all_proxy'}.contains(entry.key.toLowerCase()) &&
          entry.value.trim().isNotEmpty,
    );
