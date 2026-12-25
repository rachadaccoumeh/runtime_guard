import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'linux_process.dart';
import 'network_route.dart';
import 'system_call.dart';

// Reads the way to the internet of the Linux computer. The rules are in
// linux_network_rules.dart. No Flutter import, so that tool/soak can compile it.

/// The own address that the traffic to the internet has, or null with no route. [isRead]
/// is false for a failed read.
typedef LinuxLocal = ({bool isRead, InternetAddress? address});

/// One address of a network interface.
typedef LinuxInterface = ({String name, InternetAddress address});

/// Asks Linux which interface the traffic uses, for the short and for the long addresses.
/// It sends nothing.
Future<List<NetworkRoute>> readLinuxRoutes({
  String folder = '/sys/class/net',
  String longAddresses = '/proc/net/if_inet6',
}) async {
  final locals = [
    _localAddress(2), // AF_INET
    // A Linux that has the long addresses turned off does not have this file.
    File(longAddresses).existsSync() ? _localAddress(10, isLong: true) : (isRead: true, address: null), // AF_INET6
  ];
  final List<NetworkInterface> interfaces;
  try {
    interfaces = await NetworkInterface.list(includeLoopback: true, includeLinkLocal: true);
  } on IOException {
    return const [NetworkRoute.unreadable];
  }
  final addresses = [
    for (final interface in interfaces)
      for (final address in interface.addresses) (name: interface.name, address: address),
  ];
  return [for (final local in locals) linuxRouteOf(local, addresses, folder: folder)];
}

/// The route with the own address [local]. Unreadable when two different interfaces have
/// this address.
NetworkRoute linuxRouteOf(LinuxLocal local, List<LinuxInterface> interfaces, {required String folder}) {
  if (!local.isRead) return NetworkRoute.unreadable;
  if (local.address == null) return NetworkRoute.none;
  final routes = {
    for (final interface in interfaces)
      if (interface.address == local.address) linuxInterfaceRoute(interface.name, folder: folder),
  };
  return routes.length == 1 ? routes.single : NetworkRoute.unreadable;
}

/// Tells if the interface [name] is a VPN: WireGuard, or TUN as OpenVPN and others use it.
/// TAP does not count, because a virtual machine uses it.
NetworkRoute linuxInterfaceRoute(String name, {required String folder}) {
  // A second address can have the name `eth0:1`.
  final interface = name.split(':').first;
  if (interface.isEmpty || interface == '.' || interface == '..' || interface.contains('/')) {
    return NetworkRoute.unreadable;
  }
  final event = readLinuxText('$folder/$interface/uevent');
  if (event == null) return NetworkRoute.unreadable;
  if (event.split('\n').contains('DEVTYPE=wireguard')) return NetworkRoute.vpn;
  // Only TUN and TAP have this file.
  final flagsFile = '$folder/$interface/tun_flags';
  if (!File(flagsFile).existsSync()) return NetworkRoute.direct;
  final flags = int.tryParse(readLinuxText(flagsFile)?.trim() ?? '');
  if (flags == null) return NetworkRoute.unreadable;
  return flags & _isTun != 0 ? NetworkRoute.vpn : NetworkRoute.direct;
}

/// Linux chooses the own address when the program names the other side. For this kind of
/// connection it sends nothing.
LinuxLocal _localAddress(int family, {bool isLong = false}) {
  const failed = (isRead: false, address: null);
  final file = systemCall('socket', -1, () => _open(family, _datagram, 0));
  if (file < 0) return failed;
  try {
    final address = documentAddress(family, isLong: isLong);
    // Linux does not tell "no route" from another error without `errno`, and both are
    // no clean answer.
    if (systemCall('connect', -1, () => _connect(file, address.address, address.length)) != 0) {
      return (isRead: true, address: null);
    }
    final local = Uint8List(address.length);
    final size = Uint32List(1)..[0] = local.length;
    final answer = systemCall('getsockname', -1, () => _ownAddress(file, local.address, size.address));
    if (answer != 0 || size[0] != local.length) return failed;
    return (
      isRead: true,
      address: InternetAddress.fromRawAddress(isLong ? local.sublist(8, 24) : local.sublist(4, 8)),
    );
  } finally {
    _close(file);
  }
}

const int _datagram = 2 | 0x80000; // SOCK_DGRAM | SOCK_CLOEXEC
const int _isTun = 1; // IFF_TUN

// None of them waits for the network, so a leaf call is correct.

@Native<Int Function(Int, Int, Int)>(symbol: 'socket', isLeaf: true)
external int _open(int family, int kind, int protocol);

@Native<Int Function(Int, Pointer<Uint8>, Uint32)>(symbol: 'connect', isLeaf: true)
external int _connect(int file, Pointer<Uint8> address, int size);

@Native<Int Function(Int, Pointer<Uint8>, Pointer<Uint32>)>(symbol: 'getsockname', isLeaf: true)
external int _ownAddress(int file, Pointer<Uint8> address, Pointer<Uint32> size);

@Native<Int Function(Int)>(symbol: 'close', isLeaf: true)
external int _close(int file);
