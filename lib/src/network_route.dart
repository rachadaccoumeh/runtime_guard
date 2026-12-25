import 'dart:typed_data';

// No Flutter import, so that tool/soak can compile it.

/// Where the traffic to the internet goes.
enum NetworkRoute {
  /// Through a VPN.
  vpn,

  /// Through another interface.
  direct,

  /// The computer has no way to the internet, for example with no network.
  none,

  /// The system gave no answer.
  unreadable,
}

/// The address for the question "which way does the traffic go", as the C structure
/// `sockaddr_in`, or `sockaddr_in6` when [isLong]. [family] is the number of the system
/// for this kind of address.
///
/// It is 192.0.2.1 or 2001:db8::1. They are only for documents, so they belong to nobody,
/// and the question sends nothing.
Uint8List documentAddress(int family, {bool isLong = false}) {
  final bytes = Uint8List(isLong ? 28 : 16);
  bytes.buffer.asByteData()
    ..setUint16(0, family, Endian.host)
    ..setUint16(2, 9);
  return isLong
      ? (bytes
        ..setAll(8, const [0x20, 0x01, 0x0d, 0xb8])
        ..[23] = 1)
      : (bytes..setAll(4, const [192, 0, 2, 1]));
}
