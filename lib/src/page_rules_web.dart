/// The rules for the values of a browser page.
library;

/// The scheme, the host and the port of [address] as a browser writes them. Null
/// when it is not a full web address.
String? originOf(String address) {
  final uri = Uri.tryParse(address);
  if (uri == null || !(uri.isScheme('https') || uri.isScheme('http'))) return null;
  // Dart does not change other letters to the xn-- form of a browser.
  return uri.host.isEmpty || uri.host.contains('%') ? null : uri.origin;
}
