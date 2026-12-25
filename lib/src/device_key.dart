import 'dart:typed_data';

/// A signing key that the browser keeps for this app. `RuntimeGuard.deviceKey` gives it.
///
/// It shows your server that the same browser signs again. It does not show that your
/// app is unchanged: a script in the page can call [sign] too, and a false client can
/// register a key of its own.
abstract interface class DeviceKey {
  /// The public part for your server, as a JSON Web Key with only `kty`, `crv`, `x` and
  /// `y`.
  ///
  /// Send it only in a fresh sign-in. It stays the same, so it can recognise the visitor:
  /// do not send it together with other identifiers.
  Map<String, String> get publicJwk;

  /// True when this call made the key. False does not say that your server knows it: the
  /// registration can have failed, or another tab made the key.
  bool get isNew;

  /// The signature of [bytes] with ES256 (P-256 and SHA-256): 64 bytes, `r` and then `s`.
  ///
  /// Put a value of your server for one use, the action, the account and a hash of the
  /// content into [bytes], or an old signature works again. It throws a
  /// `PlatformException` when the browser refuses it.
  Future<Uint8List> sign(Uint8List bytes);

  /// Deletes the key, as `RuntimeGuard.deleteDeviceKey`.
  Future<void> delete();
}

/// Gives [name] back, or throws an [ArgumentError].
String checkKeyName(String name) => RegExp(r'^[A-Za-z0-9._-]{1,64}$').hasMatch(name)
    ? name
    : throw ArgumentError.value(name, 'name', 'Use 1 to 64 letters, digits, dots, "-" or "_"');
