# Network and storage

The package has no network client and no storage for your data. This page says what its signs mean for your
traffic, and what your app must do itself. Most points come from documents and source code. They were not
tested on a device by this package.

## What the signs mean for your traffic

| Sign | What it shows | What it does not show |
|---|---|---|
| `user_certificate` (Android) | The user added a certificate authority | That a tool can read this app. By default, `dart:io` on Android [reads only system folders](https://github.com/dart-lang/sdk/blob/3.13.7/runtime/bin/security_context_linux.cc), and native code of an app that targets Android 7 or later [trusts only system certificates](https://developer.android.com/privacy-and-security/security-config) |
| `system_proxy` (Android), `http_proxy`, `https_proxy`, `socks_proxy`, `automatic_proxy` (iOS) | A proxy setting on the device | That the Dart traffic uses it. By default, `HttpClient` of `dart:io` reads a proxy only from environment variables. A web view and many native plugins use the setting |
| `vpn_transport`, `tunnel_interface` | A VPN. On iOS it is a guess | That someone reads the traffic |
| `private_dns_server` (Android) | A private DNS server with a fixed name | That it gives false addresses |

`user_certificate` matters when your app trusts user certificates in its network security configuration,
or when your code or a package adds them to `SecurityContext`.

**iOS is the weaker side.** `dart:io` asks the trust system of Apple there. So it accepts a certificate
authority that the user installed and trusts fully. The package cannot see such a certificate: we found no
public call that lists them.

A VPN, a proxy or a private DNS server alone is no reason to stop a user. Use `report`.

## What to do in your app

1. **Build with Flutter 3.47.8 or later.** Older versions on Android accept certificates from
   [compromised authorities](https://github.com/dart-lang/sdk/security/advisories/GHSA-frr6-h895-5pxp), and
   only a new build corrects it.
2. **Never return `true` in `badCertificateCallback`** in a release build. It turns the certificate check off.
3. **Pin certificates only when a contract or a rule asks for it.** Google says that pinning is
   [not recommended for Android apps](https://developer.android.com/privacy-and-security/security-ssl),
   because a change of the certificate authority stops the app until an update. OWASP calls it
   [a recommended practice](https://raw.githubusercontent.com/OWASP/mastg/master/Document/0x04f-Testing-Network-Communication.md),
   and says that an app must have it to pass its higher level MAS-L2.
4. **When you must pin:** pin the roots of two different authorities, not the server certificate. Keep a way
   to tell old installs to update that does not use the pin. Test the change of the authority before the
   release. This package has no tested example for it.

A person who controls the phone can remove a pin. A pin protects the user from another person on the
network. It does not protect your server from the user.

## A server time for `timeSpoofing`

`setTrustedTime` keeps the time on the device until the next call. So a wrong or an old answer stays too, and
then an honest clock looks wrong. Ask your own server, with a random value:

```dart
Future<void> readServerTime() async {
  final start = DateTime.now();
  final random = Random.secure();
  final value = base64UrlEncode([for (var i = 0; i < 16; i++) random.nextInt(256)]);
  // api: your client. The answer is {"value": <the same value>, "time": <milliseconds since 1970, UTC>}.
  final answer = await api.post('/time', {'value': value}).timeout(const Duration(seconds: 10));
  if (answer['value'] != value) return; // an old answer, or one from a cache
  // The system stopped the app during the request, so the time of the server is old now.
  if (DateTime.now().difference(start).abs() > const Duration(seconds: 10)) return;
  await RuntimeGuard.instance.setTrustedTime(DateTime.fromMillisecondsSinceEpoch(answer['time'] as int));
}
```

- **On the server:** read the time last, just before the answer. Put it in the body, and send
  `Cache-Control: no-store`. Monitor the clock of the server.
- **Give the time at once.** The package counts with an error of one minute. The system can stop the app in the
  background before it reads the answer, and `timeout` can miss that time. So the example also compares the
  device clock and drops a late answer. Ask again then.
- **Do not use the `Date` header of a public site.** Such an answer can come from a cache and be hours old.
- **A very wrong device clock can break TLS,** so the request fails. Never turn off the certificate check to
  get the time.
- **TLS does not stop the owner of the device.** On iOS a user can trust an own certificate, and then a proxy
  can give a false time. So decide on the server when it matters.

## Storage and backups

- **Tokens:** use a package that keeps them in the Android Keystore and the iOS Keychain, for example
  [flutter_secure_storage](https://pub.dev/packages/flutter_secure_storage). A key can be lost. Catch the
  error and ask for a new sign-in.
- **Logs:** never print a token or a password.
- **Android backups:** by default, Android copies the preferences, files and databases of an app to the
  cloud and to a new phone. Write a rule for both kinds in `dataExtractionRules`: when the section
  `<device-transfer>` is missing, that transfer
  [stays fully on](https://developer.android.com/identity/data/autobackup). For an app that targets
  Android 12 or later, `allowBackup="false"` does not stop the transfer to a new phone on all devices.
  Files in `noBackupFilesDir` are never copied.
- **What `setTrustedTime` saves (Android):** one small file in `noBackupFilesDir` with the trusted time, the
  time since the start of the device, and salted hashes of the boot identifier and of the `ANDROID_ID`. No
  plain identifier is in it, and the package sends it nowhere. It goes away when the user clears the data of
  the app or removes it.
- **What `setTrustedTime` saves (iOS):** one Keychain item that stays on the device and does not sync, with the
  trusted time and the time since the start of the device, with and without sleep. It holds no identifier, and
  the package sends it nowhere. The system normally keeps it when the app is removed.
- **What `setTrustedTime` saves (desktop and web):** the trusted time, the time since the start of the
  device, and salted hashes of the boot identifier and of the identifier (Linux, macOS) or the name
  (Windows) of the computer. macOS also saves a system counter that goes on over a restart.
  The file `runtime_guard_clock.record` is in a folder of the app in
  `~/Library/Application Support` (macOS, in the App Sandbox in the container), in `XDG_STATE_HOME` or
  `~/.local/state` (Linux, only the user can read it), or in `%LOCALAPPDATA%` (Windows, encrypted for this
  user with DPAPI). Windows also keeps a random value in the registry until the user signs out. On web it is
  one item in `localStorage`, with random values and no identifier. The package sends it nowhere. The user
  can delete it.
- **`deviceBinding` is not a backup rule.** On Android it does not report a normal backup or phone
  transfer: its record is in `noBackupFilesDir`, so the new phone makes a new one and the result is
  `clean`. It reports a raw copy of the app folder, or lost keys. On iOS its record is in the backup, so a
  restore on another iPhone reports `device_key_missing`. There you can delete the local tokens and ask for
  a new sign-in. Do not delete documents of the user.
