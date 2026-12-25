# Network and storage

The package has no network client and no storage for your data. This page says what its signs mean for your
traffic, and what your app must do itself. Most points come from documents and source code. They were not
tested on a device by this package.

## What the signs mean for your traffic

| Sign | What it shows | What it does not show |
|---|---|---|
| `user_certificate` (Android) | The user added a certificate authority | That a tool can read this app. By default, `dart:io` on Android [reads only system folders](https://github.com/dart-lang/sdk/blob/3.13.7/runtime/bin/security_context_linux.cc), and native code of an app that targets Android 7 or later [trusts only system certificates](https://developer.android.com/privacy-and-security/security-config) |
| `system_proxy` (Android), `http_proxy`, `https_proxy`, `socks_proxy`, `automatic_proxy` (iOS) | A proxy setting on the device | That the Dart traffic uses it. By default, `HttpClient` of `dart:io` reads a proxy only from environment variables. A web view and many native plugins use the setting |
| `win_user_proxy`, `win_automatic_proxy`, `win_machine_proxy`, `mac_http_proxy`, `mac_socks_proxy`, `mac_automatic_proxy` | A proxy in the settings of the computer | That the Dart traffic uses it: `HttpClient` of `dart:io` does not read these settings |
| `win_proxy_variable`, `linux_proxy_variable` | A proxy in the environment of the app, for example `HTTPS_PROXY`. `HttpClient` can use it | That someone reads the traffic |
| `vpn_transport`, `tunnel_interface` | A VPN. On iOS it is a guess | That someone reads the traffic |
| `win_vpn_route`, `mac_vpn_route`, `linux_vpn_route` | The traffic to the internet goes through a VPN | That someone reads the traffic. A VPN that takes only a part of the traffic has no sign |
| `mac_open_network`, `mac_wep_network` | The Wi-Fi of the Mac has no good encryption | That your traffic is open: `https` protects it there too |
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

`updateTrustedTime` runs the request of your app and keeps the answer on the device until the next one. So a
wrong answer stays too, and then an honest clock looks wrong. Ask your own server, with a random value:

```dart
final isFresh = await RuntimeGuard.instance.updateTrustedTime(() async {
  final random = Random.secure();
  final value = base64UrlEncode([for (var i = 0; i < 16; i++) random.nextInt(256)]);
  // api: your client. The answer is {"value": <the same value>, "time": <milliseconds since 1970, UTC>}.
  final answer = await api.post('/time', {'value': value}).timeout(const Duration(seconds: 10));
  if (answer['value'] != value) throw StateError('an old answer, or one from a cache');
  return DateTime.fromMillisecondsSinceEpoch(answer['time'] as int);
});
```

- **`false`: ask again.** The request took more than 10 seconds, the system stopped the app in that time, or a
  clock changed or could not be read. The earlier trusted time stays. An error of your request goes to your app.
  A system with no time check, for example tvOS, always gives `false` and does not run your request. So limit how
  often you ask again.
- **On the server:** read the time last, just before the answer. Put it in the body, and send
  `Cache-Control: no-store`. Monitor the clock of the server.
- **How exact it is.** Linux, macOS, Windows and web save half of the request time plus 2 seconds as the error.
  Android and iOS count with one minute. There, a stop of the app in the last step between Dart and the
  system also gives `false`, but the old answer is then saved, so ask again.
- **`setTrustedTime` is for a time that you already have.** It cannot see how old the time is, so give it at once.
- **Do not use the `Date` header of a public site.** Such an answer can come from a cache and be hours old.
- **A very wrong device clock can break TLS,** so the request fails. Never turn off the certificate check to
  get the time.
- **TLS does not stop the owner of the device.** On iOS a user can trust an own certificate, and then a proxy
  can give a false time. So decide on the server when it matters.

### The time for an expiry or an unlock date

`trustedNow()` gives the earliest and the latest possible real time, in UTC. It never uses the device clock:

```dart
final range = await RuntimeGuard.instance.trustedNow();
final earliest = range.earliest;
final now = DateTime.now();

// An expiry: the later one of the device clock and earliest.
final isExpired = !(earliest != null && earliest.isAfter(now) ? earliest : now).isBefore(expiry);
// An unlock date or a daily reward: only when earliest has reached it.
final isOpen = earliest != null && !earliest.isBefore(unlockDate);
```

| Situation | `earliest` | `latest` | `isProved` |
|---|---|---|---|
| Linux, macOS, Windows: the device did not start again after the trusted time | yes | yes | true |
| The device started again, or the package cannot prove that it did not | yes | null | false |
| Web | yes | null, because the timer of a browser can stop in sleep | false |
| No trusted time, or it cannot be read | null | null | false |
| **Android and iOS** | **null: this version has no native part for it** | null | false |

- **What `earliest` does not count after a restart:** the time when the device was off, and the time between the
  last check (or call of `trustedNow`) and the restart. A Mac normally counts both. On web it does not count the
  time when the page was closed. So it can be days behind, and an unlock date can open late until the next
  answer of your server. With a right server time and an error of the device timer below 100 parts in a million, it
  is never later than the real time of an honest user.
- **A slow clock correction on Linux.** A time service can correct a wrong clock slowly, and that also moves the
  timer. When it corrects one minute after the trusted time, both ends can be wrong by up to one minute.
- **On Android and iOS the unlock rule never opens.** Ask your server there.
- **The user can change or delete the saved time** on desktop and web. `isProved` is about the restart, and no proof
  against that user. A virtual machine that was paused can also be later than `latest`.

## Storage and backups

- **Tokens:** use a package that keeps them in the Android Keystore and the iOS Keychain, for example
  [flutter_secure_storage](https://pub.dev/packages/flutter_secure_storage). A key can be lost. Catch the
  error and ask for a new sign-in.
- **A key that opens data of the user:** a new sign-in does not bring the data back. After a failed or empty read, never
  make a new key: see [the storage rule](desktop-and-web.md#do-not-lose-the-keys-of-the-user).
- **Logs:** never print a token or a password.
- **Android backups:** by default, Android copies the preferences, files and databases of an app to the
  cloud and to a new phone. Write a rule for both kinds in `dataExtractionRules`: when the section
  `<device-transfer>` is missing, that transfer
  [stays fully on](https://developer.android.com/identity/data/autobackup). For an app that targets
  Android 12 or later, `allowBackup="false"` does not stop the transfer to a new phone on all devices.
  Files in `noBackupFilesDir` are never copied.
- **What `updateTrustedTime` and `setTrustedTime` save (Android):** one small file in `noBackupFilesDir` with the
  trusted time, the time since the start of the device, and salted hashes of the boot identifier and of the `ANDROID_ID`. No
  plain identifier is in it, and the package sends it nowhere. It goes away when the user clears the data of
  the app or removes it.
- **What they save (iOS):** one Keychain item that stays on the device and does not sync, with the
  trusted time and the time since the start of the device, with and without sleep. It holds no identifier, and
  the package sends it nowhere. The system normally keeps it when the app is removed.
- **What they save (desktop and web):** the trusted time and its error, the time since the start of the
  device, and salted hashes of the boot identifier and of the identifier (Linux, macOS) or the name
  (Windows) of the computer. macOS also saves a system counter that goes on over a restart.
  The file `runtime_guard_clock.record` is in a folder of the app in
  `~/Library/Application Support` (macOS, in the App Sandbox in the container), in `XDG_STATE_HOME` or
  `~/.local/state` (Linux, only the user can read it), or in `%LOCALAPPDATA%` (Windows, encrypted for this
  user with DPAPI). Windows also keeps a random value in the registry until the user signs out. On web it is
  one item in `localStorage`, with random values and no identifier. The package sends it nowhere. The user
  can delete it.
- **What `deviceId()` and `deviceBinding` save (desktop):** the file `runtime_guard_device.record` with a random identifier
  and a salted hash of the identifier of the computer. It is in the same folder, but on Linux in `XDG_DATA_HOME` or
  `~/.local/share`. See [Device id](device-id.md#desktop).
- **`deviceBinding` is not a backup rule.** On Android it does not report a normal backup or phone
  transfer: its record is in `noBackupFilesDir`, so the new phone makes a new one and the result is
  `clean`. It reports a raw copy of the app folder, or lost keys. On iOS its record is in the backup, so a
  restore on another iPhone reports `device_key_missing`. There you can delete the local tokens and ask for
  a new sign-in. Do not delete documents of the user.
