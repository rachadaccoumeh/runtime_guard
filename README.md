# runtime_guard

Runtime application self-protection (RASP) checks for Flutter apps on Android and iOS, with a part of them on web, Windows, macOS
and Linux: see [What works where](#what-works-where).

- **Nothing is on by default.** Each app selects its own checks.
- **One action for each check:** report, block screen, or close.
- **No network, no telemetry, no device limit.** The package sends nothing.
- **Honest results.** A check that did not run returns `unknown` or `notSupported`, never "clean". Some checks
  read several sources and do not tell yet when one of them gave no answer: see [Limits](doc/limits.md#all-checks).

> A client-side check makes an attack harder. It cannot stop a prepared attacker, who can change the
> app or hook the check. Use these checks together with a server-side attestation (Play Integrity,
> App Attest) for any decision that must hold.
>
> The source is public, so an attacker can read each check too. No check depends on a secret.

## Requirements

| | Minimum |
|---|---|
| Flutter | 3.44. Use 3.47.8 or later |
| Dart | 3.12. Use 3.13.7 or later |
| Android | 7.0 (API 24) |
| iOS | 13.0 |

The package is built and tested with Flutter 3.50. With Flutter 3.44.0, only the analysis and the Dart tests
run, not the Android and iOS builds.

- **Flutter 3.44 is the lowest version** because the package uses a Kotlin build form that
  [needs Flutter 3.44 and Dart 3.12](https://docs.flutter.dev/release/breaking-changes/migrate-to-built-in-kotlin/for-plugin-authors).
- **Below Flutter 3.47.8, `dart:io` on Android trusts
  [compromised certificate authorities](https://github.com/dart-lang/sdk/security/advisories/GHSA-frr6-h895-5pxp).**
  This is about each Flutter app, not about this package.
- Flutter 3.50 and later set iOS 15 as the minimum for every app.

On Android the package has a small native library (C, about 6 KB for each CPU type), so the build needs
the Android NDK. The package sets no NDK version: its library is built with the default NDK of your
Android Gradle plugin. It is built for 16 KB memory pages.

## Install

```yaml
dependencies:
  runtime_guard: ^0.4.0
```

## Use

Start with a configuration that only reports. It blocks no user:

```dart
import 'package:runtime_guard/runtime_guard.dart';

// Do not wait for start() before runApp(): the user would see only the launch screen until the
// slowest check is ready.
// Listen first, so the results of the first scan are not lost.
RuntimeGuard.instance.results.listen((result) {
  // Read result.threat, result.state, result.isThreat and result.reasons.
});

await RuntimeGuard.instance.start(
  const RuntimeGuardConfig(
    enforce: false, // no check blocks or closes the app
    checks: {
      Threat.privilegedAccess: ThreatAction.report,
      Threat.hooks: ThreatAction.report,
      Threat.debug: ThreatAction.report,
      Threat.simulator: ThreatAction.report,
    },
  ),
);
```

Let real users run this first. Then turn on one action for one check at a time: see
[Rollout](doc/rollout.md) and [Limits](doc/limits.md). Some checks need values from you, for example
`appIntegrity` needs the hash of your certificate: see [Platform setup](doc/platform-setup.md).

`start()` also returns the results of the first scan. The action of each check runs when that check
is ready, not after the slowest check. It does not throw when the platform side
fails: the checks then report `unknown`. On web, desktop and each other system that is not Android
or iOS (for example tvOS, watchOS, Tizen, webOS), the package has no native checks, and they report
`notSupported`. These checks work there: `obfuscationIssues` reports a build without `--obfuscate` (not on
web), `timeSpoofing` works on Linux, macOS, Windows and web after the first trusted time, see
[Changed clock](doc/limits.md#desktop-and-web), a desktop app can turn on
[checks of the app and of the computer](doc/platform-setup.md#desktop-and-web), and a web app 4 [checks for its page](doc/web.md).
[What works where](#what-works-where) has the full table for the six systems. For the rules of the other checks, see
[Desktop and web](#desktop-and-web).

The block screen needs this widget above the pages of the app. Without it, `blockScreen` covers nothing:

```dart
MaterialApp(
  builder: (context, child) => RuntimeGuardScope(child: child!),
);
```

### Actions

| Action | Effect |
|---|---|
| `ThreatAction.report` | The result goes to `results`. The app decides. |
| `ThreatAction.blockScreen` | Also covers the app with a block screen while the threat is present, when the app uses `RuntimeGuardScope`. An `unknown` result after it does not remove the block screen, a `clean` one does. |
| `ThreatAction.close` | Also shows that block screen, calls `beforeClose` (max 3 s), then ends the app process. |

`enforce: false` makes each action behave as `report`.

### Result states

| State | Meaning |
|---|---|
| `clean` | The check ran and found nothing. |
| `detected` | The check found a sign of the threat. It is a threat when one reason is strong (see below). |
| `unknown` | The check could not get an answer. It blocks only for the threats in `unknownIsThreat`, on desktop and web only for `timeSpoofing`. |
| `notSupported` | The platform, the system version or this package version has no such check. On desktop and web also: the configuration of that system does not select it. |

### Reason strength

Each reason of a `detected` result is strong or weak. A weak reason can also show on a safe device.
A result that has only weak reasons has the state `detected` and `isThreat: false`: the app gets it
in the result stream, and no action runs. Read `isThreat`, not `state`, to decide.

Weak by default:

| Check | Reason | Why it is weak |
|---|---|---|
| `privilegedAccess` | `test_keys` | Android: a custom system build has test keys. |
| `privilegedAccess` | `system_certificates_replaced` | Android: a mount covers the certificate authorities of the system, as a tool that reads the network traffic of apps makes it. Not read on many phone models yet. |
| `privilegedAccess` | `url_scheme:<name>` | iOS: an app can register the scheme of a jailbreak tool. |
| `privilegedAccess` | `rootless_link` | iOS: the `/var/jb` link can stay after a jailbreak is removed. |
| `hooks` | `library_count_mismatch`, `library_from_memory_file`, `library_outside_loader` | Android: the library list of the system loader does not agree with the memory of the app. An app that loads its own code from memory (some app packers do) has these signs too. The last 2 are proven with a hook framework, see [Status](doc/status.md). They stay weak, because Android permits an app to load a library from memory and no public data shows how many normal apps do it. |
| `hooks` | `system_code_changed:<library>` | Android: the code of the runtime (`libart.so`) or of `libc.so` in the memory of the app is not the code of the file. It does not depend on the name of a tool, and it is the only sign that found LSPosed 2.2.3 with ReZygisk or NeoZygisk. An app with its own hook engine, for example to measure performance, has it too. |
| `hooks` | `loose_library:<name>` | iOS: a loaded library of the app is not in a framework. A tool that changes an app adds such a file. The App Store refuses it, but an app from another source can have one of its own. |
| `hooks` | `security_function_replaced:<name>` | iOS, release builds only: a call of a security function (Keychain, certificate check, Face ID and others) goes to code that is not from the system. A library that a company adds to manage its apps can do this too. |
| `hooks` | `system_code_changed:<function>` | iOS, release builds only: the code page of a watched system function (Keychain, certificate check, Face ID, location and others) is a changed private copy. A hook that writes into the function makes it. An app with its own hook engine has it too. |
| `appIntegrity` | `app_file_in_data_folder` | Android: the app runs from a file in its own folder, and not from the file that the system installed. A host app that makes a copy of an app (see `multiInstance`) gives such a path too. Not tested with a tool yet, see [Status](doc/status.md). |
| `appIntegrity` | `attested_package_name`, `attested_certificate` | Android: the app that the system wrote into a key attestation is not this app. Only when the `bootloader` check is also on and the device gives an attestation. Not tested with a changed app yet, see [Limits](doc/limits.md). |
| `bootloader` | `boot_hash_mismatch`, `boot_hash_of_nothing` | Android: the hash of the started system in the system values is not the one of the secure hardware, or it is the hash of no data. A tool that writes false system values can leave this. Clean on one real phone, not compared on many phone models yet. |
| `multiInstance` | `data_folder_inside_other_app`, `main_program_is_library` | iOS: the app runs inside a host app, for example LiveContainer. Not tested with a host yet, see [Status](doc/status.md). |
| `proxy` | `user_certificate` | Android: the user added a certificate authority. It shows that a certificate exists, not that a tool can read this app: see [Network and storage](doc/network-and-storage.md). |
| `proxy` | `private_dns_server` | Android 9+: the network uses a private DNS server with a fixed name. It sees the name of each server that the app contacts, but an ad blocker and a company device use one too. The automatic mode of Android gives no reason. |
| `timeSpoofing` | `clock_behind`, `clock_ahead`, `clock_before_build` | `clock_ahead` is on iOS and desktop only, `clock_before_build` on Android only. Desktop and web have only these weak reasons, never `clock_skew`. The clock is wrong, but the trusted time is from an earlier run of the app or of the device, or there is none, or the user can change it (desktop and web). An empty battery can also cause it. |
| `timeSpoofing` | `automatic_time_off` | Android: the automatic time is off. It only adds information to a result. |
| `riskyAccessibilityService` | `service_not_listed:<service>` | Android: the service is on in the system setting, but the system leaves it out of its list. Before Android 14 a service can cause this itself. The setting can also keep the name of a service that was removed. |
| `riskyAccessibilityService` | `input_service:<service>` | Android: the service gets the pressed keys or the typed text, but it cannot read, picture or control the screen. An honest app that gives keys a new function needs this too. |
| `malware` | `watched_app:<package>` | Android: an app of `watchedPackageNames` is installed. |
| `malware` | `risky_permissions:<package>` | Android: the app requests all permissions of a set, but does not have all of them. With all of them, the reason is `risky_permissions_granted:<package>`, which is strong. |

All other reasons are strong. [doc/reasons.md](doc/reasons.md) lists each reason with its meaning. The app
can change the strength:

```dart
RuntimeGuardConfig(
  checks: {Threat.privilegedAccess: ThreatAction.blockScreen},
  enforce: kReleaseMode,
  // By reason key: the part before the first ":".
  reasonStrengths: {'url_scheme': ReasonStrength.strong},
  // These reasons are removed from the results. This one only when you publish on Google Play Games for computers.
  ignoredReasons: {'computer_player_feature'},
  // For these checks, a weak reason is also a threat.
  strictThreats: {Threat.privilegedAccess},
)
```

An ignored key is removed from each check that gives it. A result with no other reason becomes `clean`, or `unknown`
when the check could not read a source. So ignore only a reason that you know from your own honest users.

A reason of a system check for desktop or web starts with `win_`, `mac_`, `linux_` or `web_`. It is always weak
by default, and `strictThreats` does not count for it. Only `reasonStrengths` makes it a threat. (The iOS
reason `web_or_new_distribution` is not such a check. It is strong.)

### Desktop and web

`RuntimeGuardConfig` has the fields `windows`, `macos`, `linux` and `web`. All are null by default.
On Windows, macOS and Linux it turns on checks of the app itself, for example `appIntegrity`, which compares who signed the
app, and checks of the computer and its network, for example `systemVPN`.
[What works where](#what-works-where) has them all. A check that a system does not have gives `notSupported`:

```dart
RuntimeGuardConfig(
  enforce: false,
  checks: {Threat.appIntegrity: ThreatAction.report},
  windows: WindowsGuardConfig(checks: {Threat.appIntegrity}, signers: ['CN=Example Ltd; O=Example Ltd']),
  macos: MacosGuardConfig(checks: {Threat.appIntegrity}, teamIds: ['ABCDE12345']),
  web: WebGuardConfig(checks: {Threat.appIntegrity}, allowedOrigins: ['https://app.example.com']),
);
```

- A system check runs only when its threat is in `RuntimeGuardConfig.checks` **and** in `checks` of the
  configuration for that system. So a check that you select for phones never starts on a desktop by itself.
- A sign of it blocks only after you raise its key with `reasonStrengths`. `strictThreats` does not count, and
  `unknownIsThreat` counts only for `timeSpoofing`.
- An app that does not create such a configuration does not have the code of the system checks in its release
  file.
- `timeSpoofing` needs no entry, and on a desktop `obfuscationIssues` neither. They work as before.
- **A virtual machine, a VPN, a proxy or administrator rights are normal for many honest desktop users.** Report them, and
  never block for one of them alone.
- [Platform setup](doc/platform-setup.md#who-signed-the-app) tells how to get the values, and
  [Limits](doc/limits.md#checks-for-desktop-and-web) what these checks do not see.
- [Web](doc/web.md) has the checks of a browser page, the headers for your server and what a page cannot do.
- [The guide for desktop and web apps](doc/desktop-and-web.md) has the work that no check can do for you: keys that must
  not get lost, the signature, the install folder and the session on your server.

### Block screen

The default screen tells the end user in plain words (in English) what is wrong and what to do, with a
"Check again" button that also works with the keyboard. A screen reader announces the screen. The
covered app keeps its state, but it gets no keyboard focus and its animations stop until the screen
goes away. The Android back action leaves the app and does not change its pages. To change the texts, extend `RuntimeGuardMessages`. To use your own screen,
give `blockBuilder` to `RuntimeGuardScope`.

`RuntimeGuardScope(coverWhenInactive: true)` also hides the app behind a plain color while its window is not active
(desktop and web, off by default). It is not a lock: the cover goes away when the user comes back. See
[Limits](doc/limits.md#protections).

For a text that uses the reasons, override `describeResult`. The default gives `couldNotCheck` for an
`unknown` result and `describe` for each other one. This example names the app to remove:

```dart
class MyMessages extends RuntimeGuardMessages {
  const MyMessages(this.appNames); // package name to app name, from installedApp()
  final Map<String, String> appNames;

  @override
  String describeResult(ThreatResult result) {
    final app = result.reasons.map((reason) => appNames[reason.split(':').last]).nonNulls.firstOrNull;
    if (result.threat != Threat.malware || app == null) return super.describeResult(result);
    return 'The app "$app" is not safe. Please remove it to continue.';
  }
}
```

A screenshot is an event with no end. With `blockScreen`, "Check again" removes the screen. In your own
screen, call `RuntimeGuard.instance.dismiss(Threat.screenshot)`.

When a check found a threat and a later scan gives `unknown`, the screen stays, because `unknown` does not say that
the threat went away. One exception: on Android 17 and later the system hides that a developer setting is off, so
there `unknown` removes the screen of `devMode` and `adbEnabled`. With a second `start()`, the screen
also stays until the first new result, when the new configuration blocks for the same threat. A
screenshot has no later result: its block stays until "Check again" or `dismiss()`.

### Idle timeout

`RuntimeGuardIdleTimeout` calls your app when the user does not use the app for a time that you
set. Use it for an app that must not stay open on a device that the user left on a table. Your app
decides what to do, for example lock the screen and ask for the fingerprint again.

```dart
MaterialApp(
  builder: (context, child) => RuntimeGuardIdleTimeout(
    timeout: const Duration(minutes: 5),
    onTimeout: lockTheApp,
    child: child!,
  ),
)
```

- A touch, a key of a hardware keyboard, the mouse wheel, the trackpad and a mouse movement start the
  time again. The time in the background and in the sleep of the device counts. After a sleep, the call can come
  up to 15 seconds late.
- An action with a screen reader counts too. Text from the keyboard on the screen is not such an action, and on Windows
  also not text from an input method (for example Chinese, Japanese or Korean). Call
  `RuntimeGuardIdleTimeout.reset(context)` for it, for example in `TextField.onChanged`.
- On web, an action inside a frame of the page (iframe), for example a payment form, does not count: see
  [Web](doc/web.md#idle-time-and-printed-pages).
- It works alone: `RuntimeGuard.start` is not necessary for it.
- `lockWithSystem: true` also calls `onTimeout` a few seconds after the user locks a Windows computer. macOS and Linux do
  nothing with it.
- `acrossTabs: true` also counts the actions in the other tabs of a web app. Set it when users open more than one tab.

### Secret pages

`RuntimeGuardCaptureBlock` keeps the app out of screenshots and recordings while a page with a secret is open. It
counts the open pages, so two of them do not end the block of each other.

```dart
RuntimeGuardCaptureBlock(
  // False: this system has no such block. Tell the user, or do not show the secret.
  onResult: (isBlocked) => setState(() => showsWarning = !isBlocked),
  child: const RecoveryPhrase(),
)
```

It works on Android and Windows. iOS, macOS, Linux and web have no public call for it, so `onResult` gets `false`
there. On Windows, screen sharing, remote support and a magnifier show an empty window too.

### Password fields on macOS

`RuntimeGuardProtectedKeyboard(child: TextField(obscureText: true))` stops other programs of the Mac from reading the
keys while a field in it has the focus. Text tools and shortcuts of other apps do not work in that time, so it ends when
the field or the app loses the focus. On each other system it does nothing.

### Hidden values (`secrets.env`)

Values from a `secrets.env` file that the package encrypts at each build, with an optional signer binding and tool check. This hides values from a text search. It does not make them secret: the key is in the same file. See [doc/hidden-values.md](doc/hidden-values.md).

### Other calls

| Call | Use |
|---|---|
| `scan()` | Runs the selected checks now, for example before a payment. |
| `serverReport(challenge)` | Runs a new scan and gives one text for your server, with the challenge of the server, the name of the system, the state of each check and the reason keys. It is a report, not a proof: see [Server report](doc/server.md). |
| `updateTrustedTime(fetch)` | Runs your request for the time of your server and gives the answer to the time check. Returns false, so ask again, when it took more than 10 seconds or the system stopped the app: see [the server recipe](doc/network-and-storage.md#a-server-time-for-timespoofing). |
| `trustedNow()` | Desktop and web: the earliest and, when it is proved, the latest possible real time, for an expiry or an unlock date. **Always empty on Android and iOS in this version**: see [the two rules](doc/network-and-storage.md#the-time-for-an-expiry-or-an-unlock-date). |
| `setTrustedTime(serverTime)` | Gives the time check a trusted time from your server. Call it at once after the answer. The package saves it on the device, so a wrong time also stays until the next call: see [the server recipe](doc/network-and-storage.md#a-server-time-for-timespoofing). When `timeSpoofing` is selected and the guard is started, the check then runs at once. |
| `resetDeviceBinding()` | Accepts this device after `deviceBinding` or `appReinstalled` reported a threat and your app verified the user again. Then call `scan()`: it removes a block. It throws when the old record cannot be deleted. Use `report` for these two checks: a block screen also covers your sign-in page. |
| `installSource()` | Tells how the app came to the device: a store, a test channel, a package file or a developer tool. See [Install source](doc/install-source.md). |
| `deviceId()` | Gives one identifier for this app on this device. On a phone it stays when the app is removed and installed again. On a desktop it is in the app data and goes away with it. See [Device id](doc/device-id.md). |
| `appSigners()` | Gives the SHA-256 hashes of the certificates of this installed app (Android) or its Team ID (iOS), for `signingCertificateHashes` and `teamIds`. |
| `setScreenCaptureBlocked(bool)` | Hides the app in screenshots and recordings (Android, Windows) and in the recent-apps view (Android). For one secret page, put `RuntimeGuardCaptureBlock` around it: see [Secret pages](#secret-pages). |
| `setOverlayWindowsBlocked(bool)` | Protects against windows that other apps draw over the app (Android). On Android 14+ it also hides the content from accessibility services that are not assistive tools. |
| `setScreenControlBlocked(bool)` | Lets only assistive tools read the content and use its accessibility actions (Android 14+). It does not stop touches that a service injects, see [Limits](doc/limits.md). |
| `setAppSwitcherCovered(bool)` | Covers the app with a blur while it is not active, so the app switcher picture shows no data (iOS). The cover also shows for a short time when the user opens Control Center or the notifications, and during a Face ID prompt. On Android use `setScreenCaptureBlocked`. |
| `copySensitive(text)` | Copies a secret. Android 13+ hides it in the copy preview, and has no expiry. iOS keeps it on this device and removes it after `expiry` (2 minutes by default). Windows keeps it out of the clipboard history and of other devices, macOS keeps it on this Mac and marks it as a secret, and the app removes it after `expiry`. On Linux and web it copies nothing and returns `false`. |
| `clearSensitiveCopy()` | Windows and macOS: removes that text now, for example at a sign-out. A text that came later stays. The close action does it too. |
| `hardenProcess()` | Windows and Linux: limits the process of your app, for the rest of its life. Windows then takes a library that has only a name from the folder of the app or from the system folder, and keeps the heap out of crash reports. Linux is asked to keep no memory image after a crash. Call it as the first line of `main()`, and test each plugin with it: see [Platform setup](doc/platform-setup.md#limit-the-process). |
| `protectFile(path)` | Linux and macOS: closes a file or a folder for the other users of the computer. It does not encrypt. |
| `setPrintHidden(bool)` | Web: a printed page or a PDF does not show the app. It does not stop a screenshot. |
| `deviceKey(name)` | Web: a signing key that the browser keeps and gives to no script. Your server then sees that the same browser signs again, so a copied token fails. It is no proof that the page is genuine. Null on each other system, with no `https`, and with the storage of the browser turned off. See [Server report](doc/server.md#sign-a-request-in-a-browser). |
| `deleteDeviceKey(name)` | Web: deletes this key, for example at a sign-out. Also for a key that is damaged. |
| `systemFacts(wanted)` | Windows, macOS, Linux and web: reads the facts that you name, for example if the computer has a TPM or if a passkey is possible. Information only, never a threat. See [desktop](doc/platform-setup.md#facts-about-the-computer) and [web](doc/web.md#facts-about-the-page). |

Each protection call returns `false` when the device has no such protection. Only `copySensitive` on Android 12 and earlier copies the text and returns `true`: these versions do not use the mark.

### Send results to your server

The package sends nothing. Your app sends the results with its own HTTP client and its own login,
in its own format, at the time it selects. Send the key of a reason, not the full reason: the part
after the first `:` can name another app. For example, `service:<service>` can show that a person uses a
screen reader, and Google Play calls the list of installed apps
[personal and sensitive](https://support.google.com/googleplay/android-developer/answer/10158779).

```dart
final guard = RuntimeGuard.instance;

/// The result with the reason keys only: no name of another app.
Map<String, Object?> report(ThreatResult result) => {
      ...result.toJson(),
      'reasons': result.reasonKeys,
    };

// Each threat, at the time it is found.
guard.results.where((result) => result.isThreat).listen((result) {
  api.post('/security/events', report(result)); // your client, with the token of the signed-in user
});

// All results of a scan, for example after sign-in or before a payment.
final results = await guard.scan();
await api.post('/security/report', {
  'results': [for (final result in results) report(result)],
});
```

- Send after the sign-in, with the token of the user. Then each report belongs to a user, and the
  server can refuse requests without a valid token and limit the count of requests for each user.
- A report is not a proof: a changed app can send a false report or no report. On the server, use
  it together with a device and app proof (Play Integrity, App Attest). Never use `clean` as a proof.
  For one sensitive action, `serverReport(challenge)` gives a text that such a proof can cover, see
  [Server report](doc/server.md).
- For `ThreatAction.close`, send in `beforeClose`: the app ends after it.
- Do not send `riskyAccessibilityService` with an account when you do not need it. The key alone can show
  that a person uses a screen reader, and that can point to a disability.
- Send `deviceId()` only when you need it, and read [Device id](doc/device-id.md) first.
- The package shows no permission prompt. It adds 4 install-time permissions on Android. The app needs the
  INTERNET permission for its own requests.
- The data that you send goes into the privacy forms of the stores and into your privacy text: see
  [Privacy](doc/privacy.md).

### Test your app

`package:runtime_guard/testing.dart` has a guard whose results your test sets. It calls no platform
code. Give it to your widget or class in place of `RuntimeGuard.instance`, and import it only in tests.

```dart
testWidgets('a VPN covers the app', (tester) async {
  final guard = FakeRuntimeGuard()..setResult(Threat.systemVPN, CheckState.detected);
  await guard.start(const RuntimeGuardConfig(
    checks: {Threat.systemVPN: ThreatAction.blockScreen},
    enforce: true,
  ));
  await tester.pumpWidget(MaterialApp(home: RuntimeGuardScope(guard: guard, child: const Text('Account'))));

  expect(find.text('Account'), findsNothing);
  await guard.stop();
});
```

`setResult` also takes `CheckState.unknown` and the `reasons`. `sendLiveResult` gives an event, for
example `Threat.screenshot`.

### Block the debugger on iOS

`IosGuardConfig(denyDebugger: true)` tells iOS to refuse a debugger for this run of the app
(`ptrace` with `PT_DENY_ATTACH`). This is a protection, not a check: `Threat.debug` stays as it is.

- The package makes the call at the first scan, only in a release build, on a real device, and
  only while no debugger is attached.
- A debugger that is attached before the first scan is not blocked. `Threat.debug` reports it.
- On a jailbroken device, a hook on `ptrace` removes the block.
- `ptrace` is not a public iOS API. The package finds it at run time. Apple
  [permits only public APIs](https://developer.apple.com/app-store/review/guidelines/) (rule 2.5.1), so App
  Review can refuse an app that uses this switch. It is off by default.
- Not tested on a real iPhone.

## What works where

"no" means that a check gives `notSupported`, or that a call does nothing. A call with an answer then tells it, for
example with `false`. A test compares this table with the code. It does not say what was tested: see
[Status](doc/status.md).

| Check or call | Android | iOS | Windows | macOS | Linux | Web |
|---|---|---|---|---|---|---|
| `privilegedAccess` | yes | yes | own rights | own rights, start options | own rights | no |
| `hooks` | yes | yes | known names | yes | known names | no |
| `debug` | yes | yes | yes | yes | not in Flatpak | debug build |
| `simulator` | yes | yes | known names | yes | known names | no |
| `appIntegrity` | yes | yes | `signers` | `teamIds` | Flatpak, Snap | address, frame |
| `unofficialStore` | yes | yes | `allowedSources` | `allowedSources` | `allowedSources` | no |
| `obfuscationIssues` | yes | Dart only | yes | yes | yes | readable names |
| `deviceBinding` | yes | yes | yes | yes | yes | no |
| `secureHardwareNotAvailable` | yes | yes | no | no | no | no |
| `systemVPN` | yes | heuristic | main route | main route | main route | no |
| `proxy` | yes | yes | yes | yes | environment | no |
| `unsecureWifi` | Android 12+ | iOS 15+ | no | yes | no | no |
| `devMode` | yes | partly | no | no | no | no |
| `adbEnabled` | yes | no | no | no | no | no |
| `screenshot` | Android 14+ | yes | no | no | no | no |
| `screenRecording` | Android 15+ | yes | no | no | no | no |
| `ongoingCall` | yes | yes | no | no | no | no |
| `timeSpoofing` | yes | yes | yes | yes | yes | partly |
| `locationSpoofing` | yes | yes | no | no | no | no |
| `automation` | yes | yes | no | no | no | partly |
| `riskyAccessibilityService` | yes | no | no | no | no | no |
| `bootloader` | yes | no | driver signatures | no | no | no |
| `passcode` | yes | yes | no | account password | no | no |
| `multiInstance` | yes | yes | no | no | no | no |
| `malware` | yes | no | `watchedPrograms` | `watchedPrograms` | no | no |
| `appReinstalled` | no | yes | no | no | no | no |
| `setScreenCaptureBlocked()`, `RuntimeGuardCaptureBlock` | yes | no | yes | no | no | no |
| `setOverlayWindowsBlocked()` | yes | no | no | no | no | no |
| `setScreenControlBlocked()` | Android 14+ | no | no | no | no | no |
| `setAppSwitcherCovered()` | no | yes | no | no | no | no |
| `coverWhenInactive` of `RuntimeGuardScope` | no | no | yes | yes | yes | yes |
| `RuntimeGuardProtectedKeyboard` | no | no | no | yes | no | no |
| `copySensitive()` | yes | yes | yes | yes | no | no |
| `clearSensitiveCopy()` | no | no | yes | yes | no | no |
| `hardenProcess()` | no | no | yes | no | yes | no |
| `protectFile()` | no | no | no | yes | yes | no |
| `lockWithSystem` of `RuntimeGuardIdleTimeout` | no | no | yes | no | no | no |
| `acrossTabs` of `RuntimeGuardIdleTimeout` | no | no | no | no | no | yes |
| `setPrintHidden()` | no | no | no | no | no | yes |
| `deviceKey()` | no | no | no | no | no | yes |
| `deleteDeviceKey()` | no | no | no | no | no | yes |
| `systemFacts()` | no | no | yes | yes | yes | yes |
| `ThreatAction.close` ends the app | yes | yes | `closeApp: true` | `closeApp: true` | `closeApp: true` | `closeAddress` |
| `trustedNow()` | no | no | yes | yes | yes | partly |
| `installSource()` | yes | yes | MSIX only | yes | yes | no |
| `deviceId()` | yes | yes | in the app data | in the app data | in the app data | no |
| `appSigners()` | yes | yes | yes | yes | no | no |
| `resetDeviceBinding()` | yes | yes | yes | yes | yes | no |
| `installedApp()` | yes | no | no | no | no | no |

- **Desktop and web:** `timeSpoofing` starts after the first trusted time. The web never finds a clock that is ahead.
  There, `trustedNow()` gives only the earliest time.
- **Windows, macOS and Linux:** each check except `timeSpoofing` and `obfuscationIssues` needs the configuration of that
  system. For `appIntegrity`, `unofficialStore` and `malware`, the table names the value that each one compares. A clean `hooks` there says only that no
  known sign was found, see [Limits](doc/limits.md#checks-for-desktop-and-web).
- **Web:** the 4 other checks need `WebGuardConfig`. Only `appIntegrity` can be `clean`: the others tell what they see
  and never say that all is good. See [Web](doc/web.md).
- Each other call works on each system, for example `scan()`, `serverReport()`, the block screen and the idle timeout.
  For the hidden values, see [their page](doc/hidden-values.md).
- **In a debug build, `start()` prints one line** with your checks that this version has on the system, and the ones
  that it does not have. A release build does not have this text. It looks at the system and not at the device: a check
  can still give `notSupported`, for example in a simulator.

  ```
  runtime_guard: your checks on windows: timeSpoofing. Not available here: screenshot, passcode. ...
  ```

## Checks

The checks are made for phones and tablets. No TV, watch, car, headset or Chromebook was tested: use
`report` there, see [Limits](doc/limits.md).

| Threat | Notes |
|---|---|
| `privilegedAccess` | Root or jailbreak. `notSupported` on the iOS simulator and for an iOS app on a Mac. A desktop has no such state: the check finds an app that itself runs as administrator or root. macOS also reports start options that turn off the test of signatures. |
| `hooks` | Instrumentation frameworks inside the process. Android also searches the process memory for texts of an injected agent. Desktop looks for the names of Frida, Windows also for libraries that Windows did not load, macOS also for libraries from outside the app. |
| `debug` | A debug build always reports `detected` on Android. On desktop only an attached debugger counts, on macOS also an earlier one of the same run. |
| `simulator` | Android uses a score of several signals. A desktop app player that shows the build values of a real phone is found by its own files and system properties: BlueStacks (tested), and LDPlayer, Nox and MuMu (from public sources, not tested on those players). Google Play Games on a computer is reported too, see [Limits](doc/limits.md). On desktop it finds the names of virtual machines, which many honest users have. |
| `appIntegrity` | The certificate comparison needs the expected values in the configuration. A value that is not a SHA-256 hash gives `unknown`. Android also reports `app_file_in_data_folder` when the app runs from a file in its own folder; this sign needs no configuration. iOS compares the bundle identifier and the Team ID. |
| `unofficialStore` | An install with `adb` reports `detected`. Since Android 11, a written installer name with no real installer (`adb install -i com.android.vending`) reports `detected` with the strong reason `installer_of_record_only`. An app installed before the phone updated to Android 11 and never installed again also gets it: install it again from the store, or make the reason weak with `reasonStrengths`. iOS: a build with a provisioning profile reports `detected` on each version; the answer of the system about the distributor needs iOS 17.4. On a Mac the check reads the profile and the store receipt, see [Limits](doc/limits.md). |
| `obfuscationIssues` | Detects a build without code shrinking or without `--obfuscate`. |
| `deviceBinding` | The app data moved to a different device. Android does not report a normal backup or phone transfer. On iOS a change to a new phone also reports it: verify the user again, then call `resetDeviceBinding()`. Desktop finds app data that came from another computer with its record, also on the honest way to a new computer. A deleted record is `clean`, and on Windows also a record of a program in another folder, see [Limits](doc/limits.md#checks-for-desktop-and-web). |
| `secureHardwareNotAvailable` | `notSupported` on the iOS simulator. |
| `systemVPN` | iOS has no interface that reports a VPN. The reason `tunnel_interface` is strong, so use `report` on iOS. On desktop it finds only a VPN that has the main route. |
| `proxy` | Not in freeRASP. Android also reports a certificate authority that the user added (`user_certificate`) and a private DNS server with a fixed name (`private_dns_server`), both weak. A proxy setting is strong, and companies and schools use one too. On desktop each sign is weak and never has the address of the proxy. |
| `unsecureWifi` | Android needs no location permission and the check reads no location data. iOS needs the "Access Wi-Fi Information" capability and one more condition, for example precise location. macOS needs no permission. |
| `devMode` | iOS finds only the developer disk image that a computer mounts on the device (`developer_image_mounted`). The Developer Mode setting has no public value. `notSupported` on the iOS simulator and on a Mac. |
| `adbEnabled` | USB and wireless debugging. |
| `screenshot` | Live event. |
| `screenRecording` | Live event. iOS also reports mirroring. |
| `ongoingCall` | Live event. No permission is necessary. Android: only while the app is on the screen; when the app comes back, it reads the call state again. iOS: phone calls, and calls of other apps that use the system call screen (reason `call_active`). The iOS part always links CallKit, a risk for an app in the China store, see [Limits](doc/limits.md). |
| `timeSpoofing` | Needs `updateTrustedTime`; without it the result is `unknown`. Android also finds a change from the time when the app was closed, iOS only a part of these changes. After a restart of the device, and on iOS of the app, a `clean` result needs a new trusted time. A change of the time zone is `clean`: calculate days in UTC or in one fixed zone. Check at the moment of the action, see [Changed clock](doc/limits.md#changed-clock). |
| `locationSpoofing` | A mock or simulated location, or a selected mock location app. Scan and live event on Android (the live listener works only while the app is on the screen), scan on iOS. See [Location spoofing](doc/location-spoofing.md). |
| `automation` | A tool that drives the app, for example for tests. |
| `riskyAccessibilityService` | Not in freeRASP. An honest password manager also gives the strong reason `service:<service>`, and so does a screen reader on Android 7 to 11: permit the apps that your users need with `acceptedApps`, see [Platform setup](doc/platform-setup.md). |
| `bootloader` | Reads the boot state from the system values and from a hardware key attestation: unlocked bootloader or a system that is not the maker's. To permit a locked phone with another system, for example GrapheneOS, add its boot keys to `trustedBootKeys`, see [Limits](doc/limits.md). A local signal only: a server check is the proof. Windows reports start options for test signatures and a kernel debugger. |
| `passcode` | The device has no screen lock. `notSupported` on a device with Android 10 or later that has no such function, for example many TVs. On macOS: the account has no password. |
| `multiInstance` | iOS finds a host app that runs other apps, by the data folder and the header of the program (weak). `notSupported` on the iOS simulator and on a Mac. Android: the app runs in an app-cloning host, in a clone profile or in the private space (the last two from Android 13). A cloning host is found by 6 signals: the data folder, the app file, app code that the process loaded from the data area of an app, a process user id that belongs to a different app, a class of another app that starts the screens, and environment variables of a common host. A user can choose the dual app of the phone or the private space for an honest reason, and the reason `clone_or_private_profile` is strong: see [Limits](doc/limits.md). A work profile and a secondary user are normal. |
| `malware` | Other installed apps that your configuration names as unsafe: by package name, by signing certificate, or by a set of permissions. Needs a manifest entry for each name, see [Platform setup](doc/platform-setup.md). Each reason ends with the package name. Windows and macOS look only if a program of `watchedPrograms` runs now. |
| `appReinstalled` | The vendor identifier of the device changed since the last run: the app was removed and installed again. A developer reported the same after a restore of the same iPhone. After you verify the user again, call `resetDeviceBinding()`. |

## Install source

`installSource()` tells how the app came to the device: a store, a test channel, a package file or a developer tool. See [doc/install-source.md](doc/install-source.md).

## Device id

`deviceId()` gives one identifier for this app on this device. On a phone it stays when the app is removed and installed again. On a desktop it is a random value in the app data, and it goes away with the data. See [doc/device-id.md](doc/device-id.md).

## Status

What each check finds, on which platform, and how it was tested. See [doc/status.md](doc/status.md).

## Location spoofing

How the location check works and how the app gives it a location. See [doc/location-spoofing.md](doc/location-spoofing.md).

## Limits

What the checks cannot find, and why a server check is the proof. See [doc/limits.md](doc/limits.md).

## Guides

- [Reasons](doc/reasons.md): each reason, with its platform, its strength and what it means.
- [Rollout](doc/rollout.md): from `report` to a block, step by step.
- [Desktop and web apps](doc/desktop-and-web.md): what your app must do itself: store a key, sign, protect the files,
  run one copy, clear the clipboard, sign out in all tabs. Its Dart samples are tested.
- [Server report](doc/server.md): a fresh report for one sensitive action, a signature of the browser for a request, and
  a tested server sample for each.
- [Web](doc/web.md): the checks of a browser page, a tested header template, and what only your server can do.
- [False alarms](doc/false-alarms.md): each system call on desktop and web, and what to do when an antivirus product
  gives an alarm.
- [Check a finished build](doc/build-check.md): release mistakes in a web, macOS or Windows build, and how to sign it.
- [Privacy](doc/privacy.md): what each check reads and stores, and what to declare in the stores.
- [Network and storage](doc/network-and-storage.md): user certificates, proxies, pinning, backups.
- [Security policy](SECURITY.md): how to report a vulnerability in private.
- [Standards](doc/standards.md): what the package, your app and your server do for OWASP MASVS.

## Platform setup

**Android.** No setup is necessary for most checks. The plugin adds 4 install-time permissions
(`ACCESS_NETWORK_STATE`, `DETECT_SCREEN_CAPTURE`, `DETECT_SCREEN_RECORDING`, `HIDE_OVERLAY_WINDOWS`) and a
`<queries>` block with 30 package names. The user sees no permission prompt. `malware`, `acceptedApps` and
the names of other apps need `<queries>` entries in the manifest of your app.

**iOS.** The jailbreak check needs a list of URL schemes in `Info.plist` for one of its signals.

The entries to copy are in [doc/platform-setup.md](doc/platform-setup.md).

## Check a finished build

Before you publish a web or desktop app, let the package read the finished build:

```sh
dart run runtime_guard:check_build build/web
```

It prints release mistakes, for example a public source map, a file with a private key, a missing signature or a
debug build. It is not a part of your app and has no network code. For a macOS app it starts `codesign`, the tool of
Apple. The exit code is 1 for a mistake and 2 when a part was not checked, so it also works in CI. See
[doc/build-check.md](doc/build-check.md).

## Sources

The public sources and tools behind the checks. See [doc/sources.md](doc/sources.md).

## Development

```sh
dart run pigeon --input pigeon/messages.dart   # after a change of the channel
flutter analyze
flutter test                                   # Dart tests
cd example/android && ./gradlew :runtime_guard:testDebugUnitTest   # Kotlin tests
cd example
flutter test integration_test/plugin_integration_test.dart -d <device>   # one result for each check
flutter test integration_test/check_timing_test.dart -d <device>         # time of each check
flutter test integration_test/stress_test.dart -d <device>               # start, parallel scans, stop during a scan, 15 times
flutter test integration_test/location_spoofing_test.dart -d <device>    # manual: give a mock location from outside
cd example/ios && xcodebuild test -workspace Runner.xcworkspace -scheme Runner -destination 'platform=iOS Simulator,name=<simulator>' -only-testing:RunnerTests   # Swift tests (run `flutter build ios --simulator --debug` first)
flutter test integration_test/live_events_test.dart -d <device>          # listens 60 s for live events
flutter test integration_test/close_action_test.dart -d <device>         # must end the app process
flutter test integration_test/app_integrity_test.dart -d <device> --dart-define=CERT_SHA256=<hash of the build certificate>   # Android: the 2 certificate reads
flutter test integration_test/hook_memory_test.dart -d <device>          # Android: makes executable memory with an empty name
flutter test integration_test/loader_view_test.dart -d <device>          # Android: makes memory that starts as a library and that the loader does not hold
```

The example app shows each result live and lets a tester select the action of each check.
