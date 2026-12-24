# runtime_guard

Runtime application self-protection (RASP) checks for Flutter apps on Android and iOS.

- **Nothing is on by default.** Each app selects its own checks.
- **One action for each check:** report, block screen, or close.
- **No network, no telemetry, no device limit.** The package sends nothing.
- **Honest results.** A check that cannot get an answer returns `unknown` or `notSupported`, never "clean".

> A client-side check makes an attack harder. It cannot stop a prepared attacker, who can change the
> app or hook the check. Use these checks together with a server-side attestation (Play Integrity,
> App Attest) for any decision that must hold.

## Requirements

| | Minimum |
|---|---|
| Flutter | 3.24 |
| Dart | 3.5 |
| Android | 7.0 (API 24) |
| iOS | 13.0 |

On Android the package has a small native library (C, about 6 KB for each CPU type). The app builds it with the Android NDK that Flutter sets (`ndkVersion = flutter.ndkVersion` in a new Flutter app). It is built for 16 KB memory pages.

Flutter 3.50 and later set iOS 15 as the minimum for every app. The package is built and tested
with Flutter 3.50; the lower versions in the table are declared, not tested.

## Install

```yaml
dependencies:
  runtime_guard: ^0.3.0
```

## Use

```dart
import 'package:flutter/foundation.dart';
import 'package:runtime_guard/runtime_guard.dart';

// Listen first, so the results of the first scan are not lost.
RuntimeGuard.instance.results.listen((result) {
  // Send result.threat, result.state and result.reasons to your server or log.
});

await RuntimeGuard.instance.start(
  RuntimeGuardConfig(
    // Off in development builds: the checks report but nothing blocks.
    enforce: kReleaseMode,
    checks: {
      Threat.privilegedAccess: ThreatAction.blockScreen,
      Threat.hooks: ThreatAction.close,
      Threat.systemVPN: ThreatAction.report,
    },
    android: AndroidGuardConfig(
      signingCertificateHashes: ['<SHA-256 of your signing certificate>'],
    ),
    ios: IosGuardConfig(bundleIds: ['com.example.app'], teamIds: ['ABCDE12345']),
  ),
);
```

`start()` also returns the results of the first scan. The action of each check runs when that check
is ready, not after the slowest check. It does not throw when the platform side
fails: the checks then report `unknown`. On web, desktop and each other system that is not Android
or iOS (for example tvOS, watchOS, Tizen, webOS), the package has no native checks, and they report
`notSupported`. One check works on desktop: `obfuscationIssues` reports a build
without `--obfuscate`.

Show the block screen above the pages of the app:

```dart
MaterialApp(
  builder: (context, child) => RuntimeGuardScope(child: child!),
);
```

### Actions

| Action | Effect |
|---|---|
| `ThreatAction.report` | The result goes to `results`. The app decides. |
| `ThreatAction.blockScreen` | Also covers the app with a block screen while the threat is present. |
| `ThreatAction.close` | Also covers the app with the block screen, calls `beforeClose` (max 3 s), then ends the app process. |

`enforce: false` makes each action behave as `report`.

### Result states

| State | Meaning |
|---|---|
| `clean` | The check ran and found nothing. |
| `detected` | The check found a sign of the threat. It is a threat when one reason is strong (see below). |
| `unknown` | The check could not get an answer. It blocks only for the threats in `unknownIsThreat`. |
| `notSupported` | The platform, the system version or this package version has no such check. |

### Reason strength

Each reason of a `detected` result is strong or weak. A weak reason can also show on a safe device.
A result that has only weak reasons has the state `detected` and `isThreat: false`: the app gets it
in the result stream, and no action runs. Read `isThreat`, not `state`, to decide.

Weak by default:

| Check | Reason | Why it is weak |
|---|---|---|
| `privilegedAccess` | `test_keys` | Android: a custom system build has test keys. |
| `privilegedAccess` | `url_scheme:<name>` | iOS: an app can register the scheme of a jailbreak tool. |
| `privilegedAccess` | `rootless_link` | iOS: the `/var/jb` link can stay after a jailbreak is removed. |
| `hooks` | `library_count_mismatch`, `library_from_memory_file`, `library_outside_loader` | Android: the library list of the system loader does not agree with the memory of the app. An app that loads its own code from memory (some app packers do) has these signs too. The last 2 are proven with a hook framework, see [Status](doc/status.md). They stay weak, because Android permits an app to load a library from memory and no public data shows how many normal apps do it. |
| `appIntegrity` | `app_file_in_data_folder` | Android: the app runs from a file in its own folder, and not from the file that the system installed. A host app that makes a copy of an app (see `multiInstance`) gives such a path too. Not tested with a tool yet, see [Status](doc/status.md). |
| `proxy` | `user_certificate` | Android: the user added a certificate authority. A tool that reads HTTPS traffic needs one, but a company device and some filter apps add one too. |
| `proxy` | `private_dns_server` | Android 9+: the network uses a private DNS server with a fixed name. It sees the name of each server that the app contacts, but an ad blocker and a company device use one too. The automatic mode of Android gives no reason. |
| `riskyAccessibilityService` | `service_not_listed:<service>` | Android: the service is on in the system setting, but the system leaves it out of its list. Before Android 14 a service can cause this itself. The setting can also keep the name of a service that was removed. |
| `malware` | `watched_app:<package>` | Android: an app of `watchedPackageNames` is installed. |
| `malware` | `risky_permissions:<package>` | Android: the app requests all permissions of a set, but does not have all of them. With all of them, the reason is `risky_permissions_granted:<package>`, which is strong. |

All other reasons are strong. The app can change this:

```dart
RuntimeGuardConfig(
  checks: {Threat.privilegedAccess: ThreatAction.blockScreen},
  enforce: kReleaseMode,
  // By reason key: the part before the first ":".
  reasonStrengths: {'url_scheme': ReasonStrength.strong},
  // These reasons are removed from the results.
  ignoredReasons: {'hider_class'},
  // For these checks, a weak reason is also a threat.
  strictThreats: {Threat.privilegedAccess},
)
```

### Block screen

The default screen tells the end user in plain words what is wrong and what to do, with a
"Check again" button that also works with the keyboard. A screen reader announces the screen. The
covered app keeps its state, but it gets no keyboard focus and its animations stop until the screen
goes away. To change the texts, extend `RuntimeGuardMessages`. To use your own screen,
give `blockBuilder` to `RuntimeGuardScope`.

A screenshot is an event with no end. With `blockScreen`, call `RuntimeGuard.instance.dismiss(Threat.screenshot)`
to remove the screen.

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
  time again. The time in the background and in the sleep of the device counts.
- Text from the keyboard on the screen is not such an action. Call
  `RuntimeGuardIdleTimeout.reset(context)` for it, for example in `TextField.onChanged`.
- It works alone: `RuntimeGuard.start` is not necessary for it.

### Hidden values (`secrets.env`)

Values from a `secrets.env` file that the package encrypts at each build, with an optional signer binding and tool check. See [doc/hidden-values.md](doc/hidden-values.md).

### Other calls

| Call | Use |
|---|---|
| `scan()` | Runs the selected checks now, for example before a payment. |
| `setTrustedTime(serverTime)` | Gives the time check a trusted time from your server. When `timeSpoofing` is selected and the guard is started, the check then runs at once. |
| `resetDeviceBinding()` | Accepts this device after `deviceBinding` or `appReinstalled` reported a threat and your app verified the user again. |
| `installSource()` | Tells how the app came to the device: a store, a test channel, a package file or a developer tool. See [Install source](doc/install-source.md). |
| `deviceId()` | Gives one identifier for this app on this device, which stays when the app is removed and installed again. See [Device id](doc/device-id.md). |
| `appSigners()` | Gives the SHA-256 hashes of the certificates of this installed app (Android) or its Team ID (iOS), for `signingCertificateHashes` and `teamIds`. |
| `setScreenCaptureBlocked(bool)` | Hides the app in screenshots, recordings and the recent-apps view (Android). |
| `setOverlayWindowsBlocked(bool)` | Protects against windows that other apps draw over the app (Android). |
| `setScreenControlBlocked(bool)` | Lets only assistive tools read or control the screen (Android 14+). |
| `setAppSwitcherCovered(bool)` | Covers the app with a blur while it is not active, so the app switcher picture shows no data (iOS). The cover also shows for a short time when the user opens Control Center or the notifications, and during a Face ID prompt. On Android use `setScreenCaptureBlocked`. |

Each protection call returns `false` when the device has no such protection.

### Send results to your server

The package sends nothing. Your app sends the results with its own HTTP client and its own login,
in its own format, at the time it selects. `toJson()` on `ThreatResult`, `DeviceId` and
`InstallSource` gives JSON values.

```dart
final guard = RuntimeGuard.instance;

// Each threat, at the time it is found.
guard.results.where((result) => result.isThreat).listen((result) {
  api.post('/security/events', result.toJson()); // your client, with the token of the signed-in user
});

// All results of a scan, for example after sign-in or before a payment.
final results = await guard.scan();
await api.post('/security/report', {
  'results': [for (final result in results) result.toJson()],
  'deviceId': (await guard.deviceId()).toJson(),
});
```

- Send after the sign-in, with the token of the user. Then each report belongs to a user, and the
  server can refuse requests without a valid token and limit the count of requests for each user.
- A report is not a proof: a changed app can send a false report or no report. On the server, use
  it together with a device and app proof (Play Integrity, App Attest).
- For `ThreatAction.close`, send in `beforeClose`: the app ends after it.
- The package asks for no permission. On Android the app needs the INTERNET permission for its
  own requests, as for each server call.
- The data that you send goes into the privacy forms of the stores (App Store privacy details,
  Google Play data safety).

### Block the debugger on iOS

`IosGuardConfig(denyDebugger: true)` tells iOS to refuse a debugger for this run of the app
(`ptrace` with `PT_DENY_ATTACH`). This is a protection, not a check: `Threat.debug` stays as it is.

- The package makes the call at the first scan, only in a release build, on a real device, and
  only while no debugger is attached.
- A debugger that is attached before the first scan is not blocked. `Threat.debug` reports it.
- On a jailbroken device, a hook on `ptrace` removes the block.
- `ptrace` is not a public iOS API. The package finds it at run time. App Store review can ask
  about it, so the switch is off by default.
- Not tested on a real iPhone.

## Checks

| Threat | Android | iOS | Notes |
|---|---|---|---|
| `privilegedAccess` | yes | yes | Root or jailbreak. `notSupported` on the iOS simulator and on a Mac. |
| `hooks` | yes | yes | Instrumentation frameworks inside the process. Android also searches the process memory for texts of an injected agent. |
| `debug` | yes | yes | A debug build always reports `detected` on Android. |
| `simulator` | yes | yes | Android uses a score of several signals. A desktop app player that shows the build values of a real phone is found by its own files and system properties: BlueStacks (tested), and LDPlayer, Nox and MuMu (from public sources, not tested on those players). |
| `appIntegrity` | yes | yes | The certificate comparison needs the expected values in the configuration. A value that is not a SHA-256 hash gives `unknown`. Android also reports `app_file_in_data_folder` when the app runs from a file in its own folder; this sign needs no configuration. iOS compares the bundle identifier and the Team ID. |
| `unofficialStore` | yes | yes | An install with `adb` reports `detected`. Since Android 11, a written installer name with no real installer (`adb install -i com.android.vending`) reports `detected` with the strong reason `installer_of_record_only`. An app installed before the phone updated to Android 11 and never installed again also gets it: install it again from the store, or make the reason weak with `reasonStrengths`. iOS: a build with a provisioning profile reports `detected` on each version; the answer of the system about the distributor needs iOS 17.4. On a Mac the check reads the profile and the store receipt, see [Limits](doc/limits.md). |
| `obfuscationIssues` | yes | Dart only | Detects a build without code shrinking or without `--obfuscate`. |
| `deviceBinding` | yes | yes | The app data moved to a different device. On iOS a change to a new phone also reports it: verify the user again, then call `resetDeviceBinding()`. |
| `secureHardwareNotAvailable` | yes | yes | `notSupported` on the iOS simulator. |
| `systemVPN` | yes | heuristic | iOS has no interface that reports a VPN. Use `report` on iOS. |
| `proxy` | yes | yes | Not in freeRASP. Android also reports a certificate authority that the user added (`user_certificate`) and a private DNS server with a fixed name (`private_dns_server`), both weak. |
| `unsecureWifi` | Android 12+ | iOS 15+ | Android needs no location permission and the check reads no location data. iOS needs the "Access Wi-Fi Information" capability and one more condition, for example precise location. |
| `devMode` | yes | partly | iOS finds only the developer disk image that a computer mounts on the device (`developer_image_mounted`). The Developer Mode setting has no public value. `notSupported` on the iOS simulator and on a Mac. |
| `adbEnabled` | yes | no | USB and wireless debugging. |
| `screenshot` | Android 14+ | yes | Live event. |
| `screenRecording` | Android 15+ | yes | Live event. iOS also reports mirroring. |
| `ongoingCall` | yes | yes | Live event. No permission is necessary. Android: only while the app is on the screen; when the app comes back, it reads the call state again. iOS: phone calls, and calls of other apps that use the system call screen (reason `call_active`). |
| `timeSpoofing` | yes | yes | Needs `setTrustedTime`; without it the result is `unknown`. "Automatic time off" is a reason only, never a threat alone. |
| `locationSpoofing` | yes | yes | A mock or simulated location, or a selected mock location app. Scan and live event on Android (the live listener works only while the app is on the screen), scan on iOS. See [Location spoofing](doc/location-spoofing.md). |
| `automation` | yes | yes | |
| `riskyAccessibilityService` | yes | no | Not in freeRASP. An honest password manager also gives the strong reason `service:<service>`, and so does a screen reader on Android 7 to 11: permit the apps that your users need with `acceptedApps`, see [Platform setup](#platform-setup). |
| `bootloader` | yes | no | Reads the boot state from the system values and from a hardware key attestation: unlocked bootloader or a system that is not the maker's. To permit a locked phone with another system, for example GrapheneOS, add its boot keys to `trustedBootKeys`, see [Limits](doc/limits.md). A local signal only: a server check is the proof. |
| `passcode` | yes | yes | The device has no screen lock. `notSupported` on a device with Android 10 or later that has no such function, for example many TVs. |
| `multiInstance` | yes | no | The app runs in an app-cloning host, in a clone profile or in the private space (the last two from Android 13). A cloning host is found by 4 signals: the data folder, the app file, app code that the process loaded from the data area of an app, and a process user id that belongs to a different app. A work profile and a secondary user are normal. |
| `malware` | yes | no | Other installed apps that your configuration names as unsafe: by package name, by signing certificate, or by a set of permissions. Needs a manifest entry, see [Platform setup](#platform-setup). Each reason ends with the package name. |
| `appReinstalled` | no | yes | The vendor identifier of the device changed since the last run: the app was removed and installed again. After you verify the user again, call `resetDeviceBinding()`. |

## Install source

`installSource()` tells how the app came to the device: a store, a test channel, a package file or a developer tool. See [doc/install-source.md](doc/install-source.md).

## Device id

`deviceId()` gives one identifier for this app on this device, which stays when the app is removed and installed again. See [doc/device-id.md](doc/device-id.md).

## Status

What each check finds, on which platform, and how it was tested. See [doc/status.md](doc/status.md).

## Location spoofing

How the location check works and how the app gives it a location. See [doc/location-spoofing.md](doc/location-spoofing.md).

## Limits

What the checks cannot find, and why a server check is the proof. See [doc/limits.md](doc/limits.md).

## Platform setup

**Android.** No setup. The plugin adds 4 install-time permissions (`ACCESS_NETWORK_STATE`,
`DETECT_SCREEN_CAPTURE`, `DETECT_SCREEN_RECORDING`, `HIDE_OVERLAY_WINDOWS`) and a `<queries>` block
with 25 package names. The user sees no permission prompt.

To tell the app-cloning hosts of Google Play that they must not load your app, add this property
inside `<application>` in the manifest of your app. Google Play requires such hosts to obey it; a
host from another source can ignore it. The package does not add it for you:

```xml
<property android:name="REQUIRE_SECURE_ENV" android:value="1" />
```

For the `malware` check, Android must show the other apps to your app. Add this to the manifest of
your app:

```xml
<queries>
    <!-- One line for each app of blockedPackageNames and watchedPackageNames. -->
    <package android:name="com.example.blocked" />
    <!-- For riskyPermissionSets and blockedSigningCertificateHashes: all apps that have a launcher icon. -->
    <intent>
        <action android:name="android.intent.action.MAIN" />
        <category android:name="android.intent.category.LAUNCHER" />
    </intent>
    <!-- All apps that have an accessibility service, also when they hide their launcher icon. -->
    <intent>
        <action android:name="android.accessibilityservice.AccessibilityService" />
    </intent>
</queries>
```

For the common remote control apps, the package has a start list:
`blockedPackageNames: AndroidGuardConfig.remoteAccessApps`. Add one `<package>` line for each name
of the list. The names are not checked against the stores by this package, and the list is not
complete. `riskyAccessibilityService` reports the same apps when their control service is on.

For apps that show or change the network traffic of the phone, the start list is
`AndroidGuardConfig.networkCaptureApps`. You choose what an installed app of a list means:

```dart
android: AndroidGuardConfig(
  // Reported with the weak reason watched_app: no action runs.
  watchedPackageNames: AndroidGuardConfig.networkCaptureApps,
  // Reported with the strong reason blocked_app: the action of the check runs.
  blockedPackageNames: AndroidGuardConfig.remoteAccessApps,
),
```

```xml
<!-- networkCaptureApps -->
<package android:name="com.emanuelef.remote_capture" />
<package android:name="com.pcapdroid.mitm" />
<package android:name="tech.httptoolkit.android.v1" />
<package android:name="com.guoshi.httpcanary" />
<package android:name="com.reqable.android" />
<package android:name="com.network.proxy" />
<package android:name="com.minhui.networkcapture" />
<package android:name="com.minhui.networkcapture.pro" />
<package android:name="org.proxydroid" />
```

To permit an app that your users need, for example a screen reader or a password manager, add it to
`acceptedApps`. Its reasons are then removed from `riskyAccessibilityService` and `malware`:

```dart
android: AndroidGuardConfig(
  acceptedApps: [
    AcceptedApp('com.example.reader', certificateHash: '<SHA-256 of its signing certificate>'),
  ],
),
```

Give the hash: an app from outside a store can copy a package name, but not a certificate. To
compare it, Android must show that app to your app, so keep the `<queries>` entries above. When the
certificate cannot be read, the app gives `unknown` (`accepted_app_certificate_unreadable`).

The second `<intent>` entry is important: an app that hides its icon and takes control through an
accessibility service is the usual form of banking malware. Not tested on a device with such an app.

To show the end user which app to remove, read its name and icon. The package gives the data; your
app decides if and where to show it:

```dart
final package = reason.split(':').last; // from "blocked_app:com.example.blocked"
final app = await RuntimeGuard.instance.installedApp(package);
// app?.label, and app?.icon for Image.memory
```

The package does not use the `QUERY_ALL_PACKAGES` permission: Google Play permits it only for some
app types.

**iOS.** For the jailbreak check, add these schemes to `Info.plist`. Without them the URL scheme
signal is off and the other signals still work.

```xml
<key>LSApplicationQueriesSchemes</key>
<array>
  <string>cydia</string>
  <string>undecimus</string>
  <string>sileo</string>
  <string>zbra</string>
  <string>filza</string>
  <string>dopamine</string>
  <string>palera1n</string>
</array>
```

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
