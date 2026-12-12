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

On Android the package has a small native library (C, about 4 KB for each CPU type). The app builds it with the Android NDK that Flutter sets (`ndkVersion = flutter.ndkVersion` in a new Flutter app). It is built for 16 KB memory pages.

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

`start()` also returns the results of the first scan. It does not throw when the platform side
fails: the checks then report `unknown`.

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
| `proxy` | `user_certificate` | Android: the user added a certificate authority. A tool that reads HTTPS traffic needs one, but a company device and some filter apps add one too. |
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
"Check again" button. To change the texts, extend `RuntimeGuardMessages`. To use your own screen,
give `blockBuilder` to `RuntimeGuardScope`.

A screenshot is an event with no end. With `blockScreen`, call `RuntimeGuard.instance.dismiss(Threat.screenshot)`
to remove the screen.

### Idle timeout

`RuntimeGuardIdleTimeout` calls your app when the user does not touch the app for a time that you
set. Use it for an app that must not stay open on a phone that the user left on a table. Your app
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

- A touch on the app starts the time again. The time in the background counts.
- Text from the keyboard of the system is not a touch on the app. Call
  `RuntimeGuardIdleTimeout.reset(context)` for it, for example in `TextField.onChanged`.
- It works alone: `RuntimeGuard.start` is not necessary for it.

### Hidden values (`secrets.env`)

`RuntimeGuardSecrets` keeps values such as an API key out of the app file as readable text. It is
optional: nothing changes until you add the file.

> **Limit: this hides values, it does not make them secret.** The app must open a value to use it,
> so a person who can run code on the phone (root and a hook tool) can read it. It stops automatic
> scanners that search app files for keys, and a person who opens the app file. A real secret, for
> example a payment key or a key that can change data, stays on your server.

**Set up (one time)**

1. Make `secrets.env` in the root of your app, and add it to `.gitignore`:

   ```
   # comment
   MAPS_KEY=AIza...
   TOKEN="text with spaces"
   ```

2. Add it to `pubspec.yaml` with the transformer of this package:

   ```yaml
   flutter:
     assets:
       - path: secrets.env
         transformers:
           - package: runtime_guard
   ```

3. Read the values:

   ```dart
   final secrets = await RuntimeGuardSecrets.load();
   final mapsKey = secrets.read('MAPS_KEY');
   ```

At each `flutter run` and `flutter build`, Flutter runs the transformer. It encrypts the file with
ChaCha20 and a new random key, and only the encrypted file goes into the app. **You never run a
command, so the app can never have old values.** After you change `secrets.env`, use hot restart.

| Problem | Result |
|---|---|
| `secrets.env` is missing (new computer, CI) | The build fails. In CI, write the file from a CI secret. |
| A line is not `KEY=value`, or a key is in the file 2 times | The build fails and shows the line number, never the value. |
| `read` of a key that is not in the file | Debug build: an error at once. Release build: `null`. |
| The file cannot be read when the app runs | `read` gives `null` and `status.reasons` tells why. `load` never throws. |

**Binding to your signature (optional)**

With `binding`, the values open only in an app that your certificate (Android) or your Team ID
(iOS) signed. A copy of your app that an other person changed and signed again gets no value. It
uses the same check and the same lists as `appIntegrity`:

```dart
const android = AndroidGuardConfig(signingCertificateHashes: ['<Google Play app signing SHA-256>']);
const ios = IosGuardConfig(teamIds: ['ABCDE12345']);

final secrets = await RuntimeGuardSecrets.load(
  binding: SecretsCheck.report, // first release; then SecretsCheck.enforce
  android: android,
  ios: ios,
);
if (secrets.status.binding == CheckState.detected) {
  // Send secrets.status.appSigners to your server: the app has an other signer.
}
```

| Mode | When the signer is not in the lists |
|---|---|
| `off` (default) | No check. |
| `report` | The values open. `status.binding` is `detected` and `status.appSigners` shows the signer. Use it for the first release. |
| `enforce` | The values do not open. |

Rules that keep honest users safe:

- The binding runs only in a release build. Debug and profile builds have an other key, so they skip it.
- An `unknown` result (for example, the system gives no certificate) never closes the values.
- With the binding on and an empty list for the platform, a debug build stops with an error.
- With Play App Signing, Google signs the app again with its own key. Put the **app signing key** of
  Play Console (Setup → App integrity) in the list. If you also install builds that you sign
  yourself, add your upload key too.
- To see the signer that a build has, install it from the Play internal test track or TestFlight and
  read `status.appSigners`, or call `RuntimeGuard.instance.appSigners()`.
- Start with `report`. When your reports show no problem, change to `enforce`.

If a key is lost or changes:

| Event | Effect on the binding |
|---|---|
| You lose the upload key (Play App Signing on) | None. Google gives you a new upload key. Phones keep the Google key, and the binding checks that key. Add the new upload key only for builds that you sign yourself. |
| Google Play key upgrade (key rotation) | None, if you add the new hash in an update before the upgrade. Keep the old hash too. |
| You lose the app signing key (Play App Signing off) | Android refuses all updates of the app, so you must publish a new app with a new list. The binding adds no new problem. |
| The iOS certificate expires or you renew it | None. The binding checks the Team ID, and the Team ID does not change. |
| The app moves to an other Apple account | Add the new Team ID in an update before the transfer. |

Limit of the binding: a person who also hooks the signature check can get past it. The binding stops a
copy of the app that someone changed and signed again. It does not stop a skilled attacker on a
rooted phone.

**Tool check (optional)**

With `toolCheck`, the values open only when `hooks` and `debug` find no strong sign at that moment:
no debugger, and no hook tool such as Frida or LSPosed. It stops a person who runs your real,
unchanged app with such a tool attached from the start. It has the same modes as the binding:

```dart
final secrets = await RuntimeGuardSecrets.load(
  toolCheck: SecretsCheck.report, // first release; then SecretsCheck.enforce
);
if (secrets.status.tools == CheckState.detected) {
  // Send secrets.status.toolReasons to your server.
}
```

| Mode | When `hooks` or `debug` finds a sign |
|---|---|
| `off` (default) | No check. |
| `report` | The values open. `status.tools` is `detected` and `status.toolReasons` shows why. |
| `enforce` | A strong sign keeps the values closed. A weak sign does not. |

- It runs only in a release build: a debug build always has a debugger.
- An `unknown` result never closes the values.
- To accept a sign that you trust, make it weak: `reasonStrengths: {'unnamed_executable_memory': ReasonStrength.weak}`.
- Start with `report` and read the reasons from real users before you change to `enforce`. A wrong
  sign on an honest phone closes the values for that user.

Tested on a release build (Android 12 emulator): the values open in the clean app, and stay closed in a
changed copy with Frida Gadget (`frida_memory_marker`, `frida_thread`).

Limit of the tool check: it checks once, when `load` runs. A tool that attaches after the values open
is not stopped, so a skilled attacker can still read them. For the rest of the app session, use
`RuntimeGuard.start` with `hooks` and `debug`.

### Other calls

| Call | Use |
|---|---|
| `scan()` | Runs the selected checks now, for example before a payment. |
| `setTrustedTime(serverTime)` | Gives the time check a trusted time from your server. |
| `resetDeviceBinding()` | Accepts this device after `deviceBinding` or `appReinstalled` reported a threat and your app verified the user again. |
| `installSource()` | Tells how the app came to the device: a store, a test channel, a package file or a developer tool. See [Install source](#install-source). |
| `deviceId()` | Gives one identifier for this app on this device, which stays when the app is removed and installed again. See [Device id](#device-id). |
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
| `appIntegrity` | yes | yes | Needs the expected values in the configuration. A value that is not a SHA-256 hash gives `unknown`. iOS compares the bundle identifier and the Team ID. |
| `unofficialStore` | yes | yes | An install with `adb` reports `detected`. Since Android 11, a written installer name with no real installer (`adb install -i com.android.vending`) reports `detected` with the strong reason `installer_of_record_only`. An app installed before the phone updated to Android 11 and never installed again also gets it: install it again from the store, or make the reason weak with `reasonStrengths`. iOS: a build with a provisioning profile reports `detected` on each version; the answer of the system about the distributor needs iOS 17.4. On a Mac the check reads the profile and the store receipt, see Limits. |
| `obfuscationIssues` | yes | Dart only | Detects a build without code shrinking or without `--obfuscate`. |
| `deviceBinding` | yes | yes | The app data moved to a different device. On iOS a change to a new phone also reports it: verify the user again, then call `resetDeviceBinding()`. |
| `secureHardwareNotAvailable` | yes | yes | `notSupported` on the iOS simulator. |
| `systemVPN` | yes | heuristic | iOS has no interface that reports a VPN. Use `report` on iOS. |
| `proxy` | yes | yes | Not in freeRASP. Android also reports a certificate authority that the user added, as the weak reason `user_certificate`. |
| `unsecureWifi` | Android 12+ | iOS 15+ | iOS needs the "Access Wi-Fi Information" capability and one more condition, for example precise location. |
| `devMode` | yes | partly | iOS finds only the developer disk image that a computer mounts on the device (`developer_image_mounted`). The Developer Mode setting has no public value. `notSupported` on the iOS simulator and on a Mac. |
| `adbEnabled` | yes | no | USB and wireless debugging. |
| `screenshot` | Android 14+ | yes | Live event. |
| `screenRecording` | Android 15+ | yes | Live event. iOS also reports mirroring. |
| `ongoingCall` | yes | yes | Live event. No permission is necessary. Android: only while the app is on the screen; when the app comes back, it reads the call state again. iOS: phone calls, and calls of other apps that use the system call screen (reason `call_active`). |
| `timeSpoofing` | yes | yes | Needs `setTrustedTime`; without it the result is `unknown`. "Automatic time off" is a reason only, never a threat alone. |
| `locationSpoofing` | yes | yes | A mock or simulated location, or a selected mock location app. Scan and live event on Android (the live listener works only while the app is on the screen), scan on iOS. See "Location spoofing" below. |
| `automation` | yes | yes | |
| `riskyAccessibilityService` | yes | no | Not in freeRASP. |
| `bootloader` | yes | no | Reads the boot state from the system values and from a hardware key attestation: unlocked bootloader or a system that is not the maker's. A local signal only: a server check is the proof. |
| `passcode` | yes | yes | The device has no screen lock. |
| `multiInstance` | yes | no | The app runs in an app-cloning host, in a clone profile or in the private space (the last two from Android 13). A cloning host is found by 4 signals: the data folder, the app file, app code that the process loaded from the data area of an app, and a process user id that belongs to a different app. A work profile and a secondary user are normal. |
| `malware` | yes | no | Other installed apps that your configuration names as unsafe: by package name, by signing certificate, or by a set of permissions. Needs a manifest entry, see Platform setup. Each reason ends with the package name. |
| `appReinstalled` | no | yes | The vendor identifier of the device changed since the last run: the app was removed and installed again. After you verify the user again, call `resetDeviceBinding()`. |

## Install source

`installSource()` tells the app how it came to the device. It is information for the app, not a
check: it has no state and no action, and the guard does not need to be started. An example of its
use: show a "send the log" control only in a test build.

```dart
final source = await RuntimeGuard.instance.installSource();
final isTestBuild = source.kind == InstallSourceKind.testFlight ||
    source.kind == InstallSourceKind.development;
```

| Kind | Platform | Meaning |
|---|---|---|
| `appStore` | iOS | The App Store. |
| `testFlight` | iOS | TestFlight. App Review can give the same answer, see the limits. |
| `marketplace` | iOS | An alternative marketplace. `installer` is its identifier. |
| `web` | iOS | The web site of the developer (iOS 17.5 and later). |
| `adHoc` | iOS | A build for a list of registered devices. |
| `enterprise` | iOS | An in-house build of an enterprise account. |
| `googlePlay` | Android | Google Play. |
| `otherStore` | Android | A store app that is not Google Play. `installer` is its package name. |
| `packageFile` | Android | The user opened a package file. |
| `otherInstaller` | Android | An app that is not a known store did the install, for example a tester app. `installer` is its package name. |
| `development` | both | `adb` (Android 11 and later), an Xcode development build, or a simulator. |
| `unknown` | both | The platform gives no answer. |

`signals` explains the kind. Send the signals to your server or your log.

| Signal | Platform | Meaning |
|---|---|---|
| `installer_of_record:<package>` | Android | The installer of record has this name, and a different package did the install. A tool wrote the name. |
| `installer_of_record_only` | Android | The system does not confirm the installer name. Before Android 11 that is each result. Since Android 11 it means that no package did the install: a tool wrote the name (`adb install -i`), or the install is from before an update of the system to Android 11. |
| `no_installer` | Android | The system has no installer name: an install with `adb`, or an app that came with the system. |
| `package_source:<value>` | Android 13+ | What the installer declared: `store`, `local_file`, `downloaded_file`, `other` or `unspecified`. |
| `update_owner:<package>` | Android 14+ | The only app that can update this app with no question to the user. |
| `provisioning_profile` | iOS | The app has a provisioning profile. Its content gives `development`, `adHoc` or `enterprise`. |
| `receipt_name` | iOS | The kind comes from the name of the store receipt path, not from the answer of the system. |
| `receipt_file_missing` | iOS | The receipt path has no file. That is usual for a new install from TestFlight. |
| `no_store_receipt` | iOS | The system gives no receipt path. |
| `distributor_error`, `no_answer` | iOS | The system gave no answer about the distributor, so the receipt name was used. |
| `other_distribution`, `new_distribution` | iOS | The system named a source that is not in the list of kinds. |
| `ios_app_on_mac` | iOS | The iPhone or iPad app runs on a Mac. `InstallSource.isIosAppOnMac` reads this signal. |
| `simulator` | iOS | The app runs on a simulator. |

How it reads:

- **Android 11 and later:** the package that did the install. No tool can change this value later.
  An install with `adb` has no such package (Android 12) or the package of the `adb` shell
  (Android 17), and gives `development`.
- **A store name that a tool wrote** (`adb install -i <store name>`): on Android 17 the result is
  `development` with `installer_of_record:<store name>`. On Android 11 to 16 the kind is `unknown`, with
  the signal `installer_of_record_only`, because a written name is no proof of a store.
- **Android 13 and later:** also the package source that the installer declared.
- **iOS 17.4 and later, on an iPhone or iPad:** the answer of the system about the distributor.
- **Before iOS 17.4, and on a Mac:** the name of the store receipt path. The system selects the
  path for the test environment or for the store environment.
- **iOS, each version:** a provisioning profile comes first. Only a development, an ad hoc or an
  enterprise build has one.

Limits:

- **No test track and no tester group.** The system does not tell an app the Google Play track
  (internal, closed or open testing, production), and it does not tell internal from external
  TestFlight testers. Each Google Play track gives `googlePlay`.
- **App Review** runs a store build in the test environment. So the receipt name can give
  `testFlight` for the reviewer. The answer of the system on iOS 17.4 and later during App Review is
  not known. Do not put a function behind `testFlight` that a reviewer must not see.
- **Android keeps the last install.** An update from a different source changes the answer.
- **Before Android 11** a tool can write each installer name with no sign of it, and an install
  with `adb` gives `unknown` with `no_installer`.
- **The package source** is a statement of the installer. The system does not verify it.
- **The store names** of `otherStore` (the stores of Samsung, Huawei, Honor, Xiaomi, Oppo, Vivo and
  Amazon) are from public use, not from documents of these companies. A store that is not in the
  list gives `otherStore` only when it declares the package source `store`, else `otherInstaller`.
- **A copy that a tool signed again** has a development profile and gives `development`.
- **The receipt path** is a property that Apple marks as deprecated since iOS 18. The package uses
  it only where the system has no other answer with no sign-in window and no network request.
- This call is not a security check. For a decision about security use `unofficialStore`, and a
  server check for proof.

Tested on 2026-12-07: an install with `adb`, with and without a written store name, on an Android 12
emulator and on a real phone with Android 17; the iOS 27 simulator. The rules for each kind have
unit tests. Not tested on a device: an install from a store, from a package file or from a tester
app, each iOS kind on a real iPhone, and an iPhone app on a Mac.

## Device id

`deviceId()` gives one identifier for this app on this device. The identifier stays the same when
the user removes the app and installs it again. It is information for the app, not a check: it has
no state and no action, and the guard does not need to be started. An example of its use: your
server records the device of a user at sign-in.

```dart
final id = await RuntimeGuard.instance.deviceId();
if (id.value != null) {
  // Send id.value to your server with the sign-in request.
}
```

The call needs no permission and shows no prompt. The package sends nothing: your app decides if
the value leaves the device. An app that does not use the call reads nothing and stores nothing.

| Platform | `kind` | Source of the value | Stays the same after | New value after |
|---|---|---|---|---|
| Android | `androidId` | The identifier that the system gives to the app (`Settings.Secure.ANDROID_ID`). Since Android 8 it is different for each signing key, each user of the device and each device. | The app is removed and installed again with the same signing key. A clear of the app data. | A factory reset. A new signing key. |
| iOS | `keychain` | A random value that the package makes on the first call. It is in a Keychain item that stays on this device and does not sync. | The app is removed and installed again (see the limits). A restore of a backup to the same device. | The user erases the device. A restore of a backup to a different device. |

`kind` is `unknown` when there is no identifier. `value` is then null, and `signals` gives the reason.

| Signal | Meaning |
|---|---|
| `new_identifier` | iOS: this call made the identifier. It is the first call on this device, or the stored value was lost. `isNew` is true. |
| `existing_id_stored` | iOS: the package stored the identifier that the app gave. |
| `existing_id_differs` | The app gave an identifier that is not the identifier of the answer. |
| `existing_id_rejected` | iOS: the identifier of the app was empty or longer than 128 characters. It was not used. |
| `keychain_unavailable` | iOS: the device cannot read the item now, for example before the first unlock after a restart. `canRetry` is true: call again later. |
| `identifier_not_stored` | iOS: the Keychain refused the new item. No identifier is returned, because it would change on the next start. |
| `android_id_unavailable` | Android: the system gave no value. |
| `shared_by_all_apps` | Android 7: all apps of one user get the same value. |
| `ios_app_on_mac` | An iPhone or iPad app that runs on a Mac. |
| `platform_error`, `error:<name>` | The platform side failed. |

### An app that already has an identifier

Give the identifier that your app uses today as `existingId`:

```dart
final id = await RuntimeGuard.instance.deviceId(existingId: identifierFromYourOldCode);
```

- **iOS:** when the package has no identifier yet, it stores your value in place of a random one
  (`existing_id_stored`). From then on the package returns it, so your users keep their identifier.
  When the package already has an identifier, that one wins. A different value from the app then
  gives `existing_id_differs`.
- **Android:** the answer is always the identifier of the system. An app that already uses
  `ANDROID_ID` gets the same value. An app that used a different identifier cannot keep it: no
  value that an app stores stays after an uninstall. `existing_id_differs` shows this case.

### Limits

- **The identifier is a claim, not a proof.** A changed app or a script can send any value. On the
  server, use it together with a device and app proof (Play Integrity, App Attest).
- **iOS, after the app is removed:** the Keychain item stays today, but the system does not promise
  it. Apple calls it an implementation detail. When the item is lost, the next call makes a new
  identifier with `new_identifier`.
- **iOS, a changed system:** a jailbroken device can read and change the item.
- **Android:** a second user of the device, a work profile and an app that runs inside another app
  get a different value. A device with root access can change the value.
- The call identifies an install on a device. It does not identify a person, and it does not
  survive an erase of the device.

### Privacy and store rules: the duty of the app

The package only gives the value. An app that sends it to a server must do these things:

- Tell the users in the privacy text, and declare a device identifier in the privacy forms of both
  stores.
- Never link the value to an advertising identifier.
- **Google Play:** read the User Data policy before you use the call on Android. It prohibits a link
  between a persistent device identifier and personal data, with IMEI, IMSI and SIM serial number as
  its examples. It does not name `ANDROID_ID`. Google's guidance for identifiers prefers a value that
  is new after a reinstall, and Play Integrity for protection against abuse. The app owner decides if
  the use fits the policy.
- **Apple:** an app must not derive data from a device to identify it. The value here is random and
  is not derived from the device.

### Tested state

State on 2026-12-09, example app:

| Device | Result |
|---|---|
| Android 12 emulator | The same value on the first install, on a second start, after the app was removed and installed again, and after a clear of the app data. |
| Android 17 emulator | The same value after the app was removed and installed again. A different value from the Android 12 emulator. |
| iOS 27 simulator | The first call gives `new_identifier`. The same value after the app was removed and installed again. A different `existingId` gives `existing_id_differs`. |

Not tested: a real phone of each platform, a factory reset, a restore of a backup to a different
device, the Keychain before the first unlock, an iPhone app on a Mac, a second user or a work
profile. The step that stores `existingId` on iOS has unit tests only.

## Status

State on 2026-12-07. Read this before you rely on a check.

| Word | Meaning |
|---|---|
| **proven** | The threat was produced on a device and the check reported it. |
| **built** | The code exists and runs clean on the test devices. The threat was not produced yet, so the check is not tested against it. |
| **no** | The package has no such check on this platform. |

Test devices: Android emulators (Android 12, 14 and 17), a real phone with Android 17, a desktop app
player with root on (Android 13), and the iOS 27 simulator. Not available: a real iPhone, a jailbroken
device, a phone with an unlocked bootloader, a device with Magisk, KernelSU or LSPosed.

| Threat | Android | iOS | Tested, and what is open |
|---|---|---|---|
| `privilegedAccess` | proven | built | Android: the `su` program was found on the app player with root on; the real phone is clean. Magisk 31.1 (root lab: an Android 14 emulator with Magisk installed by rootAVD) gives `su_binary`, `magisk_binary`, `root_mount`, `module_mount` and the manager app. The mount signs give no false sign on the Android 12 and 17 emulators; `system_services_replaced` was not produced in the lab. With the app on the Magisk DenyList (in the hide mode of Magisk or of Zygisk Next 1.5.3), only the manager app stays. When the user also removes the manager app, the result is clean (see "Limits"). Shamiko 1.2.5 does not start with Magisk 31.1 or with Zygisk Next 1.5.3 ("unsupported environment"). KernelSU 3.3.2 (kernel module for the emulator kernel, loaded at boot) and APatch 11307 (patched emulator kernel) give only the manager app (`package:`): both show `su` only to apps that they allow, and with no module they make no mount. With Zygisk Next and Vector as modules, APatch also gives `module_mount` (its mounts have no own device name). The KernelSU device name (`root_mount`) has unit tests only: on the emulator the user part of KernelSU could not reach its kernel module, so no KernelSU module was mounted. KernelSU 1.0.5 gave the same result, and on the Android 17 emulator (16 KB pages) a KernelSU ramdisk does not start. A real phone with KernelSU is needed. iOS: no jailbroken device. |
| `hooks` | proven | built | Android: found with Frida 17.10.1 on a desktop app player with root (Android 13). Attached to the running app and when Frida starts the app, the check reports `frida_memory_marker`, `frida_thread` and `frida_library`; after Frida detaches, the first and the last stay, because its library stays in the process. `frida_pipe` did not fire in these runs. In a release build, Android does not let the app open its own memory file, so the package reads its memory through a small native library (`process_vm_readv`). Release build in the root lab (Android 14, Frida 17.10.1): when Frida starts the app and when it attaches, the check reports `frida_memory_marker`, `frida_thread` and `frida_library`; after Frida detaches, these signs go away. Florida 17.9.1, a fork of Frida that gives its threads random names and its library no name, gives only `frida_memory_marker`, when it starts the app and when it attaches. A clean release build gives `clean` on the Android 12 emulator and on a real phone (Android 17, arm64), where the native library loads. Without the native library (for example a CPU type with no build), the package skips the memory sign and does not report `unknown`. With the Frida server on and not attached, and on all other devices, the result is clean. Frida Gadget 17.10.1 and the Florida gadget 17.9.1 as a library inside a changed copy of the release app (renamed, loaded at start, script mode; Android 12 emulator): the check reports `frida_memory_marker` and `frida_thread`. The memory scan also reads the read-only memory of the files in the folder of the app, where the gadget is, so a gadget that renames its threads is still found. The memory map shows only the app file, not the library name, so `frida_library` does not fire. The signing check of `appIntegrity` also finds the changed copy when the attacker does not have the signing key of the app. iOS: not tested with Frida. In the root lab (Magisk 31.1, Android 14 emulator), Vector 2.2 (a current fork of LSPosed) gives `runtime_compiler_replaced`; with a module set for the app it also gives `unnamed_executable_memory`, and under Zygisk Next 1.5.3 also `hook_framework_library`. When root is hidden from the app (Zygisk Next unmount mode, manager app removed) and the module stays on, `unnamed_executable_memory` still fires. `xposed_bridge_class` did not fire, because Vector gives its classes other names. Executable memory from a memory file with an empty name (`unnamed_executable_memory`, where the hook engine of LSPosed and its forks keeps its code) is proven with a test that makes such memory on Android 12, on Android 17 and on a real phone, and with Vector 2.2 in the root lab. No sign for Zygisk. |
| `debug` | proven | built | Android: a debuggable build is found, a release build is clean. An attached native debugger is not tested. |
| `simulator` | proven | proven | Android: found on 3 emulator versions and on the app player, which shows the build values of a real phone. The signs of LDPlayer, Nox, MuMu and Genymotion are from public sources and are not tested on those players. MEmu has no sign. iOS: found on the simulator. Also built from public documents and not tested: the system feature of Google Play Games on a computer, and system properties of a cloud phone service and of the container system that such services use. |
| `appIntegrity` | proven | built | Android: with the real certificate of the test build the result is `clean`, and with a different certificate both reads report it (Android 12 and 17 emulators). The secrets binding uses the same check: in a release build on the app player (Android 13), `enforce` with the real certificate opens the values, and with a wrong certificate gives no value; `report` opens them and shows `detected`. Not tested with an app that a tool signed again, or with a tool that gives a false certificate. iOS: never run with a real Team ID. |
| `unofficialStore` | proven | built | Android: an install with `adb` is found (Android 12 and 17). A store name that a tool wrote with `adb install -i` is found on Android 17, and since 0.3.0 also on Android 11 to 16 (app player, Android 13: `installer_of_record_only`). An install from a store is not tested. iOS: the distributor answer (17.4 and later) and the provisioning profile sign are not tested on a device. The result on a Mac is tested with unit tests only. |
| `obfuscationIssues` | proven | proven | Found in a debug build. Android: clean in an obfuscated release build. iOS: a release build is not tested. |
| `deviceBinding` | proven | proven | Moved app data is found and accepted again after the reset call. iOS: on the simulator only. |
| `secureHardwareNotAvailable` | proven | built | Android: found on emulators, clean on the real phone. iOS: needs a real iPhone. |
| `systemVPN` | built | built | No VPN test. iOS is a heuristic. |
| `proxy` | proven | built | Android: a system proxy is found and cleared. A certificate authority in the user store is found (`user_certificate`) and cleared after its removal (app player with root, Android 13, 2026-12-12). |
| `unsecureWifi` | proven | built | Android: an open network is found. A network with weak security is not tested. |
| `devMode` | proven | built | Android: found on the real phone. The app player hides the setting. On Android 17 and later a setting that reads as off gives `unknown`, see Limits. iOS: not tested on a real iPhone, so it is not known if the system lets an app see the image. `notSupported` on the simulator and on a Mac. |
| `adbEnabled` | proven | no | USB and wireless debugging found on the real phone. The app player hides the setting. On Android 17 and later a setting that reads as off gives `unknown`, see Limits. |
| `screenshot` | proven | built | Android 14 and later. |
| `screenRecording` | built | built | Not confirmed on a device. |
| `ongoingCall` | proven | built | Real calls on the real phone: found when the app opens during the call, cleared after the call ends, and nothing is reported while the app is in the background. An incoming call on an emulator is found and cleared. An internet call (for example in a chat app) is not tested. iOS: not tested on a real iPhone. |
| `timeSpoofing` | proven | built | Android: a clock change is found and cleared. |
| `locationSpoofing` | proven | proven | Android: found with a real fake GPS app on the real phone (mock mark, selected mock app, replaced satellite provider) and on the emulator; a real satellite fix is clean. iOS: a simulated location is found on the simulator; a tool on a real iPhone is not tested. The accessory mark is tested on the mark object only: no test device can make an accessory location. The hook self-test of the location classes is proven by a test on iOS only. An app-cloning host is found by its location service, also when the host gives the real position: with Dual Space 6.0.8 from Google Play the check reports `location_service_replaced`, and with the open-source host NewBlackbox 2.0 it reports `location_service_replaced` and `passive_provider_missing` (both on a desktop app player, Android 13). In the root lab (Android 14 emulator, Magisk 31.1), the Xposed module GpsSetter 1.2.10 on Vector 2.2 gives `location_class_hooked`, also when root is hidden from the app. These signs and `location_creation_time_invalid` give no false sign on the real phone and on the Android 12 and 17 emulators, with a real fix. `location_creation_time_invalid` is built from the source code of the hosts and was not produced in a test. On a desktop app player (BlueStacks Air) the self-test reports `location_class_hooked`: its system hides the mock mark from the old method. See "Limits" for the methods that leave no sign. |
| `automation` | built | built | No Appium run. |
| `riskyAccessibilityService` | built | no | No test service. |
| `bootloader` | built | no | Clean on the real phone with a locked bootloader. An unlocked device is not tested. The app player reports a locked state. |
| `passcode` | proven | built | Android: a device with no screen lock is found. |
| `multiInstance` | proven | no | Found with 2 real cloning hosts on a desktop app player (Android 13). Dual Space 6.0.8 from Google Play (closed source): `data_folder_outside_app`, `host_screen_starter` with a class of the VirtualApp family, and `host_environment_variable`. NewBlackbox 2.0 (open source): `data_folder_outside_app` and `host_screen_starter` with the class of the host. Clean on the real phone and with a normal install on the same app player. Parallel Space did not start on the app player. Other hosts of the stores and the clone profile are not tested. |
| `malware` | proven | no | An app from the blocklist is found. The permission rule and the signer rule have unit tests only. |
| `appReinstalled` | no | built | A changed identifier is not tested. |

Also built and not tested on a device: the 3 window protections for Android (`setScreenCaptureBlocked`,
`setOverlayWindowsBlocked`, `setScreenControlBlocked`). The actions `blockScreen` and `close` work
on devices. Also not tested on a device: Android 7 to 11 (the lowest test device has Android 12), the
registration of the location listener after a late location permission, and a `start()` that runs
while the app is in the background.

Found in the tests: a desktop app player gives the app its own position with no mock mark. On
BlueStacks Air the position itself has no sign, but the system of the player is changed: for a
location with the mock mark, the old method `isFromMockProvider()` answers "no". The self-test of
the location class finds this (`location_class_hooked`). Other players are not tested, so an app
that must trust the position must use `simulator` and `privilegedAccess` together with
`locationSpoofing`.

Not built:

- A read of the internal start address of the location methods. It finds a current hook framework
  (LSPosed and its forks) that replaces a method, also when the self-test of the location class
  does not see a changed value. It needs no native code on most Android versions, because the
  place of the value can be found at run time. But it reads the memory of the process through
  interfaces that are not public, and a read of a wrong address stops the app. It needs tests on a
  rooted device before it is safe to use.
- A sign of Zygisk. The one method that does not depend on names compares the list of the system
  loader with the memory map. It needs native code, and no test shows that it finds the current
  Zygisk versions.
- A sign of a false location that a tool makes inside the system process (a module that hooks the
  system server, or a changed system services file with hidden mounts). The app process has no
  trace of it.
- A file hash rule for `malware`. The signing certificate rule is built.
- Signs of MEmu: no public source gave a sign that passed verification.
- Signs of a virtual Android system that runs inside an app on the phone, of most cloud phone
  services, of the current versions of the desktop app players, and of an app that a tool builds
  again with a new name: research found no sign that passed verification.
- A read of the memory map from native code with direct system calls. A cloning host can give
  false answers to the file reads of managed code; the native read is harder to change.
- The CPU type as an emulator signal: a real Chromebook and old phones with an x86 chip give the same
  values as an app player.
- A test of the location control of each app player: no source says if such a position has the mock
  mark. BlueStacks Air gives none (own test).
- The Developer Mode setting on iOS and a block of screenshots or recordings on iOS: the system has no
  public interface for them. `devMode` on iOS reads only if the developer disk image is mounted.
- A cross-check of the location with satellite data: tools with root send false satellite data too.

Not part of a package inside the app: a server check of the device (Play Integrity, App Attest).
Only that gives proof against a changed app or a changed system. With Play Integrity the server
must accept only the value "recognized by Play" for the app, must check that the answer belongs to
its own request and is new, and must expect other values for an honest user with a build from
another store. A server that reads a key
attestation itself must check the certificate chain up to a Google root, the list of revoked keys,
its own challenge value, and the app name and signing certificate inside the attestation. A check
of the attestation inside the app can be changed on a rooted device. A leaked key passes until it
is revoked.

## Location spoofing

The check has these signals. Each one is a reason of the result.

| Reason | Platform | Meaning |
|---|---|---|
| `mock_location` | Android | A location of the last 5 minutes has the mock mark. The system sets the mark itself, so a fake GPS app cannot remove it. |
| `mock_app_selected:<package>` | Android | The device permits this app to give mock locations (Developer options, "Select mock location app"). It needs no location permission. |
| `satellite_provider_replaced` | Android | A test provider has taken the place of the satellite provider of the system and does not declare that it needs satellites. It needs no location and no location permission, so it is found before the first false location arrives. A test provider that copies the real values is not found by this signal. |
| `location_class_hooked` | Android, iOS | A hook inside the app has replaced code of the location classes, or the device has a changed system that does the same (found on a desktop app player, see "Status"). The check makes a location with known values and reads them back; on iOS it also checks that the code of the location methods is in a system library. It makes one test location with a provider name of its own and one with the name of the satellite provider, and it reads the position, altitude, accuracy, speed, bearing, the old mock extra and both methods that give the mock mark. Tools that change positions inside the app fail this test: the source code of 5 current tools (HideMockLocation, UnMockGPS, LocationSpoofer, GpsSetter, XposedFakeLocation) shows that each one changes a value that the test reads, while the tool is active inside the app. Tested with GpsSetter 1.2.10 (found); the other 4 tools are not tested. A tool that hides the mock mark fails it on Android 12 and later; on Android 7 to 11 the app cannot set the mark on its test location, so there only the old mock extra is tested. On iOS the value of the simulation mark cannot be tested, only the place of its code. It needs no location and no permission. |
| `location_method_native` | Android | The system reports a method of the location class as native code. The system has these methods in managed code, and some old hook frameworks set this mark on a method that they replace. A current hook framework does not set it. From one source, not tested with a tool. It needs no location and no permission. |
| `location_service_replaced` | Android | The object through which the app talks to the location service is not the object of the system. An app-cloning host with a location function puts its own object there, so that it can answer in the place of the system. The common open-source families (VirtualApp, BlackBox and its forks) do it. It needs no location and no permission. Proven with Dual Space 6.0.8 from Google Play and with NewBlackbox 2.0. |
| `passive_provider_missing` | Android | The provider list of the location service has no passive provider. The system has it on each device. The BlackBox family answers with a fixed list that does not have it. It needs no location and no permission. Proven with NewBlackbox 2.0. |
| `location_creation_time_invalid` | Android | A location has a creation time (counted from the device start) inside the first second. The system gives each location a real creation time. The BlackBox family leaves the value at 0, and VirtualApp uses one fixed small value; their locations have no mock mark. It needs a location permission. Not tested with a host. |
| `simulated_location` | iOS 15+ | The system marks the location as software simulation. Computer tools that change the iPhone location use this service. |
| `accessory_location` | iOS 15+, only with `IosGuardConfig(accessoryLocationIsThreat: true)` | The system marks the location as given by an external accessory. CarPlay and a satellite receiver that connects to the iPhone set this mark, so most such locations are honest. A tool that sends false positions as an accessory gets this mark and not the simulation mark. Off by default: decide in the app what it means for your users, for example record it and do not block. |
| `simulated_values` | iOS | The location has the fixed values of a simulated location: accuracy of exactly 5 meters, no altitude, no speed, no course. |

How to use it:

- Give the app its location permission first, then call `start()`. The package never asks for a
  permission. Without one, the mock mark cannot be read and the result is `unknown`.
- Call `scan()` at the moment that the location counts, for example before a check-in. On Android
  the package also listens to each new location and reports a change at once.
- A false location with no mock mark needs a changed environment: a rooted device with a changed
  system, or an app-cloning host that gives its own locations to the app. The location check
  cannot see these two. Select these checks together with `locationSpoofing`: `privilegedAccess`,
  `bootloader`, `hooks`, `multiInstance`, `simulator`, `appIntegrity` and `devMode`.
- Satellite data (number of satellites, raw measurements) is not used: current root tools send
  false satellite data too, so it gives no proof.
- Send the location to your server and check it there too: a jump that no real travel can make, and
  a position that does not agree with the network address. An attestation from your server (Play
  Integrity, App Attest) shows a changed app or device.
- To let the check see a mock location app that is not in the built-in list, add the launcher
  `<queries>` entry of "Platform setup" to your app.

## Limits

Read these before you set a check to `blockScreen` or `close`.

- **A source that cannot be read gives `unknown`.** List a threat in `unknownIsThreat` only when you
  accept that some devices can be blocked for it.
- **Each check of a scan has a time limit** (`scanTimeout`, 15 seconds by default). A check that is not
  ready after it reports `unknown` with the reason `scan_timeout`. The other checks keep their results.
- **`unofficialStore`** on iOS: a development, ad hoc or enterprise build has a provisioning
  profile and reports `detected` (`provisioning_profile`), the same as a copy that a tool signed
  again. An install from the store or from TestFlight has no profile. A tool can delete the profile
  and some install tools need none, so a missing profile on a system before iOS 17.4 gives
  `unknown`, not `clean`. Apple gives an app no supported way to check its own signer: App Attest
  on a server is the proof. A clean answer of the system has the reason `app_store` or `testflight`.
- **An iPhone or iPad app on a Mac** (Apple silicon, "Designed for iPad"): `unofficialStore` does not
  ask the system about the distributor there, because that call stops the app. It reports
  `ios_app_on_mac` and one more reason: `provisioning_profile` (`detected`), `testflight` or
  `app_store` from the file name of the store receipt (`clean`), or `no_store_receipt` (`unknown`).
  `privilegedAccess` and `devMode` report `notSupported` with `ios_app_on_mac`, and `hooks` checks
  only the library names. The package does not treat a Mac as a threat: read `ios_app_on_mac` from
  `unofficialStore` when the app must know that it runs on a Mac. Not tested with an install from
  the store on a Mac.
- **`privilegedAccess`** on iOS: a rootless jailbreak does not use the old paths and does not let
  the app write outside its folder. One of them keeps its files in a folder with a random name. For
  such a device the loaded libraries (`hooks`) are the sign that stays.
- **`unofficialStore`:** an app-cloning host can give a false answer. In the test with Dual Space
  the result was `clean` inside the host, for an app that `adb` installed. Use `multiInstance`
  together with this check.
- **`unofficialStore`:** the check reads the app that started the install. A copy from a device
  transfer tool or a preinstalled copy reports `detected` until the store updates the app. Add such
  installers to `allowedInstallers`.
- **`deviceBinding`:** a device that loses its hardware keys also reports `device_key_missing`.
  The check cannot tell that from moved app data.
- **`deviceBinding`** on iOS: the system does not promise what happens to Keychain items when the
  app is deleted, and a restore to the same device can lose them. Both cases report
  `device_key_missing`.
- **`systemVPN`** on iOS is a heuristic. Some VPNs leave no signal, and some system services that are
  not a VPN can give one. Do not block on it.
- **`appIntegrity`** on Android reads the certificate from the record of the installed app and from
  the app file. `app_file_certificate` alone means that the two reads do not agree: a tool that
  signs the app again and gives the old certificate for the first read is the known cause. A system
  that gives no certificate for a read reports `unknown` (`app_file_certificate_unreadable`,
  `signing_certificate_unreadable`): the read of the app file is proven on Android 12 and 17 only.
  The first read of the app file verifies the full file one time for each start of the app. A tool
  that changes both reads is not found. Give all certificates of the app in the configuration: the
  one of each store, and with a key change the old one or the new one (one match in the history of
  the app is enough).
- **`appIntegrity`** on iOS reads the App ID prefix. It is the Team ID for all apps but some old ones,
  which have their own prefix: for such an app, put that prefix in `teamIds`. A simulator build with
  no signature gives `unknown` when `teamIds` is set.
- **`appReinstalled`:** a development install can also change the identifier. The user gets a new
  identifier only when no other app of the same vendor stays on the device.
- **`hooks`** on Android: the default port, the thread names and the socket name of an
  instrumentation server are weak signs. Its changed builds give them other names, and a thread
  name such as `gmain` is also in apps that use the same base library. So the package uses the
  thread names that only the tool has, and no port check.
- **`hooks`** on Android: an agent that removes its known texts from memory is not found by the
  memory search. A device that does not let the app read its own memory reports `unknown`.
- **Not possible on iOS with a public interface:** the Developer Mode setting, and blocking of
  screenshots or recordings.
- **`devMode`** on iOS: a computer mounts the developer disk image before it can debug an app or
  simulate a location, and a restart of the device removes it. A developer or a tester has the image
  for an honest reason, so use `report`. A system that does not show the folders gives `unknown`
  (`developer_image_unreadable`) or `clean`: this is not tested on a real iPhone.
- **`proxy`:** some mobile carriers set a proxy for their network. That also reports `detected`.
- **`ongoingCall`:** a voice or video call inside your own app also reports `detected`.
- **`debug`:** another protection library that traces the app can report `tracer_pid`.
- **`screenRecording`** on Android reports recordings that use the system screen-capture service.
  A recording with `adb screenrecord` is not reported.
- **`hooks`** on iOS reports `detected` for a Release build that Xcode starts with its diagnostic
  libraries. A build from the App Store or TestFlight does not load them.
- **`bootloader`:** a rooted device can change the values that this check reads. Only a server check
  (key attestation or Play Integrity) proves a locked bootloader. A device that gives no boot state,
  for example an emulator, reports `unknown`.
- **`malware`:** the check sees only the apps that Android shows to your app. An app with no launcher
  icon is found only when it has an accessibility service and your manifest has the entry for it
  (see Platform setup). An app with a changed package name is found only by the signer rule or the
  permission rule. For a permission that the user gives in a special settings page (for example
  "draw over other apps"), Android can report "not granted" also when the app has it: the reason is
  then the weak `risky_permissions`. When the check sees no other app, the
  result is `unknown`, not `clean`. The package has no built-in list: an empty configuration gives
  `unknown`.
- **`locationSpoofing`:** a rooted device with a changed system, an app-cloning host or a desktop app
  player can give a false location with no mock mark. A hook inside the app is found only when it changes the location
  classes themselves. On iOS, a tool that adds false altitude and speed values, a tweak that changes
  only the location callbacks of the app and a hardware simulator are not found. A location from Xcode reports `detected`. An external satellite
  receiver that works as a mock provider on Android reports `detected`. After a mock location stops,
  the result stays `detected` for up to 5 minutes. On Android, when the system does not let the app
  read the mock location setting of an app and no other signal is found, the result is `unknown` with
  the reason `mock_app_setting_unreadable`: this read is proven on Android 12 to 17 and is not tested
  on Android 7 to 11. On iOS the age of a location is measured with the device clock, so a changed
  clock can make a location look old (`unknown`); use `timeSpoofing` with it. On iOS the package links CoreLocation: App Store
  Connect can send a warning email about a missing location purpose text to an app that has none.
- **`privilegedAccess`:** the manager app of a root tool is one of the signs. Magisk 31.1 and later
  has no hidden copy of its app with another name, but it lets the user remove the app and keep
  root. A manager that is built with another package name is not found by its name.
- **`privilegedAccess`:** root and jailbreak tools that hide from the app leave no signal. On
  Android, the signs from the mount table (`module_mount`, `system_services_replaced`, and
  `runtime_compiler_replaced` of `hooks`) find a default setup. A root tool that hides its mounts
  from apps removes them. Own test with Magisk 31.1 and Zygisk Next 1.5.3: in their hide modes
  only the manager app stays, and with the manager app removed no root sign stays. A hook module
  that stays on for the app is still found by `hooks`. For this case, use a server check of the
  device (Play Integrity).
- **`hooks`:** the sign `xposed_bridge_class` depends on a class name. A current fork of LSPosed
  can give its classes a new random name at each start of the device. The sign
  `unnamed_executable_memory` does not depend on a name, but it has 2 holes: on a Samsung device and
  below Android 10 the hook engine uses memory that normal code also uses, and a tool that changes
  what the app reads from its memory map hides the sign. A hook framework is in the app process only
  when one of its modules is set for this app.
- **`locationSpoofing`:** the tools that change a location can also work only inside the system
  process. Then the app process has no changed code and no sign; only the root signs can show the
  device state.
- **`devMode` and `adbEnabled`** on Android 17 and later: the system can give the value "off" to all
  apps for developer options, USB debugging and wireless debugging, whatever the real value is.
  The Android reference states this; the first system version that does it is not in an official
  page. So on these versions "off" gives `unknown` (`developer_options_unreadable`,
  `usb_debugging_unreadable`, `wireless_debugging_unreadable`) and only `detected` is an answer.
- **`multiInstance`:** the dual app features of phone makers and the clone profile of Android run
  the second copy of an app under another user of the same device. They report `detected`, and they
  are a normal function of the phone.
- **`multiInstance`:** `host_screen_starter` reports a class that is not from the system and not
  from the app in the place of the object that starts the screens. The cloning hosts of the common
  open-source families put their class there. A test tool that runs the app from its own package
  does the same. The reason has the class name, so a record shows what it was.
- **`locationSpoofing`:** the open-source app-cloning hosts make their false location inside the app
  process and do not set the mock mark. The 3 signs for them come from their source code. A paid
  host states that it no longer puts its own objects in the app, and no public source shows the
  locations of the closed-source hosts: these can pass with no sign. On Android 12 and later the
  BlackBox family changes only the last known location; a new location comes from the system (seen
  in the test with NewBlackbox 2.0 on Android 13: a new location read gave the position of the device).
- **`multiInstance`:** a cloning host that keeps the normal folder layout and hides its objects
  leaves no signal. Published tests show that a prepared host can give false answers to each
  check that an app makes in managed code. The
  system has no public way to separate a clone profile from the private space: both report
  `clone_or_private_profile`.
- **`close`** ends the process with no message for the user. Prefer `blockScreen`. To send the
  result to your server first, give `beforeClose`: store the result, then send it.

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
    <!-- One line for each app of blockedPackageNames. -->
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

All code in this package is written for it. The projects and documents below were studied for the
techniques. When one of them changes, compare it from the version in this table.

| Check | Reference | Version studied | Date |
|---|---|---|---|
| Feature list | [talsec/Free-RASP-Flutter](https://github.com/talsec/Free-RASP-Flutter) | 9.1.0 | 2026-12-02 |
| Root (Android) | [scottyab/rootbeer](https://github.com/scottyab/rootbeer) | 0.1.2 | 2026-12-02 |
| Root (Android), manager ids | [tiann/KernelSU](https://github.com/tiann/KernelSU), [KernelSU-Next](https://github.com/KernelSU-Next/KernelSU-Next), [SukiSU-Ultra](https://github.com/SukiSU-Ultra/SukiSU-Ultra), [bmax121/APatch](https://github.com/bmax121/APatch): manager build files | 2026-12 | 2026-12-02 |
| Root (Android), changes of the tools | [SukiSU-Ultra](https://github.com/SukiSU-Ultra/SukiSU-Ultra) releases (version 3.0.0 changes the manager name from `com.sukisu.ultra` to `com.sukisu.nova`; the old name is from a monthly review report and is not confirmed in the build file), [Magisk changelog](https://github.com/topjohnwu/Magisk/blob/master/docs/changes.md) (31.1 removes the hidden app copy) | 3.0.0, 31.1 | 2026-12-05 |
| Root (Android), mount signals | [topjohnwu/Magisk](https://github.com/topjohnwu/Magisk) documentation | 2026-12 | 2026-12-02 |
| Jailbreak, hooks, debugger (iOS) | [securing/IOSSecuritySuite](https://github.com/securing/IOSSecuritySuite) | 1.9.11 | 2026-12-02 |
| Jailbreak (iOS), schemes and loader libraries | [securing/IOSSecuritySuite](https://github.com/securing/IOSSecuritySuite) `JailbreakChecker.swift` (schemes `dopamine` and `palera1n`, libraries `systemhook.dylib` and `roothideinit.dylib`; `cydia` and `/cores` removed there because of false alarms), [RootHide/Developer](https://github.com/RootHide/Developer) (folder with a random name) | 2.3.0 | 2026-12-05 |
| Jailbreak and hooks (iOS), hider tweaks | [securing/IOSSecuritySuite](https://github.com/securing/IOSSecuritySuite) `JailbreakChecker.swift`: names only, no code (its license since 2.0 is not open). Classes `ShadowRuleset` (with `internalDictionary`), `FlyJB`, `ABypass`, `VnodeBypass`, `HideJB`, `Choicy`; libraries `libblackjack`, `abypass`, `flyjb`, `vnodebypass`, `hidejb`; RootHide link `.jbroot-<hex>`. Not tested on a device | 2.3.0 | 2026-12-10 |
| Install source call | Android reference for `InstallSourceInfo` and `PackageInstaller` (package source); Android Open Source Project: `PackageManagerShellCommand`, `InstallPackageHelper`; Apple documentation: `AppDistributor`, `appStoreReceiptURL`, "Testing in-app purchases with sandbox", Technote TN3125; [store_checker](https://pub.dev/packages/store_checker) for the receipt name method | Android 17, 2026-12; store_checker 1.8.0 | 2026-12-07 |
| Device id call | Android reference for `Settings.Secure.ANDROID_ID`; "Android 8.0 behavior changes"; Android guide "Best practices for unique identifiers"; Google Play User Data policy; Apple documentation: Keychain item accessibility values, `identifierForVendor`, "User privacy and data use"; Apple developer forum answers on Keychain items after an app is removed | Android 17, 2026-12 | 2026-12-09 |
| Install source (iOS), provisioning profile | Apple Developer Forums threads 711877 and 767609, Apple Technote TN3125; Apple documentation "Validating apps that connect to your server" (App Attest) | 2026-12 | 2026-12-05 |
| Jailbreak (iOS), rootless layout | [palera1n](https://github.com/palera1n/palera1n), [Dopamine](https://github.com/opa334/Dopamine) documentation | 2026-12 | 2026-12-02 |
| Debugger (iOS) | Apple Technical Q&A QA1361 | — | 2026-12-02 |
| Developer disk image (iOS) | [danielpaulus/go-ios](https://github.com/danielpaulus/go-ios) pull request 848 (mount path `/System/Developer` on iOS 17 and later), [doronz88/pymobiledevice3](https://github.com/doronz88/pymobiledevice3) guide (a restart removes the image). Not tested on a real iPhone | iOS 26.6, 2026-11 | 2026-12-03 |
| Hooks (Android) | [OWASP MASTG-KNOW-0030](https://mas.owasp.org/MASTG/), [darvincisec/DetectFrida](https://github.com/darvincisec/DetectFrida) | 2026-12, 2020 | 2026-12-02 |
| Root and hooks (Android), mount table | LSPosed daemon source (`dex2oat.cpp`: mount over the runtime compiler from the module folder), [JingMatrix/Vector](https://github.com/JingMatrix/Vector) issue 843 (detector apps report this mount on Android 16), [xdreizein666/smalipatcherex-cli](https://github.com/xdreizein666/smalipatcherex-cli) (module with a changed `services.jar`), SUSFS kernel patch source (how the mounts are hidden). Not tested with the tools | 2026-12 | 2026-12-05 |
| Location spoofing (Android), native mark | [OWASP MASTG-KNOW-0032](https://mas.owasp.org/MASTG/), [LSPosed/LSPlant](https://github.com/LSPosed/LSPlant) `art_method` source (a current framework does not set the mark). Not tested with a tool | 2026-12 | 2026-12-05 |
| Developer settings (Android 17) | Android reference for `Settings.Global.ADB_ENABLED` and `DEVELOPMENT_SETTINGS_ENABLED` ("will always return 0 for all third-party apps") | 2026-12 | 2026-12-05 |
| Server check of a key attestation | Android documentation "Verify hardware-backed key pairs with key attestation", [android/keyattestation](https://github.com/android/keyattestation) | 2026-12 | 2026-12-05 |
| Hooks (Android), memory texts | [frida/frida](https://github.com/frida/frida) release binary `frida-server` (texts read from the binary) | 17.10.1 | 2026-12-02 |
| Device identifier (iOS) | Apple documentation: `UIDevice.identifierForVendor` | 2026-12 | 2026-12-02 |
| Emulator (Android) | [OWASP MASTG-KNOW-0031](https://mas.owasp.org/MASTG/knowledge/android/MASVS-RESILIENCE/MASTG-KNOW-0031/), [framgia/android-emulator-detector](https://github.com/framgia/android-emulator-detector), [gingo/android-emulator-detector](https://github.com/gingo/android-emulator-detector), [mofneko/EmulatorDetector](https://github.com/mofneko/EmulatorDetector), [device_info_plus](https://github.com/fluttercommunity/plus_plugins) | 2026-12 | 2026-12-02 |
| Emulator (Android), desktop app player | Own test on BlueStacks Air with root on (Android 13): its device files, kernel modules, programs, shared folder and system properties | 5.21 | 2026-12-03 |
| Root, hooks, location (Android) | Own test in a root lab: Android 14 emulator with Magisk installed by [rootAVD](https://gitlab.com/newbit/rootAVD), Zygisk, Zygisk Next, Vector (LSPosed fork), Shamiko, GpsSetter, [KernelSU](https://github.com/tiann/KernelSU), [APatch](https://github.com/bmax121/APatch), Frida and [Florida](https://github.com/Ylarod/Florida) | Magisk 31.1, Zygisk Next 1.5.3, Vector 2.2, Shamiko 1.2.5, GpsSetter 1.2.10, KernelSU 3.3.2, APatch 11307, Frida 17.10.1, Florida 17.9.1 | 2026-12-12 |
| Emulator (Android), LDPlayer | [reveny/Android-Emulator-Detection](https://github.com/reveny/Android-Emulator-Detection) (`/system/bin/ldinit`); [Jordan231111/LDPlayerRoot](https://github.com/Jordan231111/LDPlayerRoot) shows the file in LDPlayer 14. Not tested on the player | data of 2024-11-02; 14.0.9.2 | 2026-12-03 |
| Emulator (Android), Nox, Genymotion | [OWASP MASTG-KNOW-0031](https://mas.owasp.org/MASTG/knowledge/android/MASVS-RESILIENCE/MASTG-KNOW-0031/), [framgia/android-emulator-detector](https://github.com/framgia/android-emulator-detector) (start files and build word of Nox, sockets of Genymotion). Old sources; not tested on the players | 2026-12, 2020 | 2026-12-03 |
| Emulator (Android), MuMu | [Absurdity233/mumu-mcp](https://github.com/Absurdity233/mumu-mcp) (system properties of MuMu 6.8). One source; not tested on the player | 2026-11 | 2026-12-03 |
| App clones (Android), host inside the process | "Parallel Space Traveling" (SACMAT 2020, call path check on 11 hosts), source of [asLody/VirtualApp](https://github.com/asLody/VirtualApp) and its forks (their own class in the place of the system object, environment variables `V_SO_PATH`, `V_API_LEVEL`, `V_PREVIEW_API_LEVEL`), "Mascara" (arXiv 2010.10639, how a host defeats app checks). Not tested with a host | 2019 to 2026 | 2026-12-05 |
| Hooks and location spoofing (Android), hook engine and current tools | [LSPosed/LSPlant](https://github.com/LSPosed/LSPlant) `lsplant.cc` and `art_method.cxx` (a hook changes the start address and 3 marks of the method; the code is kept in a memory file with an empty name, or in plain memory on Samsung and old versions), [JingMatrix/Vector](https://github.com/JingMatrix/Vector) `module.cpp` (default memory, class names changed by a name map), Android Open Source Project `Location.java` of Android 12 and 14 (the old mock method calls the new one). Tools, which methods they replace and under which condition: [ThePieMonster/HideMockLocation](https://github.com/ThePieMonster/HideMockLocation), [Android1500/GpsSetter](https://github.com/Android1500/GpsSetter), [noobexon1/XposedFakeLocation](https://github.com/noobexon1/XposedFakeLocation), [HuangZhuoRui/LocationSpoofer](https://github.com/HuangZhuoRui/LocationSpoofer), UnMockGPS in the LSPosed module store. Not tested with the tools | 2026-12 | 2026-12-06 |
| Hooks (Android), Xposed bridge class | [OWASP MASTG-KNOW-0030](https://mas.owasp.org/MASTG/) | 2026-12 | 2026-12-05 |
| Emulator (Android), computer player and cloud phone | Android documentation "PC compatibility" of Google Play Games (system feature `com.google.android.play.feature.HPE_EXPERIENCE`), [remote-android/redroid-doc](https://github.com/remote-android/redroid-doc) (`androidboot.redroid_*` values), VMOS Cloud document "Instance Android property list" (`ro.sys.cloud.*`, `persist.sys.cloud.*`). Not tested on these systems; it is not confirmed that an app can read the properties there | 2026-12 | 2026-12-05 |
| Location spoofing (Android), app-cloning hosts | Source code of [asLody/VirtualApp](https://github.com/asLody/VirtualApp) (`VLocation.java`, `BinderInvocationStub.java`), [ALEX5402/NewBlackbox](https://github.com/ALEX5402/NewBlackbox), [cold4u/CCore](https://github.com/cold4u/CCore) and [pedrohlsa/DualSpaceLivre](https://github.com/pedrohlsa/DualSpaceLivre) (`BLocation.java`, `ILocationManagerProxy.java`, `BinderInvocationStub.java`); Android documentation "Limit loading in on-device Android containers" (`REQUIRE_SECURE_ENV`). Not tested with a host | 2017, 2026-07 to 2026-11 | 2026-12-06 |
| App clones (Android) | Android Open Source Project, `UserManager` and data folder layout; "Parallel Space Traveling" (SACMAT 2020) | Android 17, 2020 | 2026-12-02 |
| Passcode, Secure Enclave, device binding (iOS) | Apple documentation: `LAError.Code.passcodeNotSet`, `SecureEnclave.isAvailable`, Keychain item accessibility values, Apple Platform Security guide | 2026-12 | 2026-12-02 |
| Team ID (iOS) | Apple Technote TN3125 | 2026-12 | 2026-12-02 |
| VPN (iOS) | Apple Developer Forums threads 774636 and 786814 | 2025 | 2026-12-02 |
| App integrity (Android), second read and key change | Android reference for `PackageManager` and `SigningInfo` (the history of the signing certificates must be searched), Android Open Source Project documentation of APK Signature Scheme v2 and v3, [JingMatrix/LSPatch](https://github.com/JingMatrix/LSPatch) release notes of version 1.2 (the default level does not change a read of the app file). Not tested with the tool | 2026-08, 2026-12 | 2026-12-05 |
| Server check with Play Integrity | Android documentation "Integrity verdicts" and "Remediation"; [OWASP MASTG](https://mas.owasp.org/MASTG/0x05j-Testing-Resiliency-Against-Reverse-Engineering/) | 2026-12 | 2026-12-05 |
| Hooks (Android), weak signs | [OWASP MASTG-KNOW-0030](https://mas.owasp.org/MASTG/knowledge/android/MASVS-RESILIENCE/MASTG-KNOW-0030/) (port, thread names and socket name are weak signals) | 2026-12 | 2026-12-05 |
| Bootloader (Android) | Android Open Source Project: system property rules (`property_contexts`, `domain.te`), Verified Boot documentation, key attestation schema (`RootOfTrust`) | Android 10 to 16 | 2026-12-02 |
| Suspicious apps (Android) | Android package visibility documentation, Google Play policy for `QUERY_ALL_PACKAGES`, freeRASP malware detection documentation | 2026-12 | 2026-12-02 |
| Location spoofing (Android) | Android Open Source Project: `MockLocationProvider`, `MockableLocationProvider`, `GnssLocationProvider` (provider properties, Android 7 to 17), `LocationManagerService`, `AppOpsManager`; Android reference for `Location.isMock`; [HideMockLocation](https://github.com/auag0/HideMockLocation) and [XposedFakeLocation](https://github.com/noobexon1/XposedFakeLocation) for which methods such tools replace | Android 17, 2026-11 | 2026-12-03 |
| Location spoofing (iOS) | Apple documentation: `CLLocationSourceInformation`, Objective-C runtime (`method_getImplementation`), `dladdr`; [pymobiledevice3](https://github.com/doronz88/pymobiledevice3) and [go-ios](https://github.com/danielpaulus/go-ios) for how the simulation service is used | 2026-12 | 2026-12-02 |
| All other checks | Official Android and Apple API documentation | 2026-12 | 2026-12-02 |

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
```

The example app shows each result live and lets a tester select the action of each check.
