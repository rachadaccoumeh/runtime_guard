# Install source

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
| `development` | both | `adb` (Android 11 and later), an Xcode development build, or a simulator. On Android it can be wrong when the store app was removed later, see the limits. |
| `unknown` | both | The platform gives no answer. |

The kinds `microsoftStore`, `flatpak`, `snap`, `appImage`, `systemPackage`, `developerId` and `localBuild` are for
desktop. No call gives them in this version.

`signals` explains the kind. Send the signals to your server or your log.

| Signal | Platform | Meaning |
|---|---|---|
| `installer_of_record:<package>` | Android | The installer of record has this name, and a different package did the install. A tool wrote the name. |
| `installer_of_record_only` | Android | The system does not confirm the installer name. Before Android 11 that is each result. Since Android 11 it means that no package did the install: a tool wrote the name (`adb install -i`), or the install is from before an update of the system to Android 11. |
| `no_installer` | Android | The system has no installer name: an install with `adb`, an app that came with the system, or an installer app that was removed later. |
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
| `platform_error` | both | The platform side failed. |
| `native_side_missing` | both | The native code of the package did not answer. |
| `platform_not_supported` | other | The system is not Android or iOS, for example web or desktop. The kind is `unknown`. |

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
- **`development` with `no_installer` is no proof of a developer tool.** Android also gives no installer
  name when the installer app was removed later. So a user who installs your app from another store and then
  removes that store gets `development`. Do not show a test function for this kind alone when users can
  install your app from other stores.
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
emulator and on a real phone with Android 17; the iOS 27 simulator. In a cloud test lab on 2026-12-13 and 14
(see [Status](status.md)): `development` on real iPhones with iOS 18 and 26 (`provisioning_profile`) and on
real phones with Android 11 and 16, and `unknown` with `no_installer` on real phones with Android 9 and 10.
The rules for each kind have unit tests. Not tested on a device: an install from a store, from a package
file or from a tester app, each other iOS kind on a real iPhone, and an iPhone app on a Mac.
