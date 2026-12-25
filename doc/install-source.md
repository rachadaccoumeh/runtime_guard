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
| `appStore` | iOS, macOS | The App Store. |
| `testFlight` | iOS, macOS | TestFlight. App Review can give the same answer, see the limits. |
| `marketplace` | iOS | An alternative marketplace. `installer` is its identifier. |
| `web` | iOS | The web site of the developer (iOS 17.5 and later). |
| `adHoc` | iOS | A build for a list of registered devices. |
| `enterprise` | iOS, Windows | iOS: an in-house build of an enterprise account. Windows: an MSIX package that a company installed. |
| `googlePlay` | Android | Google Play. |
| `otherStore` | Android | A store app that is not Google Play. `installer` is its package name. |
| `packageFile` | Android, Windows | The user opened a package file. Windows: an MSIX file with a signature that is not from the store. |
| `otherInstaller` | Android | An app that is not a known store did the install, for example a tester app. `installer` is its package name. |
| `development` | all but web | `adb` (Android 11 and later), an Xcode development build, or a simulator. Windows: an MSIX package with no signature. Linux: a Snap from a local file. On Android it can be wrong when the store app was removed later, see the limits. |
| `microsoftStore` | Windows | The Microsoft Store. |
| `developerId` | macOS | A Developer ID certificate of Apple. **It is not a place:** a copy from another website has it too. |
| `localBuild` | macOS | No certificate of Apple, as after `flutter build macos`. |
| `flatpak`, `snap`, `appImage` | Linux | The app runs from such a package. |
| `systemPackage` | Linux | The program is in `/usr` or `/opt`, and this user cannot write it, as after the install of a deb or rpm file. An app that runs as root never gets it. |
| `unknown` | all | The platform gives no answer. On Windows also an app that is not an MSIX package, and on Linux an app in another folder. |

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
| `profile_not_read` | iOS | The provisioning profile is there, but it cannot be read. The kind is `unknown`. |
| `platform_error` | both | The platform side failed. |
| `native_side_missing` | both | The native code of the package did not answer. |
| `win_no_package` | Windows | The app is not an MSIX package, so Windows does not know the source. |
| `win_origin:<number>` | Windows | Windows gave a source with no kind. 2 is an app that came with Windows. |
| `mac_notarized` | macOS | Apple notarized the app. Put the ticket into the app with `xcrun stapler staple`: without it, a Mac that did not ask Apple before does not know this. So a missing value does not prove that Apple did not notarize the app. |
| `mac_quarantined` | macOS | The app has the mark of a download. It goes away in many honest ways. |
| `mac_translocated` | macOS | macOS runs the app from a temporary folder, because the user did not move it out of the download. |
| `mac_outside_applications` | macOS | The app is not in an `Applications` folder. |
| `mac_rosetta` | macOS | The app is for Intel and runs on Apple silicon. |
| `mac_code_not_found`, `mac_signature_status:<number>` | macOS | macOS gave no kind of certificate. For example, an update replaced the files of the running app. |
| `linux_snap_local` | Linux | The Snap is from a local file. |
| `linux_no_package` | Linux | The app is in none of these packages. |
| `platform_not_supported` | other | The system has no such information, for example web. The kind is `unknown`. |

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
