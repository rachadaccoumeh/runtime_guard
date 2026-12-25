# Platform setup

## Android

Most checks need no setup. The plugin adds 4 install-time permissions (`ACCESS_NETWORK_STATE`,
`DETECT_SCREEN_CAPTURE`, `DETECT_SCREEN_RECORDING`, `HIDE_OVERLAY_WINDOWS`) and a `<queries>` block
with 30 package names. The user sees no permission prompt.

### The certificate of your app

`appIntegrity` compares the certificate only when you give the expected values:

```dart
android: AndroidGuardConfig(signingCertificateHashes: ['<SHA-256 of your signing certificate>']),
ios: IosGuardConfig(bundleIds: ['com.example.app'], teamIds: ['ABCDE12345']),
```

To find the values, install a build from the test track of the store and read
`RuntimeGuard.instance.appSigners()`. With Play App Signing, the key of Google Play signs the app, not
your upload key. See [Limits](limits.md) for a key change and for other stores.

### App-cloning hosts

To tell the app-cloning hosts of Google Play that they must not load your app, add this property
inside `<application>` in the manifest of your app. Google Play requires such hosts to obey it; a
host from another source can ignore it. The package does not add it for you:

```xml
<property android:name="REQUIRE_SECURE_ENV" android:value="1" />
```

### Other apps on the device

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

**Add one `<package>` line for each name that you configure.** On Android 11 and later, an app that the
manifest does not make visible looks the same as an app that is not installed. The check cannot tell the
two apart: it gives no message, and the result can be `clean`. When all names are declared, none is
installed and no other user app is visible, the result is `unknown` (`no_visible_apps`).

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

### Apps that you permit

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
certificate cannot be read, the app gives `unknown` (`accepted_app_certificate_unreadable`). On Android 11
and later this can also be an app that the user removed, when its accessibility service stays in the
system setting: Android does not tell your app if an app is hidden or not installed.

The second `<intent>` entry of the manifest is important: an app that hides its icon and takes control through an
accessibility service is the usual form of banking malware. Not tested on a device with such an app.

### The name of an app to remove

To show the end user which app to remove, read its name and icon. The package gives the data; your
app decides if and where to show it:

```dart
final package = reason.split(':').last; // from "blocked_app:com.example.blocked"
final app = await RuntimeGuard.instance.installedApp(package);
// app?.label, and app?.icon for Image.memory
```

The README shows how to put the name into the text of the block screen (`describeResult`).

The package does not use the `QUERY_ALL_PACKAGES` permission: Google Play permits it only for some
app types.

## iOS

### The security of the Wi-Fi network

`unsecureWifi` needs iOS 15 and the "Access Wi-Fi Information" capability: in Xcode, open the target of
your app, then "Signing & Capabilities". iOS also needs
[one more condition](https://developer.apple.com/documentation/networkextension/nehotspotnetwork/fetchcurrent(completionhandler:)),
for example the permission for the precise location. Without them, the result on Wi-Fi is always `unknown`
(`wifi_details_unavailable`).

For the jailbreak check, add these schemes to `Info.plist`. Without them the URL scheme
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

An app that links with the iOS 27 SDK can declare
[25 names at most](https://developer.apple.com/documentation/uikit/uiapplication/canopenurl(_:)), and this list uses 7.
Apple deprecated the call that reads them in iOS 27.

## Desktop and web

[Web](web.md) has the headers for your server and the values for `WebGuardConfig`. [Desktop and web apps](desktop-and-web.md)
has the steps for storage, signing, one copy of the app and the sign-out.

Before you publish, run `dart run runtime_guard:check_build <path>` on the finished build. It finds a missing
signature, a Hardened Runtime that is off (the Flutter template does not turn it on), a debug build, public source maps,
files with the names of your code and files with keys. [Check a finished build](build-check.md) also has the steps to sign a macOS app and a Windows app.

### Who signed the app

`appIntegrity` on Windows and macOS needs your values. Read them one time from the build that you give to your users:

```dart
debugPrint('${await RuntimeGuard.instance.appSigners()}');
debugPrint('${await RuntimeGuard.instance.installSource()}');
```

A build of `flutter build` has no signature, so sign it first: see [Check a finished build](build-check.md).

| System | Value | Field |
|---|---|---|
| Windows, `.exe` with a signature | `CN=Example Ltd; O=Example Ltd` | `WindowsGuardConfig.signers` |
| Windows, MSIX package | The package family name, for example `Example.App_8wekyb3d8bbwe` | `WindowsGuardConfig.signers` |
| macOS | The Team ID, for example `ABCDE12345` | `MacosGuardConfig.teamIds` |
| Linux | The Flatpak identifier or the Snap name, as you gave it to the store. No call reads it | `LinuxGuardConfig.packageNames` |

- **Start with `report`.** When the reports of your real users show no problem, raise a key with `reasonStrengths`, for
  example `win_other_signer` or `mac_signature_mismatch`.
- **A new certificate with the same name** needs no change. When your company gets a new name, add the new text in an
  update before you sign with the new certificate, and keep the old one for the copies that are out there.
- **The Microsoft Store signs a package again,** but the family name stays. Read it from an install of the store.
- `allowedSources` is for an app that comes only from a store or a package. On Windows, each copy that is not an MSIX
  package is then a sign.

### Debugger and hook tools

`debug` and `hooks` on a desktop need no value from you, only their name in the `checks` of the system:

```dart
RuntimeGuardConfig(
  enforce: false,
  checks: {Threat.debug: ThreatAction.report, Threat.hooks: ThreatAction.report},
  windows: WindowsGuardConfig(checks: {Threat.debug, Threat.hooks}),
  macos: MacosGuardConfig(
    checks: {Threat.debug, Threat.hooks},
    allowedLibraries: ['Driver.dylib'], // from your reports, or leave it out
  ),
  linux: LinuxGuardConfig(checks: {Threat.debug, Threat.hooks}),
)
```

- **macOS: read your reports before you raise `mac_library_outside_app`.** An audio plug-in, an input method, a printer
  driver or a tool of a company can put a library into an honest app. Add its file name to `allowedLibraries`.
- **macOS: turn on the Hardened Runtime.** macOS itself then refuses a debugger and a foreign library, and no check does
  more. See [Check a finished build](build-check.md#sign-a-macos-app).
- The package does not refuse a debugger on a desktop: `denyDebugger` is for iOS only.
- What each check does not see is in [Limits](limits.md#checks-for-desktop-and-web).

### The computer and its network

These checks need only their name in the `checks` of the system. `malware` also needs your list:

```dart
RuntimeGuardConfig(
  enforce: false,
  checks: {
    Threat.privilegedAccess: ThreatAction.report,
    Threat.systemVPN: ThreatAction.report,
    Threat.malware: ThreatAction.report,
  },
  windows: WindowsGuardConfig(
    checks: {Threat.privilegedAccess, Threat.systemVPN, Threat.malware},
    watchedPrograms: ['example-remote.exe'], // the file name with .exe and no path, as in "Details" of the Task Manager
  ),
  macos: MacosGuardConfig(
    checks: {Threat.privilegedAccess, Threat.systemVPN, Threat.malware},
    watchedPrograms: ['com.example.remote'], // the bundle identifier
  ),
  linux: LinuxGuardConfig(checks: {Threat.privilegedAccess, Threat.systemVPN}),
)
```

| Check | Windows | macOS | Linux |
|---|---|---|---|
| `privilegedAccess` | The app has administrator rights | The app runs as root, or macOS started with an option against its signature tests | The app runs as root |
| `simulator` | Name of the hardware, Windows Sandbox | The answer of macOS | Name of the hardware, WSL |
| `bootloader` | Test signatures, kernel debugger, no signature test | - | - |
| `passcode` | - | The account has no password | - |
| `malware` | `watchedPrograms` | `watchedPrograms` | - |
| `systemVPN` | The main route | The main interface | The main route |
| `proxy` | Settings and environment | Settings | Environment |
| `unsecureWifi` | - | Open network or WEP | - |

- **They are for your reports.** Honest users have a virtual machine, a VPN or a proxy, and support staff use remote
  control tools. Never block for one of these signs alone.
- **macOS with the App Sandbox:** `unsecureWifi` needs the right `com.apple.security.network.client`, which an app with
  internet has already. The other checks need no right.
- **Keep `watchedPrograms` short, or empty.** A list of program names inside an app can raise the score of an antivirus
  product. On Windows the check also asks for the list of the running programs, as some harmful programs do.
- **Tell your users** when you use `watchedPrograms`: see [Privacy](privacy.md).
- **System Integrity Protection** of macOS has no public function. For an app that you give only to your own computers, build
  with `--dart-define=RUNTIME_GUARD_SIP=true`: `privilegedAccess` then also has `mac_sip_debug_off` and `mac_sip_partial`.
  **Never do this in a build for the App Store**, because Apple refuses functions that are not public. A normal build does
  not have the name of the function, and the CI of this package looks for it.

### Facts about the computer

`systemFacts` reads only the facts that you name. It needs no configuration and no `start()`. A fact is information and
never a threat, and it is not in `serverReport()`.

```dart
final facts = await RuntimeGuard.instance.systemFacts({SystemFact.remoteSession, SystemFact.secureHardware});
if (facts[SystemFact.remoteSession] == true) {
  // For example: do not show the secret on this screen.
}
```

A fact that is **not in the answer** does not exist on this system. **Null** means that it could not be read: never read
it as false.

| Fact | Windows | macOS | Linux |
|---|---|---|---|
| `secureBoot`: only signed systems start | yes | no | yes, not in a sandbox |
| `memoryIntegrity`: protects the memory of Windows | yes | no | no |
| `secureHardware`: a TPM 2.0 or a Secure Enclave is there | yes | yes | yes |
| `developerMode` | yes | no | no |
| `antivirusActive` | yes | no | no |
| `addedRootCertificates`: a number | this user | this user and the administrator | no |
| `remoteSession` | yes | yes | no |
| `screenLocked` | yes | no | no |
| `microphoneInUse` | no | yes | no |
| `emulatedProcessor`: an app for Intel on an Arm processor | yes | yes | no |
| `sandbox`: its name | yes | yes | yes |
| `foreignLibraries`: at most 10 file names | yes | yes | yes |
| `appFolderWritable`: this user can change the app folder | yes | no | yes |
| `programReplaced`: an update came while the app runs | no | no | yes, not in a Snap or an AppImage |
| `displayServer`: `wayland` or `x11` | no | no | yes |
| `loaderVariables`: the names of settings that put a library into the app | no | no | yes |
| `storageEncrypted`: true or null, never false | no | no | yes |
| `changedAppCode`: `.exe` and `flutter_windows.dll` in the memory | yes | no | no |

- **Do not block a user for a fact.** Each value is normal on many honest computers. The comment of each `SystemFact` has
  its limit.
- **A person who controls the computer can change each answer.**
- **Do not send all facts together.** They can identify a computer. `foreignLibraries` shows which programs a person has.
  See [Privacy](privacy.md).
- The call waits at most 15 seconds. A fact that needs longer is null.

### Protect the files of the app

A check inside the app cannot protect the files of the app: who can change them can also change the check. The system can.

- **Windows:** without MSIX, install the app in a folder that a normal user cannot write, such as `C:\Program Files`.
  With MSIX, `AppxManifest.xml` can ask Windows to compare the files with their signature at each start:

  ```xml
  <Package xmlns:uap10="http://schemas.microsoft.com/appx/manifest/uap/windows10/10"
      IgnorableNamespaces="uap10">
    <Properties>
      <uap10:PackageIntegrity>
        <uap10:Content Enforcement="on" />
      </uap10:PackageIntegrity>
    </Properties>
  </Package>
  ```

  It needs [Windows 10 2004](https://learn.microsoft.com/en-us/uwp/schemas/appxpackage/uapmanifestschema/element-uap10-packageintegrity).
  Without the `Content` element Windows enforces nothing, and the Flutter tool `msix` 3.18.0 does not write it:
  [The lines for MSIX](desktop-and-web.md#the-lines-for-msix) tells where to add it. For a
  changed file Windows can refuse the start and offer a repair. We did not test it.
- **macOS:** the Hardened Runtime and the notarization of Apple, see [Check a finished build](build-check.md). macOS
  compares all files of the app at the first start of a download, and not at each later one. `checkFiles: true` finds a
  damaged Dart file later.
- **Linux:** give the app as a Flatpak, a Snap or a package of the system. The user then cannot write its files with no
  administrator right.
- **All:** compare the files with your release from outside the app when you must know that nobody changed them.

### Limit the process

`hardenProcess()` works on Windows and Linux. Call it before all other code, because it changes nothing that already
loaded:

```dart
Future<void> main() async {
  await RuntimeGuard.instance.hardenProcess();
  runApp(const MyApp());
}
```

- It returns `false` on each other system, and when one part did not work. Do not stop the app for it.
- **Windows:** start each function of your app that uses a plugin with a library, one time, before you release. A plugin
  that finds its library through `PATH` or in the current folder stops to work, and nothing can undo that while the app
  runs. Install the app in a folder that a normal user cannot write: this call does not protect the folder of the app.
- **Linux:** the soft limit of the core file becomes 1. You also get no memory image for your own search of an error.

### Close a file for other users

On Linux and macOS, a new file of an app can often be read by each user of the computer. Close it before you write the
secret:

```dart
final file = await File(path).create(recursive: true);
final mustClose = Platform.isLinux || Platform.isMacOS;
if (mustClose && !await RuntimeGuard.instance.protectFile(path)) {
  throw FileSystemException('Other users can possibly read this file', path);
}
await file.writeAsString(text);
```
