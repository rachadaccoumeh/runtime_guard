# Limits

Read these before you set a check to `blockScreen` or `close`. [Rollout](rollout.md) has the steps from
`report` to a block.

## Devices

The checks are made for phones and tablets. **No TV, watch, car, headset or Chromebook was tested.** Use
`ThreatAction.report` there. The table comes from the code and from public documents:

| Device | What it gives |
|---|---|
| Android TV | The Android checks run. `passcode` is `notSupported` (`no_secure_lock_screen_feature`) on Android 10 or later when the TV has no screen lock function. On older versions such a TV reports `no_screen_lock`, and the user cannot correct it |
| Watch with Wear OS, car with an Android system | The Android checks run |
| Device with a store that is not Google Play (some TVs, cars and headsets) | `unofficialStore` reports `installer:<name>`, or `installer_unknown` for an app that came with the device. Add the store to `allowedInstallers`. That list does not permit `installer_unknown`: use `report`, or make the reason weak |
| Chromebook | The Android checks run. In developer mode, `bootloader` can report the open system. `secureHardwareNotAvailable` can be `clean` with keys in software, because the system says that they are secure. It is not known what `passcode` gives |
| Google Play Games on a computer | `simulator` reports the strong reason `computer_player_feature`. It is an [official way to run an app](https://developer.android.com/games/playgames/pc-compatibility). When you publish there, add it to `ignoredReasons` |
| iPad app on a Vision Pro | The iOS checks run. Nothing was tested |
| Apple TV, Apple Watch, Tizen, webOS, Linux, Windows, macOS, web | `notSupported`, except these checks. `obfuscationIssues` works on all of them but web, so a build without `--obfuscate` is a threat there too. `timeSpoofing` works on Linux, Windows, macOS and web after the first trusted time, see [Desktop and web](#desktop-and-web). With `WebGuardConfig`, web has 4 more checks: see [Web](web.md). With `WindowsGuardConfig`, `MacosGuardConfig` or `LinuxGuardConfig`, that system has more checks: see [What works where](../README.md#what-works-where) and [Checks for desktop and web](#checks-for-desktop-and-web). A build tool that names such a system `ios` or `android` gives `unknown` (`native_side_missing`) |

## What an attacker can change

**The checks make a change of the app more costly. They do not prevent it.** They run inside the app, and the source
is public. These single points decide much:

| Point | When a tool changes it |
|---|---|
| The code in Dart that decides and acts | No check blocks. `RuntimeGuardSecrets` uses the same code |
| The native side of the package | When it is gone, each check gives `unknown` (`native_side_missing`). A false one can give `clean` |
| The live events | No event comes, and the app sees no sign. Silence is also normal |
| The block screen | It only covers the app. Load private data after the scan, or after your server says yes |

| Who | What helps |
|---|---|
| A user who changes settings: VPN, proxy, clock, false location, a second copy of the app | Most checks. Here the package helps most |
| A person with a hook tool in the original app | The memory signs of `hooks`, then your server. `appIntegrity` is `clean` here |
| A person who changes the app and signs it again, also with no root | `appIntegrity` against a careless copy. A device proof on your server against a careful one |

A server proof is stronger, but it is no guarantee either: see [Server report](server.md).

## All checks

- **The guard works in the main isolate only.** A background isolate cannot receive messages of the
  platform side. The block screen covers the Flutter view, not native pages of the app.
- **In a background isolate, call `BackgroundIsolateBinaryMessenger.ensureInitialized` first.** Without it, a call
  such as `deviceId()` throws the `StateError` of Flutter on Android and iOS. The package does not turn this error
  into `unknown`, because it is a mistake in the code of the app.

- **A check that did not run gives `unknown`.** List a threat in `unknownIsThreat` only when you
  accept that some devices can be blocked for it.
- **`native_side_missing` says that the native code of the package did not answer.** A tool can cause it,
  but also an honest app, for example with a Flutter engine that has no registered plugins. No setting
  blocks for this reason alone: `unknownIsThreat` counts for each `unknown` result of a check. Read the
  reason in `results`, or send it to your server.
- **`clean` does not prove that each source was read.** Most sources that cannot be read give `unknown`.
  These cases do not:
  - `hooks` on Android: memory that the system does not let the package read counts as memory with no sign.
    The search for the texts of Frida also reads 96 MB at most, and no single part above 64 MB. In a very
    large app it can leave out a file or a part of the memory. A file of the app that was read one time with no such
    text is not read again while it stays in the same place, so a later change of its memory is not found.
  - `privilegedAccess` on Android: when only one of the 2 mount tables can be read, some signs did not run.
    From Android 14, a normal phone also closes the values of `ro_debuggable` and `ro_secure_off`
    [to normal apps](https://android.googlesource.com/platform/system/sepolicy/+/refs/heads/android17-release/private/property_contexts),
    so the 2 reasons do not come there. They can still come on a virtual phone or a changed system.
  - `bootloader`: when the key attestation fails and the system values show a locked phone, the result is
    `clean` from the system values alone. After a failure the attestation waits before it tries again (60 times
    as long as the failure took, one hour at most), so the scans in that time also use only the system values.
  - `hooks` and `privilegedAccess` on iOS: a failed read counts as no sign.
  - A `detected` result, also with only a weak reason, does not name the sources that were not read. When
    `ignoredReasons` removes each reason of it, the result is `unknown` with these sources on Android and iOS, and
    `clean` only when each source was read. Example: with `mock_app_selected` in `ignoredReasons` and no location
    permission, a phone with a selected mock app gives `unknown` (`no_location_permission`).
  - `malware` and `locationSpoofing` on Android 13 and earlier: the system can cut a long app list with no error.
    The package reads the names one more time and each missing app alone. When the system also cuts the short list,
    the last apps are absent.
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
  `privilegedAccess`, `devMode` and `multiInstance` report `notSupported` with `ios_app_on_mac`, and `hooks` checks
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
  transfer tool or a preinstalled copy reports `detected` until the store updates the app. Add the name
  in `installer:<name>` to `allowedInstallers`. `installer_unknown` has no name, so that list does not
  permit it: use `report`, or make the reason weak.
- **`deviceBinding`:** a device that loses its hardware keys also reports `device_key_missing`.
  The check cannot tell that from moved app data.
  An error of the keystore reports `unknown` (`device_key_unavailable`). On Android 11 and earlier the
  system can report an error as "not found", so the check first proves that the keystore works and
  then reads the key again. An error at exactly that second read can still look like a missing key.
- **`deviceBinding`** on iOS: the system does not promise what happens to Keychain items when the
  app is deleted, and a restore to the same device can lose them. Both cases report
  `device_key_missing`. An update of your app with other Keychain groups or another App ID prefix can also
  [make the items look lost](https://developer.apple.com/forums/thread/724013) for each user. Do not block in the
  first release after such a change.
- **Keychain items on iOS** have the bundle identifier in their name, so apps of one team that share a Keychain
  group do not share the record of this package. The value of version 0.3.0 and earlier is copied one time, also by
  a second app of the team that can read it. The old item stays.
- **`locationSpoofing`** on iOS 13 and 14: the system has no mark for a simulated location there, so only
  the fixed values and the hook test count. A `clean` result does not say that the mark was read. The same is
  true on a later version when a location has no source information.
- **`unsecureWifi`** on iOS was not tested with a VPN on. If the system then does not name Wi-Fi as the
  network, the result is `clean`.
- **`malware`** on Android: `trustedAppSources` also permits an app whose store name a tool wrote with
  `adb install -i`. The system gives the same answer for an honest app that was installed before Android 11, so
  the package does not refuse it. `blockedPackageNames` and `blockedSigningCertificateHashes` still count.
- **App extensions** on iOS are not supported. The checks are made for the main app. In an extension, for
  example `hooks` can report a library of the main app as `untrusted_location`.
- **`deviceBinding`** on Android does not report a normal backup or a phone transfer: its record is not a
  part of them, so the new phone starts with `clean`. It finds a raw copy of the app folder. On iOS the
  record is in the backup, so a restore on another iPhone is reported.
- **`systemVPN`** on iOS is a heuristic. Some VPNs leave no signal, and some system services that are
  not a VPN can give one. Its reason `tunnel_interface` is strong all the same, so an action would block
  the user. Use `report`, or make the reason weak with `reasonStrengths`.
- **`appIntegrity`** on Android reads the certificate from the record of the installed app and from
  the app file. `app_file_certificate` alone means that the two reads do not agree: a tool that
  signs the app again and gives the old certificate for the first read is the known cause. A system
  that gives no certificate for a read reports `unknown` (`app_file_certificate_unreadable`,
  `signing_certificate_unreadable`): the read of the app file is proven on Android 12 and 17 only.
  The first read of the app file verifies the full file one time for each start of the app. A tool
  that changes both reads is not found. Give all certificates of the app in the configuration: the
  one of each store, and with a key change the old one and the new one (see the next point).
- **`appIntegrity`** on Android: which certificate the app sees is not always the one that you sign
  with. Put all of these in `signingCertificateHashes`, or the check reports your own users:
  - With Play App Signing, Google signs the app for the user with the app signing key. The upload
    key is a different key. Use the app signing key certificate from the Play Console.
  - A key change (APK Signature Scheme v3.1) gives the new certificate to Android 13 and later, and
    the old one to Android 9 to 12. The package accepts a match on any certificate of the history of
    the app, so give both.
  - Android 17 can read a signature with two keys: a normal key and an ML-DSA key (APK Signature
    Scheme v3.2). Google Play turns this on for new apps, and a key upgrade of an existing app
    gives it too. Such an app has 3 certificates: one for Android 16 and earlier, and two for
    Android 17 and later. The Play Console shows them on the page of the app signing key. Give all 3,
    and add the new ones in an update before you ask for a key upgrade. From the
    [Play Console help](https://support.google.com/googleplay/android-developer/answer/9842756) and the
    source code of Android 17, which puts both new certificates into the history of the app. Not tested
    with such an app.
  - Play internal app sharing signs each build again with a test certificate of its own. Such a
    build reports the certificate signs.
  - Other stores that sign the app again (for example a store of a phone maker) have their own
    certificate.
- **`appIntegrity`** on Android reports `app_file_in_data_folder` when the file of the app is inside
  the folder of the app. A tool that makes a changed copy of an app keeps the original file there
  and gives its path to the app, so the certificate reads see the original file. The sign is weak by
  default and it is not tested with such a tool yet. The check does not compare the form of the
  install path: Android gives no stable form (it changed in Android 8 and again in Android 11), and
  an app can also be on a memory card. A host app that makes a copy of an app can give the same sign.
- **`appIntegrity`** on Android compares the app with the one in a key attestation
  (`attested_package_name`, `attested_certificate`) only when the `bootloader` check is on too, because
  that check reads the attestation. Both run at the same time, so the sign can come in the next scan. A
  device with no attestation, Android 7 and an app with the user id of the system give no such sign. An
  app that shares its user id with another app gives no `attested_certificate`, because the attestation
  has the certificate of only one of them. The comparison has unit tests only, so both reasons are weak. A tool
  that changes the answer of the keystore in the app is not found.
- **`appIntegrity`** on iOS reads the App ID prefix. It is the Team ID for all apps but some old ones,
  which have their own prefix: for such an app, put that prefix in `teamIds`. A simulator build with
  no signature gives `unknown` when `teamIds` is set. A value in `teamIds` with a wrong form gives
  `unknown` (`bad_team_id_configuration`).
- **`appReinstalled`:** a development install can also change the identifier. The user gets a new
  identifier only when no other app of the same vendor stays on the device. A developer
  [reported on iOS 11](https://openradar.appspot.com/35746735) that a restore of the same iPhone from its own backup,
  and a change between a TestFlight and an App Store build, also change it. Not tested here.
- **`hooks`** on Android: the default port, the thread names and the socket name of an
  instrumentation server are weak signs. Its changed builds give them other names, and a thread
  name such as `gmain` is also in apps that use the same base library. So the package uses the
  thread names that only the tool has, and no port check.
- **`hooks`** on Android: an agent that removes its known texts from memory is not found by the
  memory search. When the native library of the package does not load, a check with no sign
  reports `unknown` (`native_library_not_loaded`), because the memory search and the 3 signs of the
  library list did not run.
- **`hooks`** on Android: `frida_memory_marker` is a text of the tool in memory that no file of the
  app backs. `frida_marker_in_app_file` is the same text in a file of the app: a copy of the app with
  the tool inside has it, and an app that holds the text in its own code has it too. Such an app gets
  the reason on each phone, so you see it in your first release build. Then add
  `ignoredReasons: {'frida_marker_in_app_file'}`; `appIntegrity` still finds a changed copy.
- **`hooks`** on Android: the 3 signs of the library list (`library_count_mismatch`,
  `library_from_memory_file`, `library_outside_loader`) are weak by default. An app that loads its
  own code from memory, as some app packers do, reports them with no tool on the device. A tool
  that loads its code with a loader of its own and removes the start of the library from memory
  leaves none of them, and a tool that unloads its library in the normal way leaves no count
  mismatch. `library_outside_loader` also does not count a memory file with the name of the compiled system
  classes (`boot-<part>.oat`), because Android makes such files. A tool can use this name. The signs need the native library of the package, and `library_count_mismatch` needs
  Android 11 or later. Tested with Vector 2.2 in the root lab: `library_from_memory_file` with the
  Zygisk of Magisk, `library_outside_loader` with the own loader of Zygisk Next.
  With LSPosed 2.2.3 and the Zygisk of Magisk, `library_from_memory_file` was the only one of them. With 2 other
  Zygisk loaders, none of the 3 fired. `library_count_mismatch` did not fire with any of these tools. An app
  that knows that none of its parts loads a library from memory can make `library_from_memory_file` and
  `library_outside_loader` strong with `reasonStrengths`, after a time in `report`.
- **Not possible on iOS with a public interface:** the Developer Mode setting, and blocking of
  screenshots or recordings.
- **`devMode`** on iOS: a computer mounts the developer disk image before it can debug an app or
  simulate a location, and a restart of the device removes it. A developer or a tester has the image
  for an honest reason, so use `report`. A system that does not show the folders gives `unknown`
  (`developer_image_unreadable`) or `clean`. On iOS 17 and later, a computer tool can also send a false location with
  Developer Mode on and [no mounted image](https://doronz88.github.io/pymobiledevice3/guides/cli-recipes/) (from the
  guide of the tool, not tested), so `clean` does not prove that no computer changes the location. Real iPhones with iOS 18 and 26 show the mounted image (see
  [Status](status.md)); other versions are not tested.
- **`proxy`:** some mobile carriers, companies and schools set a proxy for their network. That also
  reports `detected`, and the reason is strong. `dart:io` does not use this setting by default.
- **`proxy`:** `user_certificate` shows that the user added a certificate authority. It does not show that
  a tool can read this app: by default, `dart:io` on Android does not trust such a certificate. On iOS the
  package cannot see a certificate that the user trusts, and `dart:io` accepts it there. See
  [Network and storage](network-and-storage.md).
- **`proxy`:** `private_dns_server` is weak, because ad blockers and company devices also set a
  private DNS server. The name of the server is not in the reason: some services put a user
  identifier in it. A DNS change in the router or inside a VPN is not visible.
- **`ongoingCall`:** a voice or video call inside your own app also reports `detected`. On Android, a
  call that the phone answers for the user to filter it (call screening) is not reported.
- **`ongoingCall`** on Android: `audio_mode` also comes when another app holds the call mode with no call. On Android 11
  and earlier the mode stays until that app resets it or its process ends. On Android 12 and later the other app
  must really play or record sound, for example the voice chat of a game.
- **`ongoingCall`** on iOS uses CallKit, and the iOS part of the package always links it, also when you do
  not select the check. This is a risk for an app in the China store: a developer of another app
  [reports a rejection](https://github.com/getdictus/dictus-ios/issues/916) for the same read-only use, with
  a text of App Review that CallKit must not be active in China. It is not known if the link alone, with the
  check not selected, causes a rejection. The package has no switch that leaves CallKit out.
- **`debug`:** another protection library that traces the app can report `tracer_pid`.
- **`screenRecording`** on Android reports recordings that use the system screen-capture service.
  A recording with `adb screenrecord` is not reported.
- **`screenRecording`** on iOS: developers report that iPhone Mirroring to a Mac gives no capture signal.
  Not tested. The signal also does not tell if it is a recording, AirPlay or a remote view.
- **`hooks`** on iOS reports `detected` for a Release build that Xcode starts with its diagnostic
  libraries. A build from the App Store or TestFlight does not load them.
- **`hooks`** on iOS: `loose_library:<name>` finds a library file that a tool put into the app. A tool that
  packs its library as a framework, or gives it the name of a library of Xcode or Swift, is not found.
- **`hooks`** on iOS: `security_function_replaced:<name>` finds a call that goes to other code. A tool that
  changes the code of the function itself is not found. A library that a company adds to manage its apps
  can replace the Keychain functions for an honest reason, so the reason is weak. A debug build does not
  run this test, because the tools of Xcode replace functions too.
- **`hooks`** on iOS: `system_code_changed:<function>` finds changed code of the watched functions, which
  `security_function_replaced` cannot see. Proven with a test that changes such a page on the simulator, and
  not yet run on a real iPhone, so the reason is weak. When all functions look changed, there is no sign.
  Other functions are not tested, and a file that is mapped over the code page is not found.
- **`bootloader`:** a rooted device can change the values that this check reads. A changed app can give a false key
  attestation also with no root, so the `attested_*` reasons of `bootloader` and `appIntegrity` can be absent.
  A server check (key attestation or Play Integrity) is the proof. Also this proof can be false for a time: in 2026 a
  changed app used [a leaked factory key](https://promon.io/security-news/watching-the-apps-we-protect-how-we-found-hirudo-by-accident)
  that was not on the list of Google yet (report of a security company). A device that gives no boot state,
  for example an emulator, reports `unknown`.
- **`bootloader`:** in [public samples](https://github.com/GrapheneOS-Archive/AttestationSamples) of 92 locked phone
  models with Android 8 to 12, 13 models with Android 9 attest a hash of only zeros. It counts as no hash. No model
  had another hash that differs. For Android 13 and later there is little data, so the reasons stay weak.
- **`bootloader`:** `boot_hash_mismatch` needs a phone that gives the hash in both places. When one is
  missing, or when they are hashes of different kinds, there is no sign and no error. A tool that writes the
  correct hash into the system values passes. Some root tools start only after the system, on a locked phone
  (KernelSU has such a mode): then the boot state is good and `bootloader` can be clean.
- **`privilegedAccess`:** `ro_debuggable` also comes on a custom system with no root, for example LineageOS on Android
  13 or earlier. Such a build permits root through `adb`. `trustedBootKeys` changes only the `bootloader` check.
- **`privilegedAccess`:** the names of the root manager apps are a fixed list. A person can build most of these
  tools with another name, so a clean result never proves that there is no root.
- **`bootloader`:** a locked phone with a system of another maker, for example GrapheneOS, is reported
  with `verified_boot_yellow` and `attested_boot_self_signed`. To permit it, add the boot keys of that
  system to `trustedBootKeys`. GrapheneOS publishes its keys in its
  [attestation guide](https://grapheneos.org/articles/attestation-compatibility-guide). The package
  has no built-in list, because each new phone adds a key. An unlocked phone is always reported. Not
  tested on such a phone.
- **`riskyAccessibilityService`:** "assistive tool" is a declaration of the service itself, and
  Android 7 to 11 have no such declaration. So an honest screen reader from a store is reported
  there, and an honest password manager on each version. Permit them with `acceptedApps`. An entry
  with no certificate hash also permits an app that only copies the package name.
  A service that only gets other events, for example the name of the app in front, is not reported.
- **`malware`:** `watched_app` for a network capture app shows only that the app is installed, not that
  it reads your traffic. Certificate pinning in your app protects the traffic.
- **`malware`:** the check sees only the apps that Android shows to your app. A name of
  `blockedPackageNames` or `watchedPackageNames` that is not in your `<queries>` block looks like an app
  that is not installed. The check gives no message about it, and the result can be `clean`. An app with no launcher
  icon is found only when it has an accessibility service and your manifest has the entry for it
  (see [Platform setup](platform-setup.md)). An app with a changed package name is found only by the signer rule or the
  permission rule. For a permission that the user gives in a special settings page (for example
  "draw over other apps"), Android can report "not granted" also when the app has it: the reason is
  then the weak `risky_permissions`. When the check sees no other app, the
  result is `unknown`, not `clean`. The package has no built-in list: an empty configuration gives
  `unknown`.
- **`locationSpoofing`:** a rooted device with a changed system, an app-cloning host or a desktop app
  player can give a false location with no mock mark. A hook inside the app is found only when it changes the location
  classes themselves. On iOS, a tool that gets no system mark and gives an altitude, a speed, a course or another accuracy, a tweak that changes
  only the location callbacks of the app and a hardware simulator are not found. A location from Xcode reports `detected`. An external satellite
  receiver that works as a mock provider on Android reports `detected`. After a mock location stops, a
  scan can report it for up to 5 minutes more, because the last location is still recent. The live listener on
  Android reports only a change to a real location. When no new location comes, the result, and a block
  screen, stay until the next scan, also after the 5 minutes. Set `rescanInterval`, or call `scan()`. On Android, when the system does not let the app
  read the mock location setting of an app and no other signal is found, the result is `unknown` with
  the reason `mock_app_setting_unreadable`: this read is proven on Android 12 to 17. On a real phone with
  Android 8.1 the setting was not readable. The other versions below Android 12 are not proven. On iOS the age of a location is measured with the device clock, so a changed
  clock can make a location look old (`unknown`); use `timeSpoofing` with it. On iOS the package links CoreLocation: App Store
  Connect can send a warning email about a missing location purpose text to an app that has none.
- **`timeSpoofing`:** a clock that is ahead is not found after a restart of the device with no network, and a
  change of the time zone is not a changed clock: see [Changed clock](#changed-clock).
- **`privilegedAccess`:** the manager app of a root tool is one of the signs. Magisk 31.1 and later
  has no hidden copy of its app with another name, but it lets the user remove the app and keep
  root. A manager that is built with another package name is not found by its name.
- **`privilegedAccess`:** the manager app (`package:<name>`) is no proof that the phone is rooted: a user can
  install it on a phone with no root. It is strong by default, because it is the only sign of KernelSU and
  APatch with no module (tested in an emulator).
- **`privilegedAccess`:** root and jailbreak tools that hide from the app leave no signal. On
  Android, the signs from the mount table (`module_mount`, `system_services_replaced`, `system_certificates_replaced`, and
  `runtime_compiler_replaced` of `hooks`) find a default setup. A root tool that hides its mounts
  from apps removes them. Own test with Magisk 31.1 and Zygisk Next 1.5.3: in their hide modes
  only the manager app stays, and with the manager app removed no root sign stays. In this
  test, `hooks` still found a hook module that stayed on for the app (Vector 2.2). It does not find each one:
  see the next points. For this case, use a server check of the device (Play Integrity).
- **`hooks`:** the sign `xposed_bridge_class` depends on a class name. A current fork of LSPosed
  can give its classes a new random name at each start of the device. The sign
  `unnamed_executable_memory` does not depend on a name, but it has 3 holes: on a Samsung device and
  below Android 10 the hook engine uses memory that normal code also uses, a tool that changes
  what the app reads from its memory map hides the sign, and LSPosed 2.2.3 did not make this
  memory in a test on Android 14. A hook framework is in the app process only when one of its modules is set for this app.
- **`hooks`: a current hook framework can give only a weak sign.** Own test with LSPosed 2.2.3 and ReZygisk
  1.0.0 or NeoZygisk 2.4, with a module that hooked the app: the weak `system_code_changed:libart.so` was the only sign, so no
  block. Before this sign existed, `hooks` was `clean` there. `runtime_compiler_replaced` did not fire,
  because the app did not see the mount. A clean result never proves that no hook is there: use a server check
  for each action that matters.
- **`hooks`** on Android: some honest libraries change system code inside their own app, for example
  [ShadowHook](https://github.com/bytedance/android-inline-hook) and
  [ByteHook](https://github.com/bytedance/bhook), which some tools for crash and speed reports use. An app with such
  a library can report `system_code_changed` with no tool on the device. An app that contains the hook engine
  LSPlant, or a packer that uses a memory file with an empty name, gets the strong `unnamed_executable_memory`. No
  part of Android itself is known to do this (search in the public source code, 2026-12-24; closed code of phone makers
  and graphics drivers was not checked). Look at your own release build first.
- **`hooks`:** `system_code_changed` compares the code of `libart.so` and `libc.so` in memory with the files of
  the system. It is weak, because no data from many phone models exists yet, and an app with its own hook
  engine has it too. After a time in `report` with no such reason, make it strong:
  `reasonStrengths: {if (defaultTargetPlatform == TargetPlatform.android) 'system_code_changed': ReasonStrength.strong}`.
  iOS uses the same key, and there the sign was not run on a real iPhone, so keep it weak. It does not find a hook that changes only
  data and no code, or a tool that shows the app a false memory map or false files. Many phones with
  Android 10 do not let an app read this code. There the check compares only a part that a tool made readable to
  change it (tested on an Android 10 emulator). A tool that closes the part again gives no sign and no error. The
  check needs the native library of the package.
- **A tool in the kernel** (for example SUSFS) can hide mounts, paths and mapped files from the app. Then the
  mount, path and library name signs of `privilegedAccess` and `hooks` have nothing to see. This is from the source
  code of the tool and was not tested.
- **`locationSpoofing`:** the tools that change a location can also work only inside the system
  process. Then the app process has no changed code and no sign; only the root signs can show the
  device state. On iOS, the author of a jailbreak tool states the same for a tweak in the location
  process of the system: the location has no simulation mark, and `location_class_hooked` and `hooks` have
  nothing to see. Only `privilegedAccess` can help, and a hidden jailbreak can pass it. Not tested.
- **`devMode` and `adbEnabled`** on Android 17 and later: the system can give the value "off" to all
  apps for developer options, USB debugging and wireless debugging, whatever the real value is.
  The Android reference states this; the first system version that does it is not in an official
  page. So on these versions "off" gives `unknown` (`developer_options_unreadable`,
  `usb_debugging_unreadable`, `wireless_debugging_unreadable`) and only `detected` is an answer.
- **`multiInstance`:** the dual app features of phone makers and the clone profile of Android run
  the second copy of an app under another user of the same device. The private space (Android 15) does the
  same. They are normal functions of the phone, and an honest user selects them. But the reason
  `clone_or_private_profile` is strong, so an action blocks this user. Use `report`, or set
  `reasonStrengths: {'clone_or_private_profile': ReasonStrength.weak}`.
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
- **`multiInstance`** on iOS finds a host app such as LiveContainer by 2 weak signs. A host that hides
  both gives `clean`. An app that sets its own home folder (`HOME`), for example some ported games, gives
  `unknown` (`data_folder_unknown_form`).
- **`close`** shows the block screen before the end of the process only when the app uses
  `RuntimeGuardScope`. The user sees it for a short time (3 seconds or less). Prefer `blockScreen`. To send the
  result to your server first, give `beforeClose`: store the result, then send it.
  When the process does not end, the app stays covered and each scan tries to close it again.
  `beforeClose` does not run again until the threat went away and came back. Each other threat gets
  its own call, one after the other.
  On iOS, Apple says that an app which ends itself looks like a crash to the user, and it
  recommends a message that tells the user the problem. The package ends the process with a
  normal exit on both systems and never with `abort()`: the stores count an abort as a crash,
  and a high crash rate makes Google Play show the app less. No document of Apple or Google says
  how the stores count a normal exit that the app makes itself.

- **Window protections in a native app with a Flutter page:** the window of a native activity can stay after the Flutter
  page is gone. The protections then stay on for the native pages too. Call the function with `false` before you
  leave the page, or later: it also works on the last window. When the Flutter engine ends, the package removes what
  it added, and leaves what the native app set itself. The system does not tell everything, so 2 values can go away
  too: `setHideOverlayWindows`, and an accessibility data value together with a filter for covered touches. Set them again
  in the native app when you use them there. Not tested on a device.

## Changed clock

`timeSpoofing` compares the device clock with the last time that your server gave (`updateTrustedTime`
or `setTrustedTime`). The
package saves that time together with the time since the start of the device, which the user cannot set. A
clock is wrong when the difference is above `timeTolerance` plus one minute and plus 100 parts in a million
(about 4 minutes in 30 days). After `updateTrustedTime` on desktop and web it is not one minute, but half of the
request time plus 2 seconds.

| Situation | Android | iOS |
|---|---|---|
| The run of the app that got the trusted time | A wrong clock is found in both directions (`clock_skew`, strong). A right clock is `clean` | The same |
| The app started again, the device stayed on | The same | A clock that is behind is found (`clock_behind`, weak). A clock that is ahead is found (`clock_ahead`, weak) only when the change is smaller than the time that the device was on at the last check. A right clock is `unknown` (`same_boot_not_proved`): iOS gives an app no proof that the device did not start again |
| The device started again, no new trusted time | A clock before the earliest possible time is found (`clock_behind`, weak). Each other clock, also a right one, is `unknown` (`not_verified_since_reboot`) | The same, but when the device is now on for longer than at the last check, the reason can be `clock_ahead` (weak), also for a clock that is behind. A right clock can also give `same_boot_not_proved` |
| No trusted time | A clock more than one day before the build date of the system is found (`clock_before_build`, weak). If not, `unknown` (`no_trusted_time`) | `unknown` (`no_trusted_time`) |

When Android does not let the app read the boot identifier, a restart of the app gives `unknown` for a right
clock and for one that is ahead, and `clock_behind` for one that is behind.

**Honest users with a wrong clock:**

- The mobile carrier sends a wrong time. Android 11 and earlier use the time of the carrier before the time from the
  internet, so the clock can be wrong with automatic time on. When `automatic_time_off` is not in the reasons, do not
  ask the user for the automatic setting. The user can turn it off and set the right time by hand: the check is then
  `clean`, because `automatic_time_off` alone is no threat.
- A user keeps the clock some minutes ahead. The alarm is correct above the limit. Raise `timeTolerance` when you
  accept this.

### Desktop and web

On Linux, macOS, Windows and web the check is `notSupported` until the first trusted time. After it, each
reason is weak, because the user can change or delete the saved time. So nothing blocks, unless
`Threat.timeSpoofing` is in `strictThreats` or, for `unknown`, in `unknownIsThreat`.

| Situation | Linux, macOS, Windows | Web |
|---|---|---|
| The run of the app that got the trusted time | A wrong clock is found in both directions (`clock_behind`, `clock_ahead`). A right clock is `clean` | A clock that is behind is found, but not when the change is smaller than the time that the computer slept: `clean`. A clock that is ahead is `unknown` (`clock_ahead_not_proved`), and so is a right clock after the computer slept |
| The app started again, the device stayed on | The same. On Windows only until the user signs out | The same as in the next row, also for a second tab and after a reload |
| The device started again, no new trusted time | A clock before the earliest possible time is found (`clock_behind`). Each other clock, also a right one, is `unknown` (`not_verified_since_reboot`). A Mac also counts the time when it was off | The same, with no time when the page was closed |

- **When it checks:** at a scan, at each new trusted time, and when the app comes back from the background. When its
  window only lost the focus, it checks only if the app is blocked or the last scan started 30 seconds ago or earlier. There is no live
  listener, and no check on the way to the background as on a phone.
- **A slow computer.** On a desktop the file, the registry and the identifiers are read in a helper isolate, so the
  window does not wait. A disk or a system service that does not answer before `scanTimeout` gives `unknown`
  (`scan_timeout`). The run of the app that got the trusted time needs no file: it gives its normal answer after half
  of `scanTimeout`. The package never starts a second read while the first one still runs.
- **A computer or virtual machine that pauses.** When its timer stops, a right clock looks ahead (`clock_ahead`).
  Windows can also set an old time after a start with no network (`clock_behind`). A new trusted time corrects
  the first one, the network time the second one.
- **Which app owns the record.** Two apps with the same identifier share one: the bundle identifier (macOS), the
  application identifier of the GTK runner (Linux), the package family name of an MSIX app (Windows), or the
  `<base href>` folder on one web site. So do not keep an identifier from an example. An app with no such
  identifier, as most Windows apps, uses a hash of the path of its program. When it moves, also in an update
  that puts the version in the path, the record is lost and the check is `notSupported` until the next trusted
  time.

### What is not found

- **After a restart of the device with no network, a clock that is ahead.** The device cannot know
  how long it was off. A clock that is behind, but after the earliest possible time, is not found too.
- **A clock that goes slowly.** A user can restart the device each day and set the clock to the earliest
  possible time. Then only the time in which the device was on counts, up to the last check. To keep this
  time new, the check also runs when the app goes to the background.
- **A change of the time zone alone.** It is `clean`, because the clock itself is right. But the local date can
  move by one day. Calculate days in UTC or in one fixed zone, never in the zone of the device.
- **A clock that was changed and corrected before the check.** Check at the moment of the action, not only at
  the start of the app.
- **A lost trusted time.** On Android it is lost when the user clears the data of the app. On iOS the Keychain
  item normally stays when the app is removed, but the system does not promise it. On desktop and web the user
  can delete it, and Safari deletes it after 7 days without use. The check is then `notSupported`.

**What your app should do:** for a trial, an expiry or a daily reward, read each answer that is not `clean` as
"the time is not proved". Then ask for one contact with your server, or permit only a few such starts. On iOS an
honest user with no network gets this answer after each restart of the app, so permit more of them there:

```dart
final results = await RuntimeGuard.instance.scan(); // at the moment of the action
final isTimeProved = results.any((r) => r.threat == Threat.timeSpoofing && r.state == CheckState.clean);
if (!isTimeProved) {
  // Ask your server for the time. With no network, permit a limited number of starts.
}
```

Do not put `Threat.timeSpoofing` in `unknownIsThreat` for this: it blocks each honest user before the first
trusted time, after a restart of the device and, on iOS, after a restart of the app. How to give a good
server time: see [Network and storage](network-and-storage.md#a-server-time-for-timespoofing).

On desktop and web, `trustedNow()` gives the earliest possible real time also when the answer is not `clean`. It has
[two rules](network-and-storage.md#the-time-for-an-expiry-or-an-unlock-date) for an expiry and for an unlock date. On
Android and iOS it is always empty in this version.

**Honest users who can get an alarm:**

- **Empty battery.** The clock can start at an old date, so `clock_behind`, `clock_before_build` or, on
  iOS, `clock_ahead` can show. They are weak, so nothing is blocked, unless `Threat.timeSpoofing` is in
  `strictThreats`. Do not accuse the user. A good text is: "The date of this device is not correct. Set the
  date, or connect to the internet." The default text of the block screen names only the automatic setting,
  which needs a network.
- **A phone that did not get the network time yet.** Check again after 1 to 2 minutes, before a hard action.
- **A clock that the user set by hand to correct a wrong time zone.** A good text is: "Turn on the automatic
  time zone."
- **A wrong server time.** It makes each right clock wrong, for all users at once. A time that your app gives
  some minutes late does the same for one user (`clock_skew`, strong): `updateTrustedTime` refuses such a time,
  `setTrustedTime` cannot. It stays on the device until the next trusted time, also after a restart of the app. A new
  trusted time always replaces the old one.
- **A device timer that stops,** for example in a paused emulator or virtual machine. A right clock then looks
  ahead (`clock_skew`, strong). A new trusted time clears it.

## Checks for desktop and web

The rules for the checks of `WindowsGuardConfig`, `MacosGuardConfig`, `LinuxGuardConfig` and `WebGuardConfig`. For the
ones of a page, see [Web](web.md).

- **Nothing blocks before you raise a key.** Each reason that starts with `win_`, `mac_`, `linux_` or `web_` is
  weak, `strictThreats` does not count for it, and an `unknown` result does not block.
- **Two exceptions, as before:**
  - `dart_not_obfuscated` is strong on desktop. A desktop build without `--obfuscate` is a threat when
    `obfuscationIssues` is selected.
  - `timeSpoofing` in `unknownIsThreat` can block. On web it is `unknown` for an honest user after each load of the
    page, until the next trusted time. `strictThreats` also counts for its reasons.
- **A failed read is `unknown` and never `clean`.** A missing library of the system and a refused read take only the
  result of their own check. But Dart cannot catch a crash in native code.
- **The time limit ends the wait and not the read.** Dart cannot stop a call of the system. The package does not
  start the same read again while it still runs. When the user closes the app while a read hangs, the window goes away,
  but the process stays until the system answers. The close action of the package waits one second for the read and then
  ends the process.
- **The reads of a desktop wait for each other.** A read that hangs, for example on a network disk that is gone, stops the
  next ones for 5 seconds at most. When four reads hang at the same time, the others give `unknown` (`scan_timeout`) until
  one of them ends.
- `FakeRuntimeGuard` for your tests uses the rules of a phone, also in a test for desktop: `unknownIsThreat` counts
  for each check there.
- **A person with your files can remove a check from them.** `appIntegrity` on a desktop finds a copy that somebody
  signed again or damaged, and not a skilled attacker.
- **`appIntegrity` on Windows, for an app that is not an MSIX package,** checks only the `.exe`. Your Dart code
  (`data\app.so`), the libraries and the assets have no such seal: a clean result says it with `win_only_exe_checked`. It
  compares the name in the certificate and not the certificate. It asks no server, so a certificate that was withdrawn
  is not found. A computer that does not trust the certificate gives `unknown` for your own name.
- **`appIntegrity` on Windows, for an MSIX package,** compares only the package family name. In the developer mode of
  Windows, a person can start a changed copy from a folder with your manifest: it has your family name and no signature, and
  the check is clean. `installSource()` gives `development` for it, so `allowedSources` finds it. A changed package that
  somebody signs again with a certificate of the same subject also keeps the name, on a computer that trusts this
  certificate. The check is then clean, and `allowedSources` finds it only when `packageFile` is not permitted.
- **`unofficialStore` on Windows** reports each copy that is not an MSIX package (`win_source_not_allowed:no_package`),
  because you gave a list of sources.
- **`appIntegrity` on macOS** compares the certificate of the running program. It asks no server. `developerId` as the
  source says who signed the app and not where the user got it.
- **`checkFiles` on macOS** compares only `App.framework`: the Dart code and the assets. It does not see the Flutter
  engine, the plugins, a file that somebody only added, or older files of your own team. It says "changed" only after a
  second scan one minute later or more, and then keeps the answer. An app with no Apple team has nothing to compare, and
  a copy from the App Store or TestFlight stays `unknown`.
- **`appIntegrity` and `unofficialStore` on Linux** read values that the user can change, and a copy that keeps the name of
  the package is clean. Linux has no signature of a running app.
- **`clean` for `hooks` on a desktop means that no known sign was found, and not that no tool is there.** A tool with
  another file name passes on Linux. The names are the ones of Frida: other tools are not looked for. On Linux, Frida can
  also hide its threads, so the libraries are the main read, and `debug` sees only a tool that stays attached.
- **`hooks` on Windows** also reports a library in the memory that Windows did not load, with any name. A tool that removes
  the header of its library, or that writes only small pieces of code, passes. A library that Windows mapped from its file
  but that is not in the list of the loaded libraries passes too. A security program or a copy protection
  can put such a library into an honest app, so read the reports before you raise `win_unlisted_library`.
- **`hooks` on Windows** does not read the threads. A list of all threads of the computer looks like the work of a
  harmful program to an antivirus product.
- **`hooks` on macOS** reports each library that is not from the app and not from macOS, also an honest one: an audio
  plug-in, an input method, a printer driver, a tool of a company. `mac_unnamed_executable_memory` runs only in a release
  build on Apple silicon, and an app with its own script compiler has this sign too. A tool that uses the file name of
  your program or a name of `allowedLibraries` passes. When somebody moves or replaces the running app, the answer stays
  `clean`.
- **`debug` on Windows** asks only `IsDebuggerPresent`. A debugger can change this answer with one write. It does not see
  a debugger that came and went between two scans, and no kernel debugger.
- **`debug` on macOS** also has `mac_was_debugged`, which stays until the app ends. An app that itself debugs another
  program gets it too. After somebody deletes or replaces the files of the running app, for example an update, the answer
  can be `unknown`, because macOS then does not tell if a debugger was there.
- **`debug` on Linux** sees only a process that traces the app at the moment of the scan. An honest crash tool can do that
  too. In a Flatpak or another container the answer is `notSupported`, because Linux hides the debugger there.
- **`privilegedAccess` on a desktop is about the app and not about the user.** Clean means that the app itself has no
  administrator rights. The user can still be an administrator, and most are. On macOS it does not read if System
  Integrity Protection is on, and a clean result says it with `mac_sip_not_checked`.
- **Never block for `simulator` alone on a desktop.** Cloud computers, Windows on a Mac and the computers of many
  companies are virtual machines. A virtual machine that hides its name is not found.
  The name Oracle Corporation alone is no sign, because real servers of Oracle also have it. Many Linux computers with an ARM
  processor have no name of the hardware, and there the answer is `notSupported`.
- **`systemVPN` on a desktop asks only for the main way to the internet.** It does not find a VPN that takes only a part of
  the traffic (split tunnel), IPsec with no interface of its own, a VPN in the router, or a VPN inside one program, as a
  browser has it. On macOS a VPN that adds its own routes and leaves the main interface as it is can also be missing.
  On Linux it knows only WireGuard and TUN, so a VPN with PPP (L2TP, PPTP) is not found.
  **On Windows, a VPN program whose adapter has the type Ethernet, for example Cisco AnyConnect or GlobalProtect, is not
  found, and the answer is `clean`.** Normal network cards and Hyper-V have the same type.
  On Windows, and probably on macOS, a PPPoE connection at home looks like a VPN. That is only for a computer that
  makes the connection itself, not for one behind a router. A computer with no network is `unknown`.
- **`proxy` on Windows and macOS reads the setting, and Dart does not use it.** `HttpClient` of `dart:io` reads only
  environment variables. On macOS a proxy that is only in these variables gives `clean`.
  So the sign says something about a browser and native plugins, and a tool that changes the
  traffic in another way is not found. Windows gives the same answer for a user with no settings and for a failed read
  of the user, so `clean` there can also be a failed read. On Linux only the environment of the app is read, and not the
  setting of the desktop.
- **`unsecureWifi` works on macOS only.** `mac_wifi_unavailable` also comes for a Mac with no Wi-Fi, and in
  an App Sandbox with no right `com.apple.security.network.client`. When you raise `mac_open_network` or
  `mac_wep_network` to block, a user who then turns the Wi-Fi off and uses a cable gets this `unknown`, so the block screen
  stays until the Mac joins a protected Wi-Fi or the app starts again. `dismiss(Threat.unsecureWifi)` ends it too.
- **`passcode` on macOS** says that the account has a password, and not that the screen locks after some time.
- **`deviceBinding` on a desktop finds app data from another computer, and only with its record.** The record is a plain file
  in the app data. **Who deletes this file gets `clean`,** and so does a person who copies the app data and leaves the file
  out. On Windows it is in `%LOCALAPPDATA%`: a plugin can keep its data in `%APPDATA%`, and a copy of only that folder
  gives no sign. A person who knows the form of the file can also write a new one.
- **`deviceBinding` for an app with no identifier in the system:** each Windows app that is not an MSIX package has its
  record under a hash of the path of its program. When the program is in another folder on the new computer, for example
  below another user name, or when an update puts the version into the path, the old record is not read and the answer is
  `clean`.
- **Honest users get the sign of `deviceBinding` on a desktop too:** a new Mac with Migration Assistant, a new PC with the
  old home folder, a backup on another computer, a Mac with a new logic board, a new installation of Windows or Linux with
  the old data. So report it, ask the user to sign in again, and then call `resetDeviceBinding()`. A new install of the app
  does not help the user, because the file stays.
- **When more than one computer uses the same home folder,** for example on the network of a school or a company, the sign
  of `deviceBinding` comes at each change of the computer, and `resetDeviceBinding()` does not end it. Use only `report`
  there, and do not ask for a new sign-in each time.
- **`deviceBinding` on a desktop gives no sign between two users of one computer,** and between computers from one disk
  image with the same identifier. Two containers can have the same one too.
- **`bootloader` on Windows** reads how Windows tests the signatures of drivers. Secure Boot is not a part of it. A
  changed system can give a false answer.
- **`malware` on Windows and macOS** finds only the names of your own list `watchedPrograms`, and only a program that runs
  at the moment of the scan. On Windows a service counts too, and a program of another person who is signed in at the same
  time does not. Somebody who renames the file passes. A program with the same name can be another one.
- **No desktop refuses a debugger with this package.** On Windows this can stop Narrator and other tools for people with
  a disability, on Linux it can break the file dialog, and on macOS the refused debugger itself can crash. The Hardened
  Runtime of macOS does it better.
- **On web the visitor can change each answer.** Only `appIntegrity` can be `clean`, and an attacker who prepares a copy
  of your site can remove the check from it. `automation`, `debug` and `obfuscationIssues` tell what they see and never
  say that all is good.
- **`automation` on Windows, macOS and Linux** does not exist. A desktop has no honest sign for it: a screen reader, a
  keyboard on the screen, a password manager and a remote help program use the same way as a test tool or an AI agent.
- **A frame on web** with the `sandbox` attribute hides its address (`web_address_hidden`, `unknown`). A browser with no
  list of the parent pages, for example an older Firefox, tells only that the page is in a frame, and not of which site.
  With a list of permitted sites the result is then `unknown` (`web_frame_not_readable`).

## Protections

- **`setOverlayWindowsBlocked(true)`** also turns on a filter of Android 14 and later that hides the content
  of the app from each accessibility service that is not an assistive tool. A password manager or another
  honest service can then stop to work in the app. The system connects the two functions, not this package.
- **`setScreenControlBlocked(true)`** hides the content from such services and refuses their accessibility
  actions. It does not stop touches that a service injects at a place on the screen: before Android 16 the
  system has no such filter, and in Android 16 the filter depends on a switch of the system.
- **`setScreenCaptureBlocked`** has no effect on iOS, macOS, Linux and web: these systems have no public call for it.
- **`setScreenCaptureBlocked` on Windows** hides each window of the app also from support staff in a remote session, from
  screen sharing and from a magnifier. So use it only while a secret is on the screen, and give the user a switch to turn
  it off. Microsoft says that the setting [is not a security feature](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-setwindowdisplayaffinity).
  A new window or a native dialog has no block until the next scan or until the app comes back to the front. **In an app
  with one Flutter engine for each window,** for example with `desktop_multi_window`, each engine counts only its own
  secret pages, but the block is for all windows of the process. So the end of a secret page in one window removes the
  block of the other windows. Make the calls only in one window of your app.
- **Keys under the block screen.** The covered page gets no key, also not for the shortcut of a menu. What is above
  `RuntimeGuardScope` still gets them: `MaterialApp.shortcuts`, a handler of `HardwareKeyboard` and a
  `PlatformMenuBar`. Let that code look at `blockingThreats` first.
- **The back action under the block screen** leaves the app, also when the covered page has a `PopScope` that
  stops it. Android can then end the screen of the app, so the user can lose data that is not saved. Two things
  can still get the back action first: a `WidgetsBindingObserver` that your app added before the
  `RuntimeGuardScope`, and the back gesture when the scope is around the `MaterialApp` and the covered app opens a
  page by itself. With the scope around the `MaterialApp`, back on the first page can also end the screen of the
  app after a block, until the app opens or closes a page. So put the scope in `MaterialApp.builder`.
- **The question of your app at the exit is under the block screen too.** When `onExitRequested` waits for a dialog, for
  example "Save your changes?", nobody can answer it, and the window does not close. So look at
  `RuntimeGuard.instance.blockingThreats` first: when it is not empty, save a draft and return `AppExitResponse.exit` with
  no dialog. A block can also come while the question is open.
- **`copySensitive`** gives the system a mark or a time limit. It does not stop an app that can read the
  clipboard, for example a keyboard. On Android the mark only hides the text in the copy preview of Android 13
  and later: the text has no time limit, and the package does not delete it later, because that could delete
  other data of the user.
- **`copySensitive` on Windows and macOS:** the removal is a timer of the app. When the app ends or crashes first, the
  text stays. Call `clearSensitiveCopy()` when your app closes. A sleep of the computer or a window in the background can
  delay the timer. Other programs can read the text until then, and a clipboard program can ignore the marks. On
  Windows the package needs an open window of the app: before the first frame the call copies nothing and gives `false`.
  When a mark cannot be set, the old content of the clipboard is lost too.
- **`RuntimeGuardProtectedKeyboard`** stops also honest programs that read the keys, for example text tools and shortcuts
  of other apps, while the field has the focus. Use it only around password fields.
- **`closeApp: true` on a desktop** ends the app also when the user has data that is not saved. Save it in `beforeClose`,
  or use `blockScreen` and look at the point about the question at the exit above.
- **`closeAddress` on web** leaves the page. It does not end the session on your server, and the visitor can open the app
  again. An address with no `https` or inside the app is ignored, and the block screen stays.
- **`setPrintHidden(true)`** is a style rule of the page. It does not stop a screenshot, and a visitor can remove it.
- **`deviceKey()` works only on web, and it is no proof of a genuine page.** It shows your server that the same browser signs
  again.
  - A script in your page can use the key while the page is open, also when it cannot copy it. So can a browser extension
    and a program that controls the browser.
  - A false client can register a key of its own. The key is only as good as the sign-in where your server saved it.
  - The key is not in a security chip. A copy of the full browser profile can have the key too.
  - Honest users lose the key. Safari [deletes the storage of a page](https://webkit.org/tracking-prevention/) after 7
    days with no use of the site, except for an app on the Home Screen. A private window loses it at its end, and the
    user can clear the site data. So a lost key means "sign in again" and never "attack".
  - Two apps on one host in the same folder of `<base href>` share a key with the same name. Each script of the site can
    also delete the key, or save a key that it knows under the same name before the sign-in.
  - After `deleteDeviceKey()`, a tab that has the key open can still sign until its page closes. So end the session on the
    server first.
- **`acrossTabs: true`** trusts a time in `localStorage` that each script of the site and the visitor can change, so it can
  only help an honest user. A time in the future does not count. When the browser refuses the storage, each tab counts
  alone. A tab writes the time at most each 5 seconds, so another tab can time out up to 5 seconds
  early. Use the same `timeout` in each tab: a pause is only found when it is longer than the `timeout` of the tab that
  is used.
- **`hardenProcess()` on Windows** cannot be undone. A plugin that finds its library through `PATH` or in the current folder
  stops to work. A library in the folder of the app still loads, so a user must not be able to write in that folder. The
  libraries that Windows opened before `main()` are not checked again. A crash report has less data for your own search.
- **`hardenProcess()` on Linux** only asks the system to keep no memory image after a crash. A crash program can ignore the
  limit, and the administrator can still read the memory of the app. Programs that the app starts get the limit too.
- **`protectFile()`** does not encrypt. Each program of the same user and the administrator can still read the file. A copy
  of the file gets its own rights. On Windows it does nothing and returns `false`. It also returns `false` on a disk that
  keeps no owner or no rights for its files, for example many USB sticks and external disks: other users can open the file
  there. A network folder can say that it has the rights when its server does not use them.
- **`coverWhenInactive`** is not a lock, and it does not stop a screenshot of the active window. The system can take its
  picture of a window or a tab before the cover shows. It also comes for an honest user who reads the app next to another
  window, and during a file dialog. On web it does not come when the user clicks into a frame of the page, for example a
  payment form, also when the user then goes to another window.
- **`lockWithSystem`** works only on Windows. The package asks Windows each 2 seconds, so the app can be open for a few
  seconds after the lock. Use it together with `timeout`, because Windows can give no answer.
- **`RuntimeGuardSecrets`:** the key of the hidden values is in the same file. `binding` and `toolCheck`
  protect the use of the values in the app, not the file. See [Hidden values](hidden-values.md).
