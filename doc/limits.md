# Limits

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
  An error of the keystore reports `unknown` (`device_key_unavailable`). On Android 11 and earlier the
  system can report an error as "not found", so the check first proves that the keystore works and
  then reads the key again. An error at exactly that second read can still look like a missing key.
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
  one of each store, and with a key change the old one and the new one (see the next point).
- **`appIntegrity`** on Android: which certificate the app sees is not always the one that you sign
  with. Put all of these in `signingCertificateHashes`, or the check reports your own users:
  - With Play App Signing, Google signs the app for the user with the app signing key. The upload
    key is a different key. Use the app signing key certificate from the Play Console.
  - A key change (APK Signature Scheme v3.1) gives the new certificate to Android 13 and later, and
    the old one to Android 9 to 12. The package accepts a match on any certificate of the history of
    the app, so give both.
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
- **`appIntegrity`** on iOS reads the App ID prefix. It is the Team ID for all apps but some old ones,
  which have their own prefix: for such an app, put that prefix in `teamIds`. A simulator build with
  no signature gives `unknown` when `teamIds` is set. A value in `teamIds` with a wrong form gives
  `unknown` (`bad_team_id_configuration`).
- **`appReinstalled`:** a development install can also change the identifier. The user gets a new
  identifier only when no other app of the same vendor stays on the device.
- **`hooks`** on Android: the default port, the thread names and the socket name of an
  instrumentation server are weak signs. Its changed builds give them other names, and a thread
  name such as `gmain` is also in apps that use the same base library. So the package uses the
  thread names that only the tool has, and no port check.
- **`hooks`** on Android: an agent that removes its known texts from memory is not found by the
  memory search. When the native library of the package does not load, a check with no sign
  reports `unknown` (`native_library_not_loaded`), because 4 of its signs did not run.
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
  mismatch. The signs need the native library of the package, and `library_count_mismatch` needs
  Android 11 or later. Tested with Vector 2.2 in the root lab: `library_from_memory_file` with the
  Zygisk of Magisk, `library_outside_loader` with the own loader of Zygisk Next.
  `library_count_mismatch` did not fire with these tools. An app that knows that none of its parts
  loads a library from memory can make the first 2 strong with `reasonStrengths`, after a time in
  `report`.
- **Not possible on iOS with a public interface:** the Developer Mode setting, and blocking of
  screenshots or recordings.
- **`devMode`** on iOS: a computer mounts the developer disk image before it can debug an app or
  simulate a location, and a restart of the device removes it. A developer or a tester has the image
  for an honest reason, so use `report`. A system that does not show the folders gives `unknown`
  (`developer_image_unreadable`) or `clean`: this is not tested on a real iPhone.
- **`proxy`:** some mobile carriers set a proxy for their network. That also reports `detected`.
- **`proxy`:** `private_dns_server` is weak, because ad blockers and company devices also set a
  private DNS server. The name of the server is not in the reason: some services put a user
  identifier in it. A DNS change in the router or inside a VPN is not visible.
- **`ongoingCall`:** a voice or video call inside your own app also reports `detected`. On Android, a
  call that the phone answers for the user to filter it (call screening) is not reported.
- **`debug`:** another protection library that traces the app can report `tracer_pid`.
- **`screenRecording`** on Android reports recordings that use the system screen-capture service.
  A recording with `adb screenrecord` is not reported.
- **`hooks`** on iOS reports `detected` for a Release build that Xcode starts with its diagnostic
  libraries. A build from the App Store or TestFlight does not load them.
- **`bootloader`:** a rooted device can change the values that this check reads. Only a server check
  (key attestation or Play Integrity) proves a locked bootloader. A device that gives no boot state,
  for example an emulator, reports `unknown`.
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
- **`malware`:** `watched_app` for a network capture app shows only that the app is installed, not that
  it reads your traffic. Certificate pinning in your app protects the traffic.
- **`malware`:** the check sees only the apps that Android shows to your app. An app with no launcher
  icon is found only when it has an accessibility service and your manifest has the entry for it
  (see [Platform setup](../README.md#platform-setup)). An app with a changed package name is found only by the signer rule or the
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
  When the process does not end, the app stays covered and each scan tries to close it again.
  `beforeClose` does not run again until the threat went away and came back.
  On iOS, Apple says that an app which ends itself looks like a crash to the user, and it
  recommends a message that tells the user the problem. The package ends the process with a
  normal exit on both systems and never with `abort()`: the stores count an abort as a crash,
  and a high crash rate makes Google Play show the app less. No document of Apple or Google says
  how the stores count a normal exit that the app makes itself.
