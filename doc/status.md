# Status

State on 2026-12-25. Read this before you rely on a check.

| Word | Meaning |
|---|---|
| **proven** | The threat was produced on a device and the check reported it. |
| **built** | The code exists and runs clean on the test devices. The threat was not produced yet, so the check is not tested against it. |
| **no** | The package has no such check on this platform. |

Test devices: Android emulators (Android 7, 8, 9, 10, 11, 12, 14 and 17), a real phone with Android 17, a desktop app
player with root on (Android 13), and the iOS 27 simulator. In addition, real phones and iPhones in a cloud
test lab, with an **older version of the code**: see [Cloud test lab](#cloud-test-lab).

Not available: a jailbroken device, an install from a store, a real phone with Magisk, KernelSU or LSPosed
(these are tested in an emulator), a TV, a watch, a car, a headset and a Chromebook.

| Threat | Android | iOS | Tested, and what is open |
|---|---|---|---|
| `privilegedAccess` | proven | built | Android: the `su` program was found on the app player with root on; the real phone is clean. Magisk 31.1 (root lab: an Android 14 emulator with Magisk installed by rootAVD) gives `su_binary`, `magisk_binary`, `root_mount` and the manager app, and `module_mount` with Vector 2.2 as a module. With LSPosed 2.2.3 as a module, also with ReZygisk 1.0.0 or NeoZygisk 2.4, `module_mount` did not fire (2026-12-24). The mount signs give no false sign on the Android 12 and 17 emulators; `system_services_replaced` was not produced in the lab, and `system_certificates_replaced` was not produced: it has unit tests, and it gives no false sign in a release build on the Android 12, 14 and 17 emulators (2026-12-24). With the app on the Magisk DenyList (in the hide mode of Magisk or of Zygisk Next 1.5.3), only the manager app stays. When the user also removes the manager app, the result is clean (see [Limits](limits.md)). Shamiko 1.2.5 does not start with Magisk 31.1 or with Zygisk Next 1.5.3 ("unsupported environment"). KernelSU 3.3.2 (kernel module for the emulator kernel, loaded at boot) and APatch 11307 (patched emulator kernel) give only the manager app (`package:`): both show `su` only to apps that they allow, and with no module they make no mount. With Zygisk Next and Vector as modules, APatch also gives `module_mount` (its mounts have no own device name). The KernelSU device name (`root_mount`) has unit tests only: on the emulator the user part of KernelSU could not reach its kernel module, so no KernelSU module was mounted. KernelSU 1.0.5 gave the same result, and on the Android 17 emulator (16 KB pages) a KernelSU ramdisk does not start. A real phone with KernelSU is needed. Cloud lab: clean on 5 real phones, also on 2 with an unlocked bootloader and no root. iOS: clean on real iPhones, no jailbroken device. |
| `hooks` | proven | built | Android: found with Frida 17.10.1 on a desktop app player with root (Android 13). Attached to the running app and when Frida starts the app, the check reports `frida_memory_marker`, `frida_thread` and `frida_library`; after Frida detaches, the first and the last stay, because its library stays in the process. `frida_pipe` did not fire in these runs. In a release build, Android does not let the app open its own memory file, so the package reads its memory through a small native library (`process_vm_readv`). Release build in the root lab (Android 14, Frida 17.10.1): when Frida starts the app and when it attaches, the check reports `frida_memory_marker`, `frida_thread` and `frida_library`; after Frida detaches, these signs go away. Florida 17.9.1, a fork of Frida that gives its threads random names and its library no name, gives only `frida_memory_marker`, when it starts the app and when it attaches. A clean release build gives `clean` on the Android 12 emulator and on a real phone (Android 17, arm64), where the native library loads. Without the native library (for example a CPU type with no build), a check with no sign reports `unknown` (`native_library_not_loaded`). With the Frida server on and not attached, and on all other devices, the result is clean. Frida Gadget 17.10.1 and the Florida gadget 17.9.1 as a library inside a changed copy of the release app (renamed, loaded at start, script mode; Android 12 emulator): the check reports `frida_memory_marker` and `frida_thread`. The memory scan also reads the read-only memory of the files in the folder of the app, where the gadget is, so a gadget that renames its threads is still found. A text that is only in a file of the app now has the name `frida_marker_in_app_file`: see the next test. The memory map shows only the app file, not the library name, so `frida_library` does not fire. Tests with Frida 17.32.3 (release build, Android 14 emulator, 2026-12-24): when Frida starts the app, when it attaches, and when a script stays in the app after Frida leaves, the check reports `frida_memory_marker`, `frida_thread`, `frida_library` and the weak `library_outside_loader`. `frida_pipe` did not fire. With the server on and not attached, and after a normal detach, the result is clean. Frida Gadget 17.32.3 in a changed copy of the example app (built again with code that loads the gadget, not made with a patch tool), signed with another key: script mode gives `frida_marker_in_app_file` and `frida_thread`; listen mode gave only `frida_marker_in_app_file`, because no script runs. The thread `frida-gadget` is there in listen mode, so names that start with `frida-` now count for `frida_thread`, and it fires in this mode too. `appIntegrity` gives `signing_certificate` and `app_file_certificate` for each changed copy. With this new name rule, a clean release build gives `clean` on the Android 12, 14 and 17 emulators. iOS: not tested with Frida, clean on real iPhones. `loose_library`, `security_function_replaced` and `system_code_changed` are newer and not tested on an iPhone: the first has unit tests only, the second finds a method that a test replaces on the simulator, and the third finds a system code page that a test changes on the simulator. In the root lab (Magisk 31.1, Android 14 emulator), Vector 2.2 (a current fork of LSPosed) gives `runtime_compiler_replaced`; with a module set for the app it also gives `unnamed_executable_memory`, and under Zygisk Next 1.5.3 also `hook_framework_library`. When root is hidden from the app (Zygisk Next unmount mode, manager app removed) and the module stays on, `unnamed_executable_memory` still fires. `xposed_bridge_class` did not fire, because Vector gives its classes other names. Executable memory from a memory file with an empty name (`unnamed_executable_memory`, where some hook engines keep their code) is proven with a test that makes such memory on Android 12, on Android 17 and on a real phone, and with Vector 2.2 in the root lab. The 3 signs of the library list (`library_count_mismatch`, `library_from_memory_file`, `library_outside_loader`): a clean debug app has none of them on a real phone (Android 17: 483 libraries in the list, and the counters of the loader say 483), on the Android 12 emulator (309 and 309) and on the Android 17 emulator with 16 KB pages (380 and 380). `library_outside_loader` is proven with a test that makes such memory, on these 3 devices. Release build in the root lab (Android 14, Magisk 31.1, Vector 2.2, one module set for the app, 2026-12-23): with the Zygisk of Magisk, `library_from_memory_file` fires together with `runtime_compiler_replaced`. With Zygisk Next 1.5.3 that hides root (unmount), `hook_framework_library` fires. With Zygisk Next that also uses its own loader and anonymous memory, only `library_outside_loader` fires, also after the root manager app is removed and `privilegedAccess` is clean. The same setup with the module off is clean, and Zygisk with no module is clean. `unnamed_executable_memory` did not fire with this module. `library_count_mismatch` has unit tests only: it did not fire with these tools. **LSPosed 2.2.3** (Android 14 emulator, Magisk 31.1, 2026-12-24) with an own harmless module that hooked one method of the app: with the Zygisk of Magisk, only the weak `library_from_memory_file` fires, in 3 of 3 scans. With ReZygisk 1.0.0 and with NeoZygisk 2.4, `hooks` is **clean** while the hook runs, in 2 of 2 starts each. `unnamed_executable_memory`, `runtime_compiler_replaced`, `xposed_bridge_class`, `hook_framework_library`, `library_outside_loader` and `library_count_mismatch` did not fire in these runs. With LSPosed on and no module set for the app, `hooks` is clean. The clean runs between the tests gave no sign. **`system_code_changed`** (newer than these runs): the same LSPosed with ReZygisk 1.0.0 and a module that hooks the app gives `system_code_changed:libart.so` in 3 of 3 starts; the hook changes 10 pages of the code of the runtime. On 2026-12-25 it was also found with NeoZygisk 2.4, in 3 of 3 starts. With the module turned off, `hooks` is `clean` with each of the two loaders, in 2 of 2 starts each. On an overloaded computer one start gave `unknown` (`scan_timeout`), not `clean`. A clean release build has no such sign on a real phone (Android 17) and in the root lab with no hook in the app. A test that changes one byte of the code of `libc.so` in its own process is found on Android 12, on Android 17 with 16 KB pages and on the real phone, and the sign goes away when the byte is back. |
| `debug` | proven | built | Android: a debuggable build is found, a release build is clean. An attached native debugger is not tested. |
| `simulator` | proven | proven | Android: found on 3 emulator versions and on the app player, which shows the build values of a real phone. The signs of LDPlayer, Nox, MuMu and Genymotion are from public sources and are not tested on those players. MEmu has no sign. iOS: found on the simulator. Also built from public documents and not tested: the system feature of Google Play Games on a computer, and system properties of a cloud phone service and of the container system that such services use. |
| `appIntegrity` | proven | built | Android: with the real certificate of the test build the result is `clean`, and with a different certificate both reads report it (Android 12 and 17 emulators). The secrets binding uses the same check: in a release build on the app player (Android 13), `enforce` with the real certificate opens the values, and with a wrong certificate gives no value; `report` opens them and shows `detected`. A copy of the example app that was built again with Frida Gadget and signed with another key gives `signing_certificate` and `app_file_certificate` (Android 14 emulator, 2026-12-24). Not tested with a copy from a patch tool, or with a tool that gives a false certificate. The new sign `app_file_in_data_folder` has unit tests only: an unchanged release app on the Android 12 emulator gives `clean` with the real certificate, and no test with a patch tool was made (the lab step needs a person). `attested_package_name` and `attested_certificate` have unit tests only. iOS: never run with a list of expected values on a device. |
| `unofficialStore` | proven | proven | Android: an install with `adb` is found (Android 12 and 17). A store name that a tool wrote with `adb install -i` is found on Android 17, and since 0.3.0 also on Android 11 to 16 (app player, Android 13: `installer_of_record_only`). An install from a store is not tested. iOS: a development build on real iPhones (iOS 18 and 26) reports `provisioning_profile` and `other_distribution`. An install from the App Store or TestFlight is not tested. The result on a Mac is tested with unit tests only. |
| `obfuscationIssues` | proven | proven | Found in a debug build. Android: clean in an obfuscated release build. iOS: a release build with no obfuscation is found on real iPhones. An obfuscated one is not tested. |
| `deviceBinding` | proven | proven | Moved app data is found and accepted again after the reset call. iOS: on the simulator only; clean on real iPhones. |
| `secureHardwareNotAvailable` | proven | built | Android: found on emulators, clean on the real phone. iOS: clean on real iPhones. |
| `systemVPN` | built | built | No VPN test. iOS is a heuristic; clean on real iPhones with no VPN. |
| `proxy` | proven | built | Android: a system proxy is found and cleared. A certificate authority in the user store is found (`user_certificate`) and cleared after its removal (app player with root, Android 13, 2026-12-12). A private DNS server with a fixed name is found (`private_dns_server`) and cleared after the setting is removed (Android 12 emulator, 2026-12-23). It also fires on a normal phone of a user with a private DNS server, so it is weak. |
| `unsecureWifi` | proven | built | Android: an open network is found. A network with weak security is not tested. |
| `devMode` | proven | proven | Android: found on the real phone. The app player hides the setting. On Android 17 and later a setting that reads as off gives `unknown`, see [Limits](limits.md). iOS: the mounted developer image is found on real iPhones with iOS 18 and 26 (`developer_image_mounted`). `notSupported` on the simulator and on a Mac. |
| `adbEnabled` | proven | no | USB and wireless debugging found on the real phone. The app player hides the setting. On Android 17 and later a setting that reads as off gives `unknown`, see [Limits](limits.md). |
| `screenshot` | proven | built | Android 14 and later. |
| `screenRecording` | built | built | Not confirmed on a device. |
| `ongoingCall` | proven | built | Real calls on the real phone: found when the app opens during the call, cleared after the call ends, and nothing is reported while the app is in the background. An incoming call on an emulator is found and cleared. An internet call (for example in a chat app) is not tested. iOS: clean on real iPhones with no call; a call is not tested. |
| `timeSpoofing` | proven | built | Android: the rule and the saved file have unit tests, also with random honest histories. Release build on the Android 12, 14 and 17 emulators (2026-12-24, default tolerance, times from the clock of the computer): a clock 2 hours or 7 minutes ahead or behind gives `clock_skew` after a restart of the app, 2 hours also live while it runs, and `clean` when the clock is right again. A clock 5 minutes ahead, automatic time off alone and a change of the time zone, live and after a restart of the app, stay `clean`. After a restart of the emulator, a right clock gives `not_verified_since_reboot`. With no saved time (on Android 12 and 17 also after the app data was cleared), a right clock gives `no_trusted_time` and the year 2020 gives `clock_before_build`. A normal app can read the boot identifier on all 3. On Android 12 and 17 only: after a restart of the emulator, a clock 1 hour behind gives `clock_behind`, a clock 3 days ahead gives `not_verified_since_reboot`, and a new trusted time gives `clean` and `clock_skew` again. On Android 17 only: a restart where the device timer is already higher than the saved one, a broken file, a clock change while the app is in the background, and the save on the way to the background. The emulators had a network, and no Android below 12 was available. iOS: the rule has the same unit tests, and the clocks and the Keychain item work on the simulator. On iOS the check on the way to the background has Dart tests only. **Not tested on a phone or an iPhone:** one night of sleep (does the device timer count all of it?), a changed clock after a restart of the app, a restart of the device with no network, an empty battery, an app that the system stops in the background, and a device that is still locked after its start. Also open: if phones of all makers let an app read the boot identifier. Before you block for `clock_skew`, use `report` first. **Desktop and web:** the rule has the same unit tests and random honest histories for each system. macOS: a sandboxed release build on one Mac (macOS 27.3) gave `clean`, `clock_behind` and `clock_ahead` for right and wrong trusted times, also at the next start; the clock itself was not changed. Web: tests in a Chromium browser as JavaScript and as WebAssembly. The code for Windows and Linux was compared with the official documents, and the same cases passed on the GitHub runners for Windows (x64 and Arm64) and Linux, see [Desktop and web](#desktop-and-web). `updateTrustedTime` and `trustedNow` have unit tests and the same random histories: the real time is always between the two ends. On Android and iOS, `updateTrustedTime` has Dart tests only and `trustedNow` is always empty. Not tested: sleep, a restart, Fast Startup, MSIX, Flatpak, Snap, Safari and Firefox. |
| `locationSpoofing` | proven | proven | Android: found with a real fake GPS app on the real phone (mock mark, selected mock app, replaced satellite provider) and on the emulator; a real satellite fix is clean. iOS: a simulated location is found on the iOS 27 simulator only (`simctl location`, 2026-12-24). A fixed position gives `simulated_location` and `simulated_values`. A moving route has a speed and gives only `simulated_location`. The location of the delegate and the stored location that the package reads both have the system mark, also when no code of the app asked for a location before. After the simulated position is cleared, the result is `unknown` (`no_recent_location`). This does not prove the same for a real iPhone: one developer reports a stored location that lost the mark. No tool and no simulated location was tested on a real iPhone. The accessory mark is tested on the mark object only: no test device can make an accessory location. The hook self-test of the location classes is proven by a test on iOS only. An app-cloning host is found by its location service, also when the host gives the real position: with Dual Space 6.0.8 from Google Play the check reports `location_service_replaced`, and with the open-source host NewBlackbox 2.0 it reports `location_service_replaced` and `passive_provider_missing` (both on a desktop app player, Android 13). In the root lab (Android 14 emulator, Magisk 31.1), the Xposed module GpsSetter 1.2.10 on Vector 2.2 gives `location_class_hooked`, also when root is hidden from the app. These signs and `location_creation_time_invalid` give no false sign on the real phone and on the Android 12 and 17 emulators, with a real fix. `location_creation_time_invalid` is built from the source code of the hosts and was not produced in a test. On a desktop app player (BlueStacks Air) the self-test reports `location_class_hooked`: its system hides the mock mark from the old method. See [Limits](limits.md) for the methods that leave no sign. |
| `automation` | proven | built | Android: `test_harness` is found on 3 real phones of a cloud test lab. No Appium run. iOS: a test tool that drives the app from another process gives no sign, so the result was clean in the cloud lab. |
| `riskyAccessibilityService` | built | no | No test service. The list of accepted apps and the compare with the system setting have unit tests only. |
| `bootloader` | proven | no | Clean on the real phone with a locked bootloader. Found on 2 real phones with an unlocked bootloader (Android 9 and 11, cloud lab). The hash of the started system is equal in both sources on the real phone (Android 17), so the compare of `boot_hash_mismatch` runs there; a wrong hash has unit tests only. A locked phone with another system is not tested. The list of trusted boot keys has unit tests only. The app player reports a locked state. |
| `passcode` | proven | proven | A device with no screen lock is found, also on real iPhones. The answer `notSupported` for a TV has unit tests only. |
| `multiInstance` | proven | built | Android: found with 2 real cloning hosts on a desktop app player (Android 13). Dual Space 6.0.8 from Google Play (closed source): `data_folder_outside_app`, `host_screen_starter` with a class of the VirtualApp family, and `host_environment_variable`. NewBlackbox 2.0 (open source): `data_folder_outside_app` and `host_screen_starter` with the class of the host. Clean on the real phone and with a normal install on the same app player. Parallel Space did not start on the app player. Other hosts of the stores and the clone profile are not tested. iOS: the rules come from the source code of LiveContainer and have unit tests only. Not tested with LiveContainer or with an install on a real iPhone. |
| `malware` | proven | no | An app from the blocklist is found. An app of `watchedPackageNames` is found and is not a threat (Android 12 emulator). The permission rule and the signer rule have unit tests only. |
| `appReinstalled` | no | built | A changed identifier is not tested. Clean on real iPhones. |

The window protections for Android (2026-12-24, emulators): with `setScreenCaptureBlocked` the window has the secure
flag on Android 12 and 17, and on Android 12 the system then gives no screenshot. With `setOverlayWindowsBlocked` the
window has the flag that hides windows of other apps, on Android 12 and 17. Both flags go away when the call turns them
off. `setScreenControlBlocked` gives `false` on Android 7, 8, 9, 10, 11 and 12 and `true` on Android 17; not tested with an
accessibility service. `copySensitive` puts the text on the clipboard on Android 7, 8, 9, 10, 11, 12 and 17; the preview that hides it was not
looked at. On iOS, the text and the
expiry of `copySensitive` are tested on the simulator, not the limit to one device. The back action under the
block screen has widget tests and was tested in a release build on the Android 12 and 17 emulators, with the
back button and with the back gesture: it leaves the app, and the page below does not close. It was not
tested on a phone. The actions `blockScreen` and `close` work
on devices. Android 7.0, 8.0, 9, 10 and 11 (emulators, 2026-12-24 and 25): all checks answer in less than 0.5 seconds, `hooks` and `multiInstance` are clean, and
a changed certificate is found. Also not tested on a device: iOS 13 to 17, the present code
on a real iPhone (the cloud lab had an older version), a phone with 16 KB pages that copies an old library, a
native app that keeps its window after the Flutter page, the
registration of the location listener after a late location permission, and a `start()` that runs
while the app is in the background.

## Desktop and web

Windows, macOS and Linux have these system checks: `appIntegrity` and `unofficialStore`, see
[the own copy](#who-signed-the-app-and-where-it-is-from),
[`debug` and `hooks`](#debugger-and-hook-tools-on-desktop), and
[the computer and its network](#computer-and-network-on-desktop), and
[`deviceBinding`](#device-id-and-copied-app-data-on-desktop) with `deviceId()`. [Web](#web) has 4 too. The desktop also has the time check and the
[protections](#protections-on-desktop-and-web).
"The GitHub runners" are `macos-26`, `windows-2025` (x64), `windows-11-arm` and `ubuntu-24.04`. All jobs passed there on
2026-12-25 at commit `3d974a3`, with all parts below. A runner is no normal computer: it is a virtual machine
with an administrator and no person at its screen.

| Part | Tested | Not tested |
|---|---|---|
| Rules: no block with the strictest configuration for phones, with and without a system configuration, and a block after one raised key | Unit tests with false checks for each system, in the Dart VM and in a Chromium browser as JavaScript and as WebAssembly | A real check with a raised key ran only in one Chromium browser, see [Web](#web) |
| Start of a real app, 4 cases (`tool/start_app`) | macOS 27.3 on one Mac with Apple silicon: release build with the App Sandbox and without it. Nothing blocked, and 1,000 scans gave the same answers. `start()` with all checks took 12 to 152 ms and one scan 1 to 11 ms, the long times on a busy Mac. The same 4 cases passed on the GitHub runners, also with the x64 app on Windows Arm64 | A normal computer with Windows or Linux |
| Code of a check that the app does not configure | Release builds for macOS and for web (JavaScript and WebAssembly) with a planted name in each check class: the name of the own system was in the file with the four configurations, and not without them. The names of the other systems were never in it | The same search in a Windows and a Linux build |
| Native base for macOS (memory, texts, values, frameworks) | Unit tests on the same Mac | An Intel Mac, macOS 26 and earlier. The memory tools below saw only the parts that the time check uses |
| Native base for Windows (memory, texts, libraries by full path). The clock check uses it | Compared with the official documents. The unit tests passed on both Windows runners | A normal Windows computer |
| Slow reads in a helper isolate | Unit tests with a read that sleeps, on the same Mac | With a real slow read of a system |
| Time check with a storage that needs 2 seconds | Unit tests with the real clocks of the same Mac: a timer of 50 ms goes on, the trusted time counts at once and is correct, and `scanTimeout` ends the check | A Windows company computer with no network, where the encryption of Windows can wait |
| Each system call of the time check fails one by one, also each call of its file | Unit tests on the same Mac: `unknown` or the right answer, no error, no open file, no temporary file. The same tests passed on the GitHub runners | - |
| Changed records of the time check | 400,000 records in the Dart VM and in a Chromium browser as JavaScript and as WebAssembly: no error | A tool that looks for new paths in the code |
| Loop of 10,000 scans with counts (`tool/soak`, a program with no Flutter) | The same Mac: no new open file. With no helper isolate the private memory grew by less than 0.1 MiB. With helper isolates it grew by 9 MiB, because Dart frees their objects late: with a heap limit of 12 MiB 60,000 scans also ended with a growth of 12 MiB. The loop finds a planted leak. It passed on the 4 GitHub runners, at most 4 more handles and 9 MiB with helper isolates, less than 0.1 MiB without them | - |
| Loop of 30,000 scans in a real Flutter app (`tool/start_app`, a changed copy) | The same Mac, a release build with no App Sandbox and all checks of macOS: 29 minutes, the same answers each time. The resident memory was 114 MB at the start, 132 MB at most and 96 MB at the end | Windows and Linux: only 1,000 scans in the app. An app that runs for days, with sleep |
| Memory tools with 200 scans, each also with a planted error | The same Mac: `leaks` found nothing, Guard Malloc found nothing, and both found their planted error. On the GitHub runners also AddressSanitizer (Linux) and page heap (Windows x64), with the same result | Page heap on Windows Arm64 |
| Scan by an antivirus product | The command line scan of Microsoft Defender ended with 0, no finding, for the start app on both Windows runners. We do not know which of its protections are on there | A normal computer, the online protection, each other product. See [False alarms](false-alarms.md) |
| `platform` in `serverReport()` | macOS: `macos` in a release build with the App Sandbox on the same Mac. `windows` and `linux` on the GitHub runners. The other names: unit tests. A Chromium browser: `web`, as JavaScript and as WebAssembly | Android, iOS and other systems, for example tvOS |
| Line of `start()` with the checks of this system | A debug build for macOS on the same Mac printed it. A release build did not, and its files do not have the text. The release builds on the GitHub runners did not print it | A debug build for Windows and Linux |
| [What works where](../README.md#what-works-where) | A test compares it with the code. It reads the code and does not run it on each system | - |
| Block texts for desktop and web | Unit tests | A look at a real screen |

### Who signed the app and where it is from

State on 2026-12-25. `appIntegrity`, `unofficialStore`, `appSigners()` and `installSource()` on a desktop. "This Mac" is
one Mac with Apple silicon and macOS 27.3. **The code for Windows and Linux ran only on the
GitHub runners**, at commit `3d974a3` (`own_copy_*` in `tool/start_app`).

| Part | Tested | Not tested |
|---|---|---|
| The rule for each answer of a system, and an unknown answer is never `clean` | Unit tests on this Mac, for the 3 systems | - |
| macOS: `appIntegrity` for an app with a certificate of Apple | The Dart VM of Flutter, a program with a Developer ID, on this Mac: its own team and identifier are accepted, and only its entitlement gives `mac_library_validation_off`. `mac_signature_mismatch` for another team and for another identifier, and `developerId` with `mac_notarized` | A Flutter app with a Developer ID, a copy from the App Store or TestFlight, a development certificate |
| macOS: a build of `flutter build` | A release build on this Mac, with the App Sandbox and without it: `mac_signature_mismatch`, `localBuild`, no signer. The mark of a download is found. After a copy over the files of the running app the answers stay | Another Mac, an Intel Mac, macOS 26 and earlier |
| macOS: `mac_debug_entitlement`, `mac_library_validation_off`, `mac_hardened_runtime_off` | Unit tests. `mac_library_validation_off` also with the Dart VM | An app with one of these mistakes |
| macOS: `checkFiles` | The read, on this Mac: a small framework with an ad hoc signature as it is, with an added, a changed and a missing file, with another signer and with no framework. Two installed Flutter apps with a Developer ID are equal to their seal, in 40 to 98 ms. The rule with the second look: unit tests. A read that waits too long does not take the answer about the signer | The whole check in an app with a team: we have no such certificate for the test. A real update, a broken disk, a store copy |
| macOS: `mac_translocated`, `mac_rosetta` | Unit tests | A real case |
| Windows: signer, MSIX package, source | Unit tests of the rules on this Mac. The calls were compared with the official documents. On the Windows runners, copies of a release build: with no signature, with two certificates that we made, trusted and not trusted, with one changed byte, as an MSIX file and as a folder with a manifest | A normal Windows computer. A copy from the Microsoft Store, a company installation, a real certificate with an end date |
| Linux: Flatpak, Snap, AppImage, package of the system | Unit tests on this Mac with files made for the test. On the Linux runner, a release build in a plain folder, in `/opt`, as a local Snap and with the two values of an AppImage | A normal Linux computer. A Flatpak, a copy from the Snap Store, a real AppImage, a deb and an rpm file |
| Each call fails one by one | On this Mac, for the calls of macOS and for `access`: unknown, an error that becomes unknown, or no signer, and never a permitted one. The calls of Windows on the Windows runners | - |
| Loop of 10,000 calls (`tool/soak --calls`) with these reads | This Mac: no new open file, growth below 1 MiB, the same 6 objects of AppKit in `leaks`, nothing in Guard Malloc. 1,000 seals of an installed Flutter app: no new open file and no growth. The loop passed on the 4 GitHub runners, also with a growth below 1 MiB | - |
| Code that the app does not configure | Release builds for macOS on this Mac: without `MacosGuardConfig` and without the two calls, none of the names `mac_signature_mismatch`, `mac_source_not_allowed`, `mac_notarized` and `SecCodeCopySelf`. With it they are there, and the ones of `checkFiles` only with `checkFiles: true`. Never a name of Windows or Linux | A Windows and a Linux build |
| The binding of the hidden values | Unit tests with false checks: a weak reason leaves the values open, a raised one closes them | A release build with a real signature |

### Debugger and hook tools on desktop

State on 2026-12-25. `debug` and `hooks` on a desktop. "This Mac" is one Mac with Apple silicon and macOS 27.3. The code for
Windows and Linux ran only on the GitHub runners.

| Part | Tested | Not tested |
|---|---|---|
| The rule for each answer of a system, and a failed read is never `clean` | Unit tests on this Mac, for the 3 systems | - |
| macOS: `debug` | A release build on this Mac, with the App Sandbox and without it: `clean`, then `mac_traced` and `mac_was_debugged` while `lldb` is attached, then only `mac_was_debugged`. The app permitted the debugger (`get-task-allow`) | Another debugger, Instruments, an Intel Mac, macOS 26 and earlier |
| macOS: `hooks`, names and foreign libraries | The same builds, with small libraries that we made: `mac_hook_tool` for one with the name of Frida, inside the app and from outside. `mac_library_outside_app` and `mac_library_insert_variable` with `DYLD_INSERT_LIBRARIES`. `allowedLibraries` permits one. The path stays right after somebody moves or deletes the file of a library. `hooks` stays `clean` when the running app is deleted, replaced or moved | An audio plug-in, an input method, a printer driver, a tool of a company. An app with the Hardened Runtime |
| macOS: `mac_unnamed_executable_memory` | The same builds: found for a library that asks for such memory, and not there for the app for Intel with Rosetta. GitHub runner: the real Frida 17.32.3, attached by an administrator, gave only this sign and not its name. The sign stayed after it left | An app with its own script compiler, a web view, an Intel Mac |
| macOS: a clean start | 3 starts of each of the 2 builds and 1,000 scans: `clean`. With Rosetta also `clean` | An app with many plugins |
| Windows: `debug`, `hooks` | GitHub runners, x64 and Arm64: 3 clean starts, a debugger that comes and goes, and a harmless library with the name of Frida. The real Frida 17.32.3 attached to the running app gave `win_unlisted_library` for its three libraries, and `clean` again after it left. The list of the libraries of Windows did not have them | Windows 10, a real security program or copy protection that puts a library into the app |
| Linux: `debug`, `hooks` | GitHub runner, x64: `gdb`, a container, a library and a thread with the name of Frida, and 3 clean starts. The real Frida 17.32.3 attached to the running app gave `linux_hook_library`, and `clean` again after it left | A Flatpak and a Snap |
| Each call fails one by one | On this Mac, for the calls of macOS: unknown or an error that becomes unknown | The calls of Windows: the tests need Windows |
| Loop of 10,000 calls (`tool/soak --calls`) with these reads | This Mac: no new open file, growth below 1 MiB, the same 6 objects of AppKit in `leaks`, nothing in Guard Malloc. The loop also passed on the 4 GitHub runners | - |
| Code that the app does not configure | Release builds for macOS on this Mac: without `MacosGuardConfig` none of `mac_hook_tool`, `mac_was_debugged`, `proc_pidinfo` and `frida`, also when the app names both checks for phones. With it they are there. Never a name of Windows or Linux | A Windows and a Linux build |
| `toolCheck` of the hidden values | Unit tests with false checks: a weak reason leaves the values open, a raised one closes them | A release build with a real tool |

### Computer and network on desktop

State on 2026-12-25. `privilegedAccess`, `simulator`, `bootloader`, `passcode`, `malware`, `systemVPN`, `proxy` and
`unsecureWifi` on a desktop. "This Mac" is one Mac with Apple silicon and macOS 27.3, with Wi-Fi, a password and no VPN.
**The code for Windows and Linux ran only on the GitHub runners**, at commit `3d974a3` (`computer_*` in
`tool/start_app`).

| Part | Tested | Not tested |
|---|---|---|
| The rule for each answer of a system, and a failed read is never `clean` | Unit tests on this Mac, for the 3 systems | - |
| macOS: a clean start | Release builds on this Mac, with the App Sandbox and without it. The answers are the same as the ones of `sysctl`, `scutil` and `csrutil`. `unsecureWifi` in the App Sandbox is `unknown` without the right `com.apple.security.network.client` and `clean` with it | An Intel Mac, macOS 26 and earlier. A Mac with no network |
| macOS: `malware` | The same builds: the Finder is found when it is in the list, and an identifier that does not run is not | A real remote control tool |
| macOS: `RUNTIME_GUARD_SIP` | Builds on this Mac with it have the name `csr_get_active_config`, and builds without it do not. The answer with the protection on is `clean`, as `csrutil status` says | The alarm: a Mac with the protection off |
| macOS: `mac_running_as_root`, `mac_virtual_machine`, `mac_http_proxy` | Unit tests. On the macOS runner: a start as root, the virtual machine of the runner, and a proxy that comes and goes | A normal Mac with one of them |
| macOS: `mac_vpn_route`, `mac_open_network`, `mac_wep_network`, `mac_no_password`, `mac_boot_argument`, `mac_socks_proxy`, `mac_automatic_proxy` | **Read tested, alarm not tested.** The rules have unit tests | A real VPN, a company proxy, an open Wi-Fi, an account with no password, changed start arguments |
| Windows: all | Unit tests of the rules on this Mac. The calls were compared with the official documents, and the sizes of the structures with a test. On the Windows runners, x64, Arm64 and the x64 app on Arm64: a start with and without administrator rights, the hardware name, `bcdedit`, a renamed `ping.exe` in the list and each kind of a proxy | A normal Windows computer. The alarm of a VPN, a company proxy, a test signature, the Windows Sandbox and an AppContainer |
| Linux: all | Unit tests on this Mac with texts and files made for the test. On the Linux runner: `sudo`, a container, the same virtual machine as `systemd-detect-virt` (Hyper-V, and one time Amazon EC2), a TUN and a TAP interface with and without a route, and a proxy in the environment | A normal Linux computer, WireGuard, WSL, a Snap, a Flatpak and an ARM processor |
| Each call fails one by one | On this Mac, for the calls of macOS: unknown or an error that becomes unknown. The calls of Windows and Linux on their runners | - |
| Time | This Mac, all checks of the desktop: `start()` took 56 and 72 ms, and 1,000 scans 10 s with the App Sandbox and 29 s without it, with the same answers | Windows and Linux |
| Loop of 10,000 calls (`tool/soak --calls`) with these reads | This Mac: no new open file, growth below 1 MiB, the same 6 objects of AppKit in `leaks`, nothing in Guard Malloc. The loop also passed on the 4 GitHub runners | - |
| Code that the app does not configure | Release builds for macOS on this Mac: without `MacosGuardConfig` none of 14 names of these checks, also when the app names all checks for phones. With it they are there. Never a name of Windows or Linux | A Windows and a Linux build |

### Device id and copied app data on desktop

State on 2026-12-25. `deviceId()`, `deviceBinding` and `resetDeviceBinding()` on a desktop. "This Mac" is one Mac with
Apple silicon and macOS 27.3. **The code for Windows and Linux ran only on the GitHub runners**, at commit `3d974a3`
(`device_*` in `tool/start_app`).

| Part | Tested | Not tested |
|---|---|---|
| The answer for each state of the record: missing, from this computer, from another one, not readable, no identifier of the computer, no folder | Unit tests on this Mac with a test folder and a false identifier, also with the file cut at many places. The file of another computer and an unreadable file stay as they are | - |
| Several first calls at the same time | Unit tests on this Mac: 4 calls of one app, and 20 times 6 isolates that each act as an own process. Each time one identifier. With a normal rename in place of the present code, this test fails | Several real processes. A disk that permits no second name for a file: only with a planted error |
| `existingId` | Unit tests: stored, different, empty, 128 and 129 characters | - |
| macOS, a real app | Release builds on this Mac, with the App Sandbox and without it: two starts give the same identifier. A changed hash gives `mac_data_from_other_device`, and the reset gives `clean` with the same identifier. Half a file is `unknown` and stays until the reset. Only the user can open the file. A scan that does not select the check makes no file. 1,000 scans gave the same answers | A move to another Mac, Migration Assistant, a new logic board, an Intel Mac, macOS 26 and earlier, a second user |
| Windows | The calls were compared with the official documents. On the Windows runners, x64, Arm64 and the x64 app on Arm64: the same cases, a second user with no administrator rights, a copy of the record for that user, and an MSIX app that is removed and installed again | A normal Windows computer, a move to another one, a new installation of Windows |
| Linux | Unit tests on this Mac for the form of `machine-id` and for the folder. On the Linux runner: the same cases and a second user with a copy of the record | A normal Linux computer, a Flatpak and a Snap |
| The identifier of the computer is not in the file | Unit test, also for its plain hash. The start app compares the file with the real value | - |
| Loop of 10,000 calls (`tool/soak --calls`) with 1,000 reads of the record | This Mac: no new open file, growth below 1 MiB, the same 6 objects of AppKit in `leaks`, nothing in Guard Malloc. The loop also passed on the 4 GitHub runners | - |
| Code that the app does not use | Release builds for macOS on this Mac: with no configuration and no call, the name of the record and its reasons are not there. `deviceId()` adds only its own signals and not the reasons of the check | A Windows and a Linux build |

### Facts about the computer

State on 2026-12-25. The 18 facts of `systemFacts()` for a desktop. "This Mac" is one Mac with Apple silicon and macOS
27.3. **The code for Windows and Linux ran only on the GitHub runners**, at commit `3d974a3` (`facts_*` in
`tool/start_app`).

| Part | Tested | Not tested |
|---|---|---|
| The rule for each answer. A failed read is null, and a fact of another system is not in the answer | Unit tests on this Mac, for the 3 systems | - |
| macOS: a real app | Release builds on this Mac, with the App Sandbox and without it, 3 starts each: the same answers as `security dump-trust-settings`, `ioreg` and `codesign`. An Intel start with Rosetta gives `emulatedProcessor` true. Without the App Sandbox, a library from outside is in `foreignLibraries` | One more trusted certificate: only on the macOS runner. An Intel Mac, a Mac with no Secure Enclave, macOS 26 and earlier |
| macOS: `microphoneInUse`, `remoteSession` | The read gives false on this Mac | **The value true:** an app that records, a remote login, a second user |
| Windows: all | Unit tests of the rules on this Mac. On the Windows runners the same answers as the tools of Windows, also as a user with no administrator rights. One more root certificate of the user is counted, on x64 only: Windows on Arm64 did not add it | A computer where `secureBoot`, `memoryIntegrity` or `secureHardware` is true: all three were false on the runners. A locked screen, an antivirus product, remote desktop, an AppContainer, an MSIX app |
| Windows: `changedAppCode` | Unit tests of the comparison. On the Windows runners: an empty list in the clean starts on x64, on Arm64 and for the x64 app on Arm64, and `flutter_windows.dll` after one written byte | A computer with a security product that changes the code of each app |
| Linux: all | Unit tests on this Mac with texts and files made for the test. On the Linux runner: X11, a library from outside, a folder that is not writable, an encrypted disk, a Btrfs volume with one more disk that is not encrypted, and a removed program | A computer where `secureBoot` or `secureHardware` is true: both were false on the runner. Wayland, a Flatpak, a Snap, a container |
| Time for all facts together | This Mac: 90 to 171 ms, and 315 ms with Rosetta. The runners: Linux 8 to 12 ms, Windows x64 12 to 35 ms, Windows Arm64 22 to 87 ms, the x64 app on Arm64 49 to 181 ms, macOS 157 to 434 ms and one time 1,123 ms | A slow computer |
| Loop of 10,000 calls (`tool/soak --calls`) with 1,100 reads of each fact | This Mac: no new open file, growth 48 KiB. In a loop of 1,000 calls the program used at most 31.7 MB, and `leaks` found the same 6 objects of AppKit as with 1 call. Guard Malloc found nothing in 200 calls. The loop also passed on the 4 runners, with page heap on Windows x64 and AddressSanitizer on Linux | Page heap on Windows Arm64 |
| Code that the app does not use | Release builds for macOS on this Mac: an app that does not call `systemFacts` has none of 4 names of these functions | A Windows and a Linux build |

`check_build` for a finished Linux build has unit tests with folders made for the test. On the Linux runner it found nothing in a
real build, and it found the planted errors in a changed copy. The new messages for the entitlements of a macOS app were tested with a real app on this Mac.

### Web

State on 2026-12-25. `tool/start_web` is a small app in a release build, and its driver opens it in a browser and
compares each answer, with Flutter 3.50.3. All cases passed in Chrome 158 on Linux and in a Chromium 159 browser (Brave)
on a Mac, as JavaScript and as WebAssembly. As JavaScript, they also passed in Edge 159 on Windows, Firefox 161 on Linux
and Safari 27.2 on macOS. One answer is different: in a `sandbox` frame, `serviceWorker` is empty in Firefox and null in
Chromium. The CI has a job for each of these browsers. No browser on a phone ran.

| Part | Tested | Not tested |
|---|---|---|
| `appIntegrity`, address | An address of the list is `clean`, another port gives `web_other_address`. The names of Google Translate and of the company proxy: unit tests | A real translated page, a real company proxy |
| `appIntegrity`, frame | A frame of another port gives `web_framed` and is `clean` when it is in the list. A frame of the own site is `clean`. A foreign frame in a page of the own site gives `web_framed`. A `sandbox` frame gives `web_address_hidden`, and the facts there throw no error. The normal start file of Flutter did not start in that frame, so the test removes the service worker from it | A real browser with no list of the parent pages, as Firefox before 148: only unit tests, and a JavaScript build in which we removed the list |
| `automation` | `web_driver` with ChromeDriver. `web_headless` with and without a driver. With no driver the browser gave no `web_driver` | `navigator.webdriver` in a normal browser of a person. ChromeDriver with a browser that a person started |
| Memory after 20,000 scans | Brave 159 with no window on this Mac, a JavaScript release build, after a forced cleanup: 20,000 scans added 0.5 MiB and 20,000 calls of `setTrustedTime` and `trustedNow` added 0.5 MiB, and both numbers became flat | WebAssembly, another browser, a page that is open for days |
| `debug`, `obfuscationIssues` | Release: no sign. `--no-minify-js`: `web_names_readable`. `--profile` as JavaScript: both signs. `--profile` as WebAssembly: only `web_debug_build`. WebAssembly gives `web_names_readable` only with `--no-minify-wasm` and `--optimization-level=1` | The lowest Flutter: the CI job has it |
| `closeAddress` | A raised key in a release build: `beforeClose` ran one time and the browser opened the address. With no address, and with an address that is not permitted, the page stays | A server with a certificate at that address, the back button |
| `acrossTabs` | Widget tests with the real `localStorage` of a Chromium browser, a false clock, two widgets as two tabs, and a storage that throws | Two real tabs, a tab that the browser stopped, private windows, Safari |
| `setPrintHidden` | The browser shows the page on the screen and hides it for the medium `print` | A real print window, a PDF file, Safari and Firefox |
| `systemFacts` | All 11 facts gave an answer. The 3 policy facts were right with no policy, with a strict policy and with a policy that only reports. With Trusted Types, `inlineScriptBlocked` is null and the other two are right | An installed web app, a real service worker, a passkey |
| Header template of [Web](web.md) | The first frame came, with 0 violations, and a planted violation was found | An app with payment, maps or fonts of Google. A page with `https`. nginx, Caddy, Firebase and Cloudflare |
| Code of a check that the app does not configure | A JavaScript release build with no `WebGuardConfig` has none of the names `web_other_address`, `web_framed`, `web_driver`, `web_names_readable`, and no code for print, facts and `closeAddress` | The same search in a WebAssembly build |
| `live.sh` of [Web](web.md#compare-the-live-files-with-your-build) | `test/live_files_test.dart` takes the two scripts from the document and starts a local server. On this Mac: 0 for equal files, also with a space, `%`, `#`, `?` and `[` in a name and a server that sends `/index.html` to `/`. 1 for a changed file. 2 for a missing file, a server that stopped, and a list that is missing, empty, a folder or not readable. The same test passed on Linux, on a GitHub runner | A real content network, a page with `https` |

Safari on an iPhone has no automatic test.

### Signing key of a browser

State on 2026-12-25, for `deviceKey()` and `deleteDeviceKey()`. They ran in Brave 159 (Chromium) on one Mac, with no
window, alone and with ChromeDriver 159. The cases of `tool/start_web` also passed on the GitHub runners in Chrome, Edge,
Firefox and Safari, at commit `3d974a3`.

| Part | Tested | Not tested |
|---|---|---|
| A key in a release build (`tool/start_web`), as JavaScript and as WebAssembly | The key is there after a new start of the browser. The browser refuses the export of the private key as `jwk` and as `pkcs8`. `openssl` accepts the signature, and refuses it for other bytes. After the delete there is a new key | Edge, Firefox and Safari: WebAssembly and a new start of the browser, because there only a new load of the page was tested. Each browser on a phone. An update of the browser, a page that is open for days |
| Two tabs | Two real tabs opened 20 names, each at almost the same time: the same 20 keys, each made one time. Mostly the same tab was first. The same case passed in the 4 browsers of the runners | A browser on a phone |
| Storage turned off | The setting of the browser that refuses all cookies: null and no error. The first version gave an error here in a release build only, so this case stays in the CI. A frame with a `sandbox` also gives null | Safari: its driver has no such setting |
| Errors | In Brave as JavaScript and as WebAssembly, with functions of the browser that we replaced: a read, a write and a delete that fail, an aborted write, no answer for 10 seconds, no `crypto.subtle`, a storage that refuses a key, a saved key that the browser cannot read back, and 7 forms of a damaged record. No case replaced an old key | A real disk with an error, a full disk, a private window of each browser, the deletion by Safari after 7 days |
| Code of an app that does not use it | Release builds as JavaScript and as WebAssembly, with `WebGuardConfig` and `systemFacts()`: no `generateKey`, `ECDSA` or `indexedDB` in the files. The build that uses the key has them | - |
| Server sample [device_key.py](device_key.py) | Its own tests on this Mac, with Python 3 and `cryptography` 46.0.3: an old request again, another action, changed bytes, another account. Its fixed signature is from the package in Brave | A real server |
| Memory and time | A JavaScript release build in Brave: to open a key took about 0.5 ms and a signature 0.05 ms. After a forced cleanup, the memory of the page was 7.1 MiB after 2,000 and 7.2 MiB after 20,000 opens and signatures | WebAssembly, another browser, a slow phone |

### Protections on desktop and web

State on 2026-12-25. "This Mac" is one Mac with Apple silicon and macOS 27.3. **On Windows and Linux the protections ran
only on the GitHub runners**, in the start app at commit `3d974a3`.

| Part | Tested | Not tested |
|---|---|---|
| `closeApp: true` | macOS: a release build on this Mac, with the App Sandbox and without it, ended in less than 1.8 seconds with the exit code 0, also when the app refuses to close. The same two cases passed on the GitHub runners for macOS and Linux, and on Windows with a limit of 2.8 seconds: the x64 app on Windows Arm64 was slower than 1.8 seconds one time. The order of the calls and the time limits: unit tests | A normal computer with Windows or Linux. An app with two windows |
| `copySensitive`, `clearSensitiveCopy` on macOS | Unit tests with a real clipboard of its own name on this Mac: text, mark, removal, a later text stays. The clipboard of the computer in the start app on the macOS runner | Universal Clipboard, clipboard programs |
| `copySensitive`, `clearSensitiveCopy` on Windows | Unit tests with a false Windows: the order of the calls, each failed call, a later text stays. On the Windows runners, the real clipboard: the text and its 3 marks, the removal after the time and by the call, a later text of another program stays | The clipboard history (Windows+V) and the cloud clipboard cannot be tested on a runner |
| `setScreenCaptureBlocked` on Windows, `RuntimeGuardCaptureBlock` | Unit tests with a false Windows, widget tests for the count of the pages. On the Windows runners the call and its end worked, and on x64 a picture of the screen had no window in it. The Arm64 runner did not show the window | The picture in the taskbar and in Alt+Tab, screen sharing, remote support |
| `RuntimeGuardProtectedKeyboard` | Widget tests for the focus, two fields and an app that is not active | The call of macOS in a real app: another program had the protected input on, on this Mac. On the macOS runner the window was not active, so only the call was tested: on and off. A real key logger |
| `hardenProcess()` | The calls were compared with the official documents. They do not say what Windows gives for the crash report flags before the first change, so the code goes on after an error there. macOS answers `false`. On the Windows runners a library in the current folder is found before the call and not after it. On the Linux runner a crash gives a memory image without the call and none with it | Plugins with their own libraries. Windows on a company computer |
| `protectFile()` | Unit tests on this Mac with the rights of a file, a folder and a link, and a release build with the App Sandbox and without it. The start app on the Linux runner | A network folder |
| `coverWhenInactive` | Widget tests in the Dart VM, and in a Chromium browser as JavaScript and as WebAssembly with a real frame that has the focus | A look at a real window, the picture of the window on each system, Safari and Firefox |
| `RuntimeGuardIdleTimeout` after a sleep | Widget tests with a false clock: 8 hours pass while the timer stops, and a clock that goes back | A real sleep on each system. The energy of one short wake each 15 seconds |
| `lockWithSystem` | Widget tests with false answers: unlocked, locked, failed. On the Windows runners the read gives "not locked" | A real lock of the screen |
| Loop of 10,000 calls (`tool/soak --calls`) | This Mac, for the clipboard with its own name and for `protectFile()`: no new open file, growth below 1 MiB, also after 50,000 calls. `leaks` finds the same 6 objects of AppKit after 1 and after 2,000 calls. Guard Malloc found nothing. The loop passed on the 4 GitHub runners, page heap on Windows x64 and AddressSanitizer on Linux found nothing | - |
| Code of another system | A release build for macOS has no name of the Windows and Linux functions | A Windows and a Linux build |

### Guide for desktop and web

State on 2026-12-25, for [Desktop and web apps](desktop-and-web.md). "This Mac" is one Mac with Apple silicon and macOS
27.3.

| Part | Tested | Not tested |
|---|---|---|
| The storage rule | Tests with a false store: it throws, then it gives nothing or an empty text, it loses a new value, the marker is not readable, and an old version had no marker. In no case a second key is written. In the Dart VM and in a Chromium browser | A real store: Windows, a keyring on Linux, the Keychain |
| The clipboard at the exit | A widget test asks the app to exit and looks for the text | A real window that closes, on each system |
| The question at each return | Widget tests: yes, no network, no. In Brave 159 on this Mac, a small Flutter release build, as JavaScript and as WebAssembly, came back with the back button: the same page with its memory, and `resumed` came before `pageshow` | Chrome, Edge, Firefox, Safari, a phone. How long the old picture can be seen |
| Sign out in all tabs | In a Chromium browser, a message to another channel and one from it. In Brave 159, a page that waited for the back button did not come back when it had got a message: the browser loaded it new | Two real tabs, Firefox and Safari |
| The `curl` lines | A local server on this Mac: with the headers, with a long cache time for `main.dart.js`, and without the headers | A real server with `https` |
| Links between the documents | A test looks for each file and title | Links to other sites. The ones of the guide answered one time on this day |
| The lines for MSIX | `check_build` on this Mac reads the manifest text of `msix` 3.18.0: with the lines its message goes away | The tool `msix`, and a start of a changed package. Nothing ran on Windows |
| One copy of the app, the rights of Flatpak and Snap, the packages that the page names | Nothing ran. The text comes from the official documents and the code of Flutter, GTK and the tools | **All of it** |

## Cloud test lab

On 2026-12-13 and 14 the example app ran on devices of Firebase Test Lab. A robot opened the app and
tapped on it. No run stopped with a crash.

| Device | System | Detected (each one is correct for a lab device) |
|---|---|---|
| Pixel 5 | Android 11 | `bootloader` (`verified_boot_orange`, `flash_unlocked`, `device_state_unlocked`, `attested_bootloader_unlocked`, `attested_boot_unverified`), `devMode`, `adbEnabled`, `automation` (`test_harness`), `passcode`, `unofficialStore` (`installer_unknown`), `obfuscationIssues` |
| Pixel 3 | Android 9 | `bootloader`. Also with a 32-bit build |
| Fujitsu F-01L | Android 8.1 | `bootloader` is clean: the phone is locked |
| Galaxy A10 | Android 10 | `automation` (`test_harness`). `bootloader` is clean. 32-bit build |
| Galaxy S26 | Android 16 | `automation` (`test_harness`). `screenRecording` and `unsecureWifi` are clean |
| Virtual phone (Arm) | Android 8 and 16 | `simulator`, `privilegedAccess` (`ro_debuggable`, on Android 8 also `su_binary`), `secureHardwareNotAvailable` |
| iPhone SE 3, iPhone 16 Pro | iOS 18.3, 18.4 and 26.3 | `devMode` (`developer_image_mounted`), `unofficialStore` (`provisioning_profile`, `other_distribution`), `passcode` (`no_passcode`), `obfuscationIssues` |

- On each real phone and iPhone, `privilegedAccess`, `simulator`, `hooks` and `debug` were clean.
- The record of the Pixel 5 and of the iPhones is complete. For the other phones it names only the results
  that are important, so a check that is missing in the table was not always clean.
- One more phone (Android 12) gave no result, because the lab stopped before the app started.

Limits of these runs:

- **The code is older than the present code.** The Android files were built from commit `c139a69`, which is
  version 0.3.0. For the 32-bit file and for the iPhone files, the record names no commit. All
  points under "Unreleased" in the [changelog](../CHANGELOG.md) came later. So these runs say nothing about
  the 3 signs of the library list, `app_file_in_data_folder`, `private_dns_server`, `service_not_listed`,
  `trustedBootKeys` or the changed checks.
- Each device ran the app one or two times. This gives no rate of false alarms.
- Each file was a release build with no obfuscation. No file came from a store, and the iPhone files were
  development builds.
- `appIntegrity` and `malware` had no expected values, so they gave `unknown`.
- No attack was made on these phones.

## Found in the tests

A desktop app player gives the app its own position with no mock mark. On
BlueStacks Air the position itself has no sign, but the system of the player is changed: for a
location with the mock mark, the old method `isFromMockProvider()` answers "no". The self-test of
the location class finds this (`location_class_hooked`). Other players are not tested, so an app
that must trust the position must use `simulator` and `privilegedAccess` together with
`locationSpoofing`.

## Not built

- A read of the internal start address of the location methods. It finds a current hook framework
  (LSPosed and its forks) that replaces a method, also when the self-test of the location class
  does not see a changed value. It needs no native code on most Android versions, because the
  place of the value can be found at run time. But it reads the memory of the process through
  interfaces that are not public, and a read of a wrong address stops the app. It needs tests on a
  rooted device before it is safe to use.
- A sign of Zygisk alone. In the root lab, Zygisk with no module for the app gives a clean result. The
  signs of the library list find some modules that it loads (see `hooks`).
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
the security level, the locked bootloader and the verified boot state, its own challenge value, and the
app name and signing certificate inside the attestation. A check
of the attestation inside the app can be changed on a rooted device. A leaked key passes until it
is revoked. [Server report](server.md) has the steps and a sample.
