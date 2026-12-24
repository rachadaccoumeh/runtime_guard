# Status

State on 2026-12-23. Read this before you rely on a check.

| Word | Meaning |
|---|---|
| **proven** | The threat was produced on a device and the check reported it. |
| **built** | The code exists and runs clean on the test devices. The threat was not produced yet, so the check is not tested against it. |
| **no** | The package has no such check on this platform. |

Test devices: Android emulators (Android 12, 14 and 17), a real phone with Android 17, a desktop app
player with root on (Android 13), and the iOS 27 simulator. Not available: a real iPhone, a jailbroken
device, a phone with an unlocked bootloader, a real phone with Magisk, KernelSU or LSPosed (these are
tested in an emulator).

| Threat | Android | iOS | Tested, and what is open |
|---|---|---|---|
| `privilegedAccess` | proven | built | Android: the `su` program was found on the app player with root on; the real phone is clean. Magisk 31.1 (root lab: an Android 14 emulator with Magisk installed by rootAVD) gives `su_binary`, `magisk_binary`, `root_mount`, `module_mount` and the manager app. The mount signs give no false sign on the Android 12 and 17 emulators; `system_services_replaced` was not produced in the lab. With the app on the Magisk DenyList (in the hide mode of Magisk or of Zygisk Next 1.5.3), only the manager app stays. When the user also removes the manager app, the result is clean (see [Limits](limits.md)). Shamiko 1.2.5 does not start with Magisk 31.1 or with Zygisk Next 1.5.3 ("unsupported environment"). KernelSU 3.3.2 (kernel module for the emulator kernel, loaded at boot) and APatch 11307 (patched emulator kernel) give only the manager app (`package:`): both show `su` only to apps that they allow, and with no module they make no mount. With Zygisk Next and Vector as modules, APatch also gives `module_mount` (its mounts have no own device name). The KernelSU device name (`root_mount`) has unit tests only: on the emulator the user part of KernelSU could not reach its kernel module, so no KernelSU module was mounted. KernelSU 1.0.5 gave the same result, and on the Android 17 emulator (16 KB pages) a KernelSU ramdisk does not start. A real phone with KernelSU is needed. iOS: no jailbroken device. |
| `hooks` | proven | built | Android: found with Frida 17.10.1 on a desktop app player with root (Android 13). Attached to the running app and when Frida starts the app, the check reports `frida_memory_marker`, `frida_thread` and `frida_library`; after Frida detaches, the first and the last stay, because its library stays in the process. `frida_pipe` did not fire in these runs. In a release build, Android does not let the app open its own memory file, so the package reads its memory through a small native library (`process_vm_readv`). Release build in the root lab (Android 14, Frida 17.10.1): when Frida starts the app and when it attaches, the check reports `frida_memory_marker`, `frida_thread` and `frida_library`; after Frida detaches, these signs go away. Florida 17.9.1, a fork of Frida that gives its threads random names and its library no name, gives only `frida_memory_marker`, when it starts the app and when it attaches. A clean release build gives `clean` on the Android 12 emulator and on a real phone (Android 17, arm64), where the native library loads. Without the native library (for example a CPU type with no build), a check with no sign reports `unknown` (`native_library_not_loaded`). With the Frida server on and not attached, and on all other devices, the result is clean. Frida Gadget 17.10.1 and the Florida gadget 17.9.1 as a library inside a changed copy of the release app (renamed, loaded at start, script mode; Android 12 emulator): the check reports `frida_memory_marker` and `frida_thread`. The memory scan also reads the read-only memory of the files in the folder of the app, where the gadget is, so a gadget that renames its threads is still found. The memory map shows only the app file, not the library name, so `frida_library` does not fire. The signing check of `appIntegrity` also finds the changed copy when the attacker does not have the signing key of the app. iOS: not tested with Frida. In the root lab (Magisk 31.1, Android 14 emulator), Vector 2.2 (a current fork of LSPosed) gives `runtime_compiler_replaced`; with a module set for the app it also gives `unnamed_executable_memory`, and under Zygisk Next 1.5.3 also `hook_framework_library`. When root is hidden from the app (Zygisk Next unmount mode, manager app removed) and the module stays on, `unnamed_executable_memory` still fires. `xposed_bridge_class` did not fire, because Vector gives its classes other names. Executable memory from a memory file with an empty name (`unnamed_executable_memory`, where the hook engine of LSPosed and its forks keeps its code) is proven with a test that makes such memory on Android 12, on Android 17 and on a real phone, and with Vector 2.2 in the root lab. The 3 signs of the library list (`library_count_mismatch`, `library_from_memory_file`, `library_outside_loader`): a clean debug app has none of them on a real phone (Android 17: 483 libraries in the list, and the counters of the loader say 483), on the Android 12 emulator (309 and 309) and on the Android 17 emulator with 16 KB pages (380 and 380). `library_outside_loader` is proven with a test that makes such memory, on these 3 devices. Release build in the root lab (Android 14, Magisk 31.1, Vector 2.2, one module set for the app, 2026-12-23): with the Zygisk of Magisk, `library_from_memory_file` fires together with `runtime_compiler_replaced`. With Zygisk Next 1.5.3 that hides root (unmount), `hook_framework_library` fires. With Zygisk Next that also uses its own loader and anonymous memory, only `library_outside_loader` fires, also after the root manager app is removed and `privilegedAccess` is clean. The same setup with the module off is clean, and Zygisk with no module is clean. `unnamed_executable_memory` did not fire with this module. `library_count_mismatch` has unit tests only: it did not fire with these tools. |
| `debug` | proven | built | Android: a debuggable build is found, a release build is clean. An attached native debugger is not tested. |
| `simulator` | proven | proven | Android: found on 3 emulator versions and on the app player, which shows the build values of a real phone. The signs of LDPlayer, Nox, MuMu and Genymotion are from public sources and are not tested on those players. MEmu has no sign. iOS: found on the simulator. Also built from public documents and not tested: the system feature of Google Play Games on a computer, and system properties of a cloud phone service and of the container system that such services use. |
| `appIntegrity` | proven | built | Android: with the real certificate of the test build the result is `clean`, and with a different certificate both reads report it (Android 12 and 17 emulators). The secrets binding uses the same check: in a release build on the app player (Android 13), `enforce` with the real certificate opens the values, and with a wrong certificate gives no value; `report` opens them and shows `detected`. Not tested with an app that a tool signed again, or with a tool that gives a false certificate. The new sign `app_file_in_data_folder` has unit tests only: an unchanged release app on the Android 12 emulator gives `clean` with the real certificate, and no test with a patch tool was made (the lab step needs a person). iOS: never run with a real Team ID. |
| `unofficialStore` | proven | built | Android: an install with `adb` is found (Android 12 and 17). A store name that a tool wrote with `adb install -i` is found on Android 17, and since 0.3.0 also on Android 11 to 16 (app player, Android 13: `installer_of_record_only`). An install from a store is not tested. iOS: the distributor answer (17.4 and later) and the provisioning profile sign are not tested on a device. The result on a Mac is tested with unit tests only. |
| `obfuscationIssues` | proven | proven | Found in a debug build. Android: clean in an obfuscated release build. iOS: a release build is not tested. |
| `deviceBinding` | proven | proven | Moved app data is found and accepted again after the reset call. iOS: on the simulator only. |
| `secureHardwareNotAvailable` | proven | built | Android: found on emulators, clean on the real phone. iOS: needs a real iPhone. |
| `systemVPN` | built | built | No VPN test. iOS is a heuristic. |
| `proxy` | proven | built | Android: a system proxy is found and cleared. A certificate authority in the user store is found (`user_certificate`) and cleared after its removal (app player with root, Android 13, 2026-12-12). A private DNS server with a fixed name is found (`private_dns_server`) and cleared after the setting is removed (Android 12 emulator, 2026-12-23). It also fires on a normal phone of a user with a private DNS server, so it is weak. |
| `unsecureWifi` | proven | built | Android: an open network is found. A network with weak security is not tested. |
| `devMode` | proven | built | Android: found on the real phone. The app player hides the setting. On Android 17 and later a setting that reads as off gives `unknown`, see [Limits](limits.md). iOS: not tested on a real iPhone, so it is not known if the system lets an app see the image. `notSupported` on the simulator and on a Mac. |
| `adbEnabled` | proven | no | USB and wireless debugging found on the real phone. The app player hides the setting. On Android 17 and later a setting that reads as off gives `unknown`, see [Limits](limits.md). |
| `screenshot` | proven | built | Android 14 and later. |
| `screenRecording` | built | built | Not confirmed on a device. |
| `ongoingCall` | proven | built | Real calls on the real phone: found when the app opens during the call, cleared after the call ends, and nothing is reported while the app is in the background. An incoming call on an emulator is found and cleared. An internet call (for example in a chat app) is not tested. iOS: not tested on a real iPhone. |
| `timeSpoofing` | proven | built | Android: a clock change is found and cleared. |
| `locationSpoofing` | proven | proven | Android: found with a real fake GPS app on the real phone (mock mark, selected mock app, replaced satellite provider) and on the emulator; a real satellite fix is clean. iOS: a simulated location is found on the simulator; a tool on a real iPhone is not tested. The accessory mark is tested on the mark object only: no test device can make an accessory location. The hook self-test of the location classes is proven by a test on iOS only. An app-cloning host is found by its location service, also when the host gives the real position: with Dual Space 6.0.8 from Google Play the check reports `location_service_replaced`, and with the open-source host NewBlackbox 2.0 it reports `location_service_replaced` and `passive_provider_missing` (both on a desktop app player, Android 13). In the root lab (Android 14 emulator, Magisk 31.1), the Xposed module GpsSetter 1.2.10 on Vector 2.2 gives `location_class_hooked`, also when root is hidden from the app. These signs and `location_creation_time_invalid` give no false sign on the real phone and on the Android 12 and 17 emulators, with a real fix. `location_creation_time_invalid` is built from the source code of the hosts and was not produced in a test. On a desktop app player (BlueStacks Air) the self-test reports `location_class_hooked`: its system hides the mock mark from the old method. See [Limits](limits.md) for the methods that leave no sign. |
| `automation` | built | built | No Appium run. |
| `riskyAccessibilityService` | built | no | No test service. The list of accepted apps and the compare with the system setting have unit tests only. |
| `bootloader` | built | no | Clean on the real phone with a locked bootloader. An unlocked device is not tested. The list of trusted boot keys has unit tests only. The app player reports a locked state. |
| `passcode` | proven | built | Android: a device with no screen lock is found. |
| `multiInstance` | proven | no | Found with 2 real cloning hosts on a desktop app player (Android 13). Dual Space 6.0.8 from Google Play (closed source): `data_folder_outside_app`, `host_screen_starter` with a class of the VirtualApp family, and `host_environment_variable`. NewBlackbox 2.0 (open source): `data_folder_outside_app` and `host_screen_starter` with the class of the host. Clean on the real phone and with a normal install on the same app player. Parallel Space did not start on the app player. Other hosts of the stores and the clone profile are not tested. |
| `malware` | proven | no | An app from the blocklist is found. An app of `watchedPackageNames` is found and is not a threat (Android 12 emulator). The permission rule and the signer rule have unit tests only. |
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
- A proof that the 3 signs of the library list find Zygisk. They are built (see `hooks`), and no
  test shows that they find the current Zygisk versions.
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
