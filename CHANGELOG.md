## Unreleased

- **Fix:** `setScreenCaptureBlocked(true)` on Windows: a new window gets the block each time the app comes back to the front. In 0.4.0 this did not happen when the last scan started less than 30 seconds ago, so the window stayed open for a capture until the next scan.

## 0.4.0

**Read this first.** These changes can alter who is blocked. An action runs only with `enforce: true` and `blockScreen` or `close`. The full list with all details is below. Before you block, use `report` again for the checks that you use from this list, see `doc/rollout.md`.

Can block more users, with your present configuration:

- `timeSpoofing` on Android: a changed clock gives the strong `clock_skew` also after a restart of the app. A wrong server time also stays until the next `setTrustedTime`.
- `hooks` on Android: a thread name that starts with `frida-` is a strong sign. With `toolCheck: SecretsCheck.enforce` it also closes the hidden values.
- `hooks` on Android: when you have `frida_memory_marker` in `ignoredReasons` or `reasonStrengths` because your own app has this text, add `frida_marker_in_app_file` there too. It is a new strong reason for a text in a file of the app.
- `hooks` on Android: the search for the texts of Frida now goes on after a file that is too large. An app that has such a text in its own library can get `frida_marker_in_app_file` for the first time.
- `screenRecording` on iOS: a recording is also found when the system gives no capture state for the window.
- `proxy` on iOS: a proxy only for HTTPS and a SOCKS proxy are found (`https_proxy`, `socks_proxy`).
- `hooks` and `privilegedAccess` on iOS: the tweak folders `/usr/lib/TweakInject` and `/usr/lib/ellekit` count. No normal iPhone is known to have them.
- `ongoingCall` on Android 13 and later: a call whose sound goes to another device counts too.
- `simulator` on Android: the virtual device Cuttlefish is found.
- `riskyAccessibilityService` on Android 11 and later: a service that can only take pictures of the screen gives the strong `service`.
- `adbEnabled` and `devMode` on Android: a setting with a value other than 0 and 1, which only a shell writes, counts as "on", in the same way as in the system.
- `ThreatAction.close` can end the app earlier, because it does not wait for the slowest check.
- `ThreatAction.blockScreen`, on each system: an `unknown` result after a detected threat no longer removes the block screen. Only a `clean` or `notSupported` result, `dismiss()`, `stop()` or a restart of the app does. On Android 17 and later `unknown` still removes the screen of `devMode` and `adbEnabled`, because the system hides there that the setting is off.

Can block more users, only when the check is in `strictThreats` (new weak reasons):

- `timeSpoofing`: `clock_behind`, `clock_ahead`, `clock_before_build`, and after the first `setTrustedTime` also on web and desktop.
- `hooks`: `library_count_mismatch`, `library_from_memory_file`, `library_outside_loader`, `system_code_changed` (Android), `loose_library`, `security_function_replaced`, `system_code_changed` (iOS).
- `appIntegrity` on Android: `app_file_in_data_folder`, `attested_package_name`, `attested_certificate`.
- `privilegedAccess` on Android: `system_certificates_replaced`.
- `bootloader` on Android: `boot_hash_mismatch`, `boot_hash_of_nothing`.
- `proxy` on Android: `private_dns_server`. Many honest users have a private DNS server.
- `riskyAccessibilityService` on Android: `service_not_listed`, `input_service`.
- `multiInstance` on iOS: `data_folder_inside_other_app`, `main_program_is_library`. This check did not run on iOS before.

Can block more users, only when the check is in `unknownIsThreat` (`unknown` in place of `clean` or `notSupported`):

- Each check on Android and iOS when `ignoredReasons` removes each reason of a result and a source was not read, for example no location permission in `locationSpoofing`.
- `malware` on Android when the system gives no app list or cuts it (`app_list_unreadable`, `app_list_incomplete`), and `locationSpoofing` on Android 13 and earlier when it cuts the list (`mock_app_setting_unreadable`).
- `hooks` on Android with no native library, `unsecureWifi` and `riskyAccessibilityService` on Android when the system gives no answer, `multiInstance` on iOS, and `timeSpoofing` on web and desktop after the first `setTrustedTime`.

Blocks fewer users:

- `obfuscationIssues` on Android: an obfuscated build with the R8 rule `-adaptclassstrings` is no longer reported as not obfuscated.
- `stop()` or a new `start()` while `beforeClose` runs cancels the close. So do not call `stop()` in `beforeClose`, for example through the sign-out of your app.
- A return to the app, "Check again" and a scan after `resetDeviceBinding()` read the state of now. Before, they could give the result of a scan that started before the change.
- `screenshot` on Android with no activity gives no `no_activity` any more, and a live result that comes after `stop()` does not go to the next `start()`.
- `multiInstance` on Android: the copy of its library that Flutter itself makes on some phones is no sign (`app_code_inside_other_app`).
- `secureHardwareNotAvailable` on Android: a key level that the system calls "unknown, but secure" is hardware, and "unknown" gives `unknown` (`key_storage_level_unknown`). Before, both gave `software_key_storage`.
- `unsecureWifi` on Android 12 and later: a second Wi-Fi connection with no internet, for example to a camera, does not count.
- `passcode` on a device with no screen lock function, `deviceBinding` after an error of the keystore, `appIntegrity` after a change of the signing key (Android) or with a wrong form in `teamIds` (iOS), `hooks` on iOS for libraries with a similar name, and `timeSpoofing`, whose limit is one minute wider.
- Web, desktop and systems such as tvOS: a check that does not exist there is `notSupported` and not `unknown`.
- `RuntimeGuardSecrets` with a binding: only a strong sign closes the values.
- New lists for apps and systems that you permit: `acceptedApps` and `trustedBootKeys`.

Changes for nobody: the new fields `windows`, `macos`, `linux` and `web`. Without them no app blocks a user that it did not block before. With them, new checks report on that system, and they block only after you raise a key in `reasonStrengths`.

All changes:

- **Fix:** Android 10: `system_code_changed` also finds other executable memory in the place of system code when the code around it is not readable.
- **Fix:** `ignoredReasons` on Android and iOS: when it removes each reason of a result and the check could not read a source, the result is `unknown` with that source. Before, it was `clean`.
- **Change:** `rescanOnResume`: when the app only lost the focus (a permission question, a fingerprint prompt, the quick settings), the checks run only when the app is blocked or when the last scan started 30 seconds ago or earlier. Before, a sign-in with some prompts ran several full scans.
- **Change:** default texts for `ongoingCall` and `appReinstalled`: they no longer say as a fact that there is a call, or that the user removed the app.
- **Change:** `riskyAccessibilityService`: new weak reason `input_service` for a service that only gets the pressed keys or the typed text.
- **Fix:** Android: one app list that the system does not give no longer hides the mock mark of `locationSpoofing` or the blocked names of `malware`. On Android 13 and earlier, apps that the system cut from the list are read alone.
- **Fix:** Android: `hooks` also searches the copies of old libraries on phones with 16 KB pages, and `system_code_changed` also finds other executable memory in the place of system code.
- **Fix:** a native app with a Flutter page: a call with `false` also removes a window protection after the page is gone, and the end of the Flutter engine removes what the package added. On iOS it also removes the cover for the app switcher and stops the listeners.
- **Fix:** Android: the package adds no library for 32-bit x86, which Flutter does not support.
- **Performance:** a file of the app is searched one time and not in each scan (`hooks`), `setTrustedTime` after each server response does not write to the storage each time on Android and iOS, the lists of unsafe apps go only to the malware check, that check asks for the installer only when it needs it, and iOS asks only for the URL schemes that the app declares.
- **Fix:** `timeSpoofing` on desktop: one failed read of the identifier of the computer reduced the saved trusted time for good, and the check then stayed `unknown` until the next `setTrustedTime`. Now the same boot identifier is enough.
- **Change:** `installSource()` answers on Windows, macOS and Linux, and `appSigners()` on Windows and macOS, **with no configuration**. Before, they gave `unknown` and an empty list there. The new kinds are in `doc/install-source.md`. An app that compares the kind or the list on a desktop can now go another way.
- **New checks on Windows, macOS and Linux**, only with `WindowsGuardConfig`, `MacosGuardConfig` or `LinuxGuardConfig` and `checks: {...}`. All reasons are weak. `appIntegrity` compares who signed the app with `signers` or `teamIds`, and on Linux the name of the Flatpak or the Snap with `packageNames`. On macOS it also reports an entitlement for a debugger, a Hardened Runtime that is off, and with `checkFiles: true` changed Dart code or assets. `unofficialStore` compares the source with `allowedSources`. On Windows only the `.exe` is checked, and not the Dart code. See `doc/platform-setup.md` and `doc/limits.md`. `RuntimeGuardSecrets.load` with `binding` uses the same check: it closes the values on a desktop only after you raise a key.
- **New checks `debug` and `hooks` on Windows, macOS and Linux**, only with the configuration object of the system and `checks: {...}`. All reasons are weak, and no call starts to work without a configuration. `debug` finds an attached debugger, on macOS also one that left before the scan. It is `notSupported` in a Flatpak or another Linux container. `hooks` finds the names of Frida in the app, on Windows also a library in the memory that Windows did not load, on macOS also a library from outside the app, `DYLD_INSERT_LIBRARIES` and code that belongs to no file. `MacosGuardConfig.allowedLibraries` now has an effect. **`clean` for `hooks` means only that no known sign was found.** `RuntimeGuardSecrets.load` with `toolCheck` uses the same checks: it closes the values on a desktop only after you raise a key. See `doc/platform-setup.md` and `doc/limits.md`.
- **New checks of the computer and its network on Windows, macOS and Linux**, only with the configuration object of the system and `checks: {...}`. All reasons are weak, and no call starts to work without a configuration. `privilegedAccess`: the app itself runs as administrator or root, on macOS also start options against the signature tests. `simulator`: a virtual machine. `systemVPN`: the main route goes through a VPN. `proxy`: the settings, on Linux only the environment. `bootloader` on Windows: test signatures. `passcode` on macOS: the account has no password. `unsecureWifi` on macOS. `malware` on Windows and macOS: a program of your own list `watchedPrograms` runs, which had no effect before. The package has no list of its own. **Many honest users have a virtual machine, a VPN or a proxy: never block for one of them alone.** See `doc/platform-setup.md` and `doc/limits.md`.
- **Change:** `deviceId()` works on Windows, macOS and Linux **with no configuration, and it now stores a value there**. Before, it gave `unknown` and stored nothing. The first call makes a random identifier (`localFile`) in a file of the app data. The file also has a salted hash of the identifier of the computer, which never leaves the computer. The value goes away with the app data, so it does not stay after each uninstall as on a phone. An app with no identifier in the system, as each Windows app that is not an MSIX package, gets a new value when it moves (`win_id_from_path`). See `doc/device-id.md`.
- **Change:** `resetDeviceBinding()` works there too: it accepts this computer and keeps the identifier, and it deletes a damaged record. It does nothing when there is no record.
- **New check `deviceBinding` on Windows, macOS and Linux**, only with the configuration object of the system and `checks: {...}`. It uses the same file, also makes it, and finds app data that came from another computer. So call `deviceId()` before the first `start()` with this check when your app uses `existingId` or `isNew`. All reasons are weak. Who deletes the file gets `clean`, and an honest user with a new computer and the old data gets the sign. The code did not run on Windows and Linux yet: the CI job does it.
- **New checks on web**, only with `WebGuardConfig(checks: {...})`. All reasons are weak and start with `web_`. `appIntegrity` compares the address of the page with `allowedOrigins`, and the site that shows it in a frame with `allowedFrameOrigins`. `automation` reports `web_driver` and `web_headless`. `debug` reports a debug or profile build, and `obfuscationIssues` a build with the real names of your classes: these three are never `clean`. See [Web](doc/web.md), also for a tested header template.
- `ThreatAction.close` now works on web with `WebGuardConfig.closeAddress`: after `beforeClose` the page goes to this address. Without it, the block screen stays, as before.
- `RuntimeGuardIdleTimeout(acrossTabs: true)` also counts the actions in the other tabs of a web app. It saves the time of the last action in `localStorage`.
- `setPrintHidden(true)` hides a web app on a printed page and in a PDF. On each other system it returns `false`.
- `systemFacts(wanted)` reads the facts that you name (`SystemFact`), for example if a passkey is possible or if the `Content-Security-Policy` works. It is information only and never a threat. **It needs no configuration.** It also has 18 facts for Windows, macOS and Linux, for example Secure Boot, a TPM, a remote session, the sandbox of the app, and libraries from outside the app. Before this version the call did not exist, so nothing changes for an app that does not call it. The facts of Windows and Linux did not run there yet: the CI job does it. See `doc/platform-setup.md`, and `doc/privacy.md` before you send one.
- New calls `deviceKey(name)` and `deleteDeviceKey(name)` for web. The browser keeps a signing key (P-256) that no script can copy, and `sign` gives an ES256 signature, so your server sees that the same browser signs again. It is no proof of a genuine page. **It needs no configuration, and it stores a key only when you call it.** Null on each other system, with no `https` and with the storage turned off. When the browser cannot read the key now, it throws and makes no new key. `FakeRuntimeGuard` has `hasDeviceKeys`. New server sample `doc/device_key.py`, see `doc/server.md`.
- New page `doc/desktop-and-web.md`: what a desktop or web app must do itself, for example never make a new key after a failed read. Its Dart samples are tested.
- New command `dart run runtime_guard:check_build <path>` for the developer or for CI. It reads a finished build for web, macOS, Windows or Linux and prints release mistakes: a public source map, a file with a private key, a missing, ad hoc or development signature, a Hardened Runtime that is off, a debug entitlement or one that opens the memory of the app, a file with the names of the code (`*.symbols`), Dart code with another signer than its macOS app, an MSIX package whose files Windows does not compare at the start, or a debug or profile build. It is not a part of your app, has no network code and never prints the content of a file. For a macOS app it starts `codesign`, the tool of Apple. A part that it cannot read is `NOT CHECKED`, never a pass. See `doc/build-check.md`.
- **Change:** the lowest versions are now Flutter 3.44 and Dart 3.12. Before, the package named Flutter 3.24 and Dart 3.5, but its Android build form needs Flutter 3.44. An app with an older Flutter stays on 0.3.0.
- **Change:** `timeSpoofing` on Android saves the trusted time, so it still counts after a restart of the app. A changed clock then gives the strong `clock_skew`, which can block. Before, the result was `unknown` (`no_trusted_time`). A wrong server time now also stays, until the next `setTrustedTime`. The file also holds a salted hash of the `ANDROID_ID`, so the check now reads this identifier after `setTrustedTime`.
- **Change:** `timeSpoofing` on Android after a restart of the device: a clock before the earliest possible time gives the new weak reason `clock_behind`. With no trusted time, a clock before the build date of the system gives the new weak reason `clock_before_build`. An app with `Threat.timeSpoofing` in `strictThreats` can now block for them, also for a user with an empty battery. Other new reasons, all `unknown`: `not_verified_since_reboot`, `same_boot_not_proved`, `state_not_readable`, `clock_not_readable`.
- **Change:** `timeSpoofing` on Android: the limit is `timeTolerance` plus one minute for the answer of the server and plus 100 parts in a million for the device timer. So the default limit is 6 minutes, not 5.
- **Change:** `timeSpoofing` on iOS saves the trusted time in a Keychain item that stays on the device, so it still counts after a restart of the app or of the device. A clock before the earliest possible time then gives the new weak reason `clock_behind`, and some clocks that are ahead give the new weak reason `clock_ahead`. An app with `Threat.timeSpoofing` in `strictThreats` can now block for them. A right clock still gives `unknown` until the next `setTrustedTime`, with the new reason `same_boot_not_proved` or `not_verified_since_reboot` and not `no_trusted_time`. Other new reasons, both `unknown`: `state_not_readable`, `clock_not_readable`.
- **Change:** `timeSpoofing` on iOS has the same limit as on Android: `timeTolerance` plus one minute and plus 100 parts in a million for the device timer.
- **Fix:** `timeSpoofing` on iOS reads the clock again when the system stopped the app between two reads. Before, this could give a false `clock_skew`.
- **Change:** `timeSpoofing` works on Linux, macOS, Windows and web after the first `setTrustedTime`, which did nothing there before. An app that never calls it gets `notSupported` as before. An app that already calls it there, with `Threat.timeSpoofing` in `strictThreats` or `unknownIsThreat`, can now block. The reasons are weak: `clock_behind`, on desktop also `clock_ahead`. On web a clock that is ahead gives the new `unknown` reason `clock_ahead_not_proved`. The trusted time is saved in a file of the user or in `localStorage`. The Windows and Linux code ran on the GitHub runners only.
- **Change:** when the native code of the package does not answer, each check gives `unknown` with the new reason `native_side_missing`, and so do the signals of `installSource()` and `deviceId()`. Before, it was `platform_error`, which stays for each other error. The state does not change. A test of your app that expects `platform_error` can need the new name.
- **Fix:** an answer of the platform side that cannot be read, for example with a wrong type, gives `unknown` (`platform_error`). Before, `start()`, `scan()`, `installSource()`, `deviceId()` and `RuntimeGuardSecrets.load` threw an error. The other calls that tell a failure with false, null or an empty list now do that here too.
- **Change:** when the app goes to the background, the `timeSpoofing` check runs one time, so the saved time since the start of the device is new. Before, no check ran there. No other check runs, and a result that is equal to the latest one is not published again.
- **Change:** `automatic_time_off` is now a weak reason. It only adds information, so it must not make a weak reason a threat.
- **Fix:** `timeSpoofing` on Android reads the clock again when the system stopped the app between two reads. Before, this could give a false `clock_skew`.
- **Change:** `hooks` on Android reports `unknown` (`native_library_not_loaded`) when the native library of the package does not load and no sign is found. Before, the result was `clean`, although 4 signs did not run. An unknown result blocks only when `unknownIsThreat` has `Threat.hooks`.
- **Change:** `hooks` on Android: a Frida text that is only in a file of the app now has its own strong reason, `frida_marker_in_app_file`. Before, it was `frida_memory_marker`. An app whose own code holds that text can now ignore this reason alone.
- **Change:** `hooks` on Android: a thread name that starts with `frida-` now gives the strong reason `frida_thread`. It finds a Frida Gadget that waits for a connection, where no script runs yet (tested with Frida Gadget 17.32.3). Before, this case gave only `frida_marker_in_app_file`.
- **Fix:** `hooks` on iOS reported libraries with a similar name, for example `Friday`, `SubstrateSdk` or `DataBypass`. Names that are also a part of normal words now count only at the start of the file name.
- **Fix:** `RuntimeGuardSecrets.load` with a check replaced the configuration that the clock listener uses, until the next scan. So `timeSpoofing` used the default `timeTolerance` in that time.
- **Fix:** `RuntimeGuardSecrets.load` with `binding: SecretsCheck.enforce` closed the values for a weak sign too, for example `app_file_in_data_folder`. Now only a strong sign closes them, and `reasonStrengths` also applies to the binding check.
- `proxy` on Android 9 and later: new weak reason `private_dns_server`, a private DNS server with a fixed name.
- `malware` on Android: new list `AndroidGuardConfig.watchedPackageNames`. An app of the list gives the weak reason `watched_app:<package>`: it is reported and no action runs. New start list `AndroidGuardConfig.networkCaptureApps` with common network capture apps. Add each name to the `<queries>` block of your manifest.
- `appIntegrity` on Android: new reason `app_file_in_data_folder`. The file of the app is inside the folder of the app, so the app does not run from the file that the system installed. A tool that makes a changed copy of an app keeps the original file there and gives its path to the app, so the certificate reads see the original file and report nothing. The sign needs no configuration: a check with no expected values reports it too, in place of `not_configured`. It is weak by default, and not tested with such a tool yet. The check does not compare the form of the install path, because Android gives no stable form for it.
- `hooks` on Android: new weak reason `system_code_changed:<library>`. The code of `libart.so` or `libc.so` in the memory of the app is not the code of the file, as a hook engine changes it. It finds LSPosed 2.2.3 with ReZygisk 1.0.0 or NeoZygisk 2.4, where no other sign fired. It does not depend on the name of a tool.
- `hooks` on iOS: new weak reason `system_code_changed:<function>`, in release builds only. The code page of a watched system function is a changed private copy, as a hook that writes into the function makes it. `security_function_replaced` finds only a call that goes to another address. Proven on the simulator, not yet run on a real iPhone.
- `bootloader` on Android: new weak reasons `boot_hash_mismatch` and `boot_hash_of_nothing`. The hash of the started system must be the same in the system values and in the key attestation. The compare is proven equal on a real phone with Android 17.
- `privilegedAccess` on Android finds 4 more root manager apps: ReSukiSU (BakaSU), MKSU, FolkPatch and Magisk Alpha.
- **Fix:** `deviceBinding` on Android: two processes of one app that start together for the first time could record a wrong key, and each later check gave `device_key_changed`. A reset that stops in the middle no longer leaves `device_key_missing`, also on iOS. A device that already has such a result needs one `resetDeviceBinding()`. The call now throws when the record cannot be deleted.
- **Change:** the lowest Flutter version is 3.32. The idle timeout needs it for the actions of a screen reader. The Android part already needs 3.44.
- **Change:** the default block screen shows the new text `couldNotCheck` for an `unknown` result. Before, it said that the threat is there. An app that translates the texts must also override `couldNotCheck`.
- `RuntimeGuardMessages.describeResult`: a text that can use the reasons, for example the name of the app to remove.
- **Fix:** "Check again" on the default block screen also removes the block of a screenshot. Before, that block stayed until the app started again.
- **Fix:** a second `start()` opened a blocked app until the new check was ready. Now the block stays until the first new result.
- **Fix:** the texts for `devMode` on iOS, `adbEnabled`, `locationSpoofing` and `appReinstalled` now say what the user can do.
- **Fix:** `RuntimeGuardIdleTimeout` ended the session of a person who works with a screen reader. Now a double tap, a scroll and similar actions count. Moving from item to item does not.
- **Fix:** `RuntimeGuardSecrets.load()` before `runApp` gave `asset_missing`.
- **Fix:** `locationSpoofing` on iOS reads the last location off the main thread. When the location service was slow, the app could stand still.
- **Fix:** `screenRecording` on iOS asks only the windows that the user can see, and `ongoingCall` reads the calls again when the app comes back.
- **Fix:** `resetDeviceBinding()` on iOS throws when the Keychain does not remove the old identifier. Before, it looked like a success.
- **Fix:** `hooks` on Android 10: a replaced compiler of the runtime is found there too.
- **Fix:** the live listeners on Android also start at once in a host app whose activity has no lifecycle of its own.
- **Fix:** `hooks` on Android: one large file no longer stops the search for the texts of Frida in the files after it.
- **Fix:** `deviceBinding`, `appReinstalled` and `deviceId` on iOS: apps of one team with a shared Keychain group used the same records, so a reset in one app gave `device_key_missing` in the other one. Now each app has its own records. An app that updates keeps its values.
- **Fix:** `screenRecording` on iOS: when the system gives no capture state for a window, the state of the screen is used. Before, the result was `clean`.
- **Fix:** iOS: the clock listener and a new check could use the configuration at the same moment, and a closed window stayed in memory while the listeners ran.
- `hooks` on Android: 3 new reasons that compare the library list of the system loader with the memory of the app. They do not depend on the name of a tool. `library_count_mismatch`: the list has fewer libraries than the counters of the loader say, so a library was removed from the list by hand (Android 11 and later). `library_from_memory_file`: a library that the loader holds has its code in a memory file and not in a file on disk. `library_outside_loader`: memory with no file starts as a library file starts, is executable, and is not in the list of the loader. All 3 are weak by default: they are reported and are not a threat until the app makes them strong with `reasonStrengths` or adds `Threat.hooks` to `strictThreats`. Clean on a real phone (Android 17) and on the Android 12 and 17 emulators; `library_from_memory_file` and `library_outside_loader` are proven with Vector 2.2 (a fork of LSPosed) in a root lab; with root hidden and the root manager removed, `library_outside_loader` was the only sign. `library_count_mismatch` has unit tests only. The native library is now about 6 KB for each CPU type.
- **Fix:** on web and desktop, where this package has no native checks, each check now reports `notSupported` with the reason `platform_not_supported`. Two checks are different: `obfuscationIssues` still reports a build without `--obfuscate` on desktop, as before, and `timeSpoofing` works after the first `setTrustedTime`, see above. On web, `installSource()` and `deviceId()` give the kind `unknown` with the signal `platform_not_supported`. Before, `start()` threw an `UnsupportedError` in a JavaScript web build, and the checks gave `unknown` in a WebAssembly or desktop build, so `enforce` with `unknownIsThreat` could block each user.
- **Fix:** only the real systems Android and iOS use the native checks. A system that presents itself as one of them to Flutter, for example tvOS or watchOS, now reports `notSupported`. Before, each check gave `unknown` there, so `enforce` with `unknownIsThreat` could block each user. Nothing changes in `flutter test`: the platform that the test selects still counts.
- **Fix:** `setTrustedTime()` and `resetDeviceBinding()` do not throw on web and desktop. Before, they did.
- **Fix:** `SecretsStatus.tools` is `notSupported`, not `clean`, when the platform has no tool check.
- **Change:** each result of a scan goes to `results`, and its action runs, when its check is ready. Before, a strong sign waited for the slowest check, up to `scanTimeout`. So `ThreatAction.close` can end the app before the other checks are ready, and the order in `results` can change. `scan()` and `start()` still return all results in the order of the checks, and `blockingThreats` now also has that order.
- **Change:** the `rescanInterval` timer does not scan while the app is in the background (hidden or paused). `rescanOnResume` still scans when the app comes back.
- **Fix:** an older scan result replaced a live result that came during the scan, and so removed the block screen. Now the live result stays, unless it is `unknown`.
- **Fix:** a scan from before `stop()` could give its results to the next `start()` when the app used the same configuration object again. Now these results are dropped.
- **Fix:** `setTrustedTime()` now runs the `timeSpoofing` check at once, when the check is selected and the guard is started. Before, the result stayed `unknown` until the next scan. The call does not wait for the check, and a failed check does not make it fail. A result that is equal to the latest one is not published again.
- **Fix:** a `timeTolerance` below one second became zero, so each clock was wrong. Now it is an error in a debug build and counts as one second in a release build.
- **Fix:** under the block screen, the app content kept the keyboard focus and its animations went on. A hardware keyboard could still type into a field that the user did not see. Now the covered app loses the focus, gets no key input, and its animations stop. The focus comes back when the block screen goes away.
- **Fix:** under the block screen, a shortcut that a page registers with `ShortcutRegistry`, for example for a menu, still ran. Now it does not. `MaterialApp.shortcuts`, a handler of `HardwareKeyboard` and a `PlatformMenuBar` are above `RuntimeGuardScope` and still run.
- The default block screen works with the keyboard: "Check again" takes the focus and reacts to Enter, Space and Select. A screen reader announces the title when the screen comes.
- **Fix:** when `ThreatAction.close` cannot end the app, each scan called `beforeClose` again. Now it runs one time for a threat. It runs again when that threat went away and came back, after `dismiss()`, and after a new `start()`. Each scan still tries to close the app.
- **Change:** 4 texts of `RuntimeGuardMessages`. `simulator`, `appIntegrity` and `unofficialStore` no longer say "phone" or "official store". `riskyAccessibilityService` tells the problem and no longer tells the user to turn off the service, because it can be an assistive tool.
- **Fix:** `deviceBinding` on Android reported `device_key_missing` when the keystore had an error. Now an error gives `unknown` (`device_key_unavailable`). Before the answer "missing", the check now proves with a second key that the keystore works, because Android 11 and earlier can report an error as "not found". `secureHardwareNotAvailable` now uses that second key, so it cannot write a new key over the key of the device binding.
- **Change:** `passcode` on Android 10 and later reports `notSupported` (`no_secure_lock_screen_feature`) when the device has no secure lock screen function, for example many TVs. Before, it was `detected` (`no_screen_lock`), and the user could not correct it. Android 7 to 9 do not know this feature, so nothing changes there.
- **Fix:** `appIntegrity` on Android 9, 10 and 13 could report `app_file_certificate` for an app with a changed signing key, when the configuration has only the new certificate: the read of the app file gave only the oldest one. Now the check asks for the full history in one read. Give both certificates all the same, see `doc/limits.md`. An empty certificate list of the system is now `unknown`, not a wrong certificate.
- **Fix:** `timeSpoofing` on Android could report a false `clock_skew` when `setTrustedTime()` ran at the same moment as a check. The check could use the new server time with the old elapsed time.
- **Fix:** `RuntimeGuardIdleTimeout` counted only a touch. So it called the timeout while the user typed on a hardware keyboard or used the mouse wheel. Now an action with a screen reader, a key, the mouse wheel, the trackpad and a mouse movement also start the time again.
- **Fix:** `RuntimeGuardIdleTimeout` could call the timeout during a long movement with a pressed mouse button or a finger. Now the movement and its end count.
- **Fix:** `RuntimeGuardIdleTimeout`: when a computer woke up and nobody used it, the page could stay open for the full time again, because a timer can stop in the sleep. Now the widget also looks at the clock each 15 seconds. A clock that the user or the system sets forward can call `onTimeout` early.
- **Fix:** `RuntimeGuardIdleTimeout`: after a sleep of the device with no lifecycle event, the first touch started a new period. Now the first action calls `onTimeout` when the time is over. This also applies to `reset()`.
- **Fix:** a live listener on Android that the system refuses, for example for an app that removes the permission `DETECT_SCREEN_CAPTURE` from its manifest, stopped the other live listeners, and the app could stop when the user came back to it. Now only that threat reports `unknown` (`error:SecurityException`).
- **Fix:** `ongoingCall` on Android 13 and later did not see a call whose sound goes to another device, and reported `clean` when a call changed to this form. Now it is `detected` (`audio_mode:5` or `audio_mode:6`).
- **Fix:** `setScreenCaptureBlocked`, `setOverlayWindowsBlocked` and `setScreenControlBlocked` no longer protected an app that keeps its Flutter engine and Android makes a new activity. Now the package sets them again on the new activity.
- **Fix:** `resetDeviceBinding()` no longer runs on the main thread. On Android it could wait there until a check had made its key.
- **Fix:** a `scan()` after `resetDeviceBinding()` could give the results of an older scan that still ran, so the block screen stayed. Now it is a new scan.
- **Fix:** the checks on Android run on their own limited number of threads. Before, a check that hangs kept a thread of the app, and each new scan added one more. Now one check of a threat runs at a time: a new scan waits for it, and gives `unknown` (`scan_timeout`) when it does not end.
- **Fix:** `unsecureWifi` on Android asked the system for location data that it does not use, so a user could see a location use of the app. Now it reads only the security type. The result and the permissions are the same.
- **Fix:** `unsecureWifi` on Android reported `clean` when the system gives no details for the active network. Now it is `unknown` (`network_details_unavailable`), as for `systemVPN`. No network is still `clean`.
- **Fix:** `bootloader`: a failed hardware attestation stayed for the full run of the app. Now a later scan tries again, after a wait of 60 times as long as the failure took, one hour at most. In that time the check uses the system values. So a slow attestation no longer makes each scan end as `unknown` (`scan_timeout`).
- **Fix:** the native library of the package also protects its read-only data correctly on a device with 16 KB memory pages when the app uses the Android NDK r27 or lower.
- `riskyAccessibilityService` and `malware` on Android: new list `AndroidGuardConfig.acceptedApps` of apps that you permit, for example a screen reader or a password manager. Each entry is an `AcceptedApp` with a package name and an optional certificate hash. All reasons about these apps are removed. An accepted app whose certificate cannot be compared gives `unknown` (`bad_hash_configuration` or `accepted_app_certificate_unreadable`), not a threat.
- `riskyAccessibilityService` on Android: an accepted app with a certificate hash that the user removed, but whose service name stays in the system setting, gives the weak reason `service_not_listed:<service>` when the system says surely that the app is not installed. When Android can hide the app from your app, the result stays `unknown`.
- `riskyAccessibilityService` on Android: new weak reason `service_not_listed:<service>`, for a service that is on in the system setting and that the system leaves out of its list. Before, the result was `clean`. When the setting cannot be read and no sign is found, the state is `unknown` (`service_setting_unreadable`). With `strictThreats: {Threat.riskyAccessibilityService}` the new reason is a threat.
- `bootloader`: new list `AndroidGuardConfig.trustedBootKeys` of boot keys of other systems that you permit, for example GrapheneOS. A locked device whose hardware attestation shows such a key gives no reason. Before, it always gave the strong reasons `verified_boot_yellow` and `attested_boot_self_signed`. An unlocked device is always reported. A key that cannot be compared gives `unknown` (`bad_hash_configuration` or `boot_key_unreadable`).
- **Fix:** `appIntegrity` on iOS reported the strong threat `team_identifier` for each user when a value of `teamIds` had a wrong form, for example a space or a lower case letter. Now it is `unknown` (`bad_team_id_configuration`). A wrong bundle identifier is still reported.
- **Fix:** the live listeners on iOS stayed after the Flutter engine ended. Now they end with it.
- **Fix:** `setAppSwitcherCovered` in an iPad app with several windows covered and uncovered all windows together. So a window could stay covered while the user worked in it, and a window in the background lost its cover. Now each window has its own cover. An app with one window works as before.
- **Fix:** a second threat with `ThreatAction.close` that came while `beforeClose` ran for the first one never got its call when the app could not end. Now `beforeClose` runs for it too, one time, after the first call and the first try to close.
- **Fix:** `RuntimeGuardSecrets.load` with a binding stopped a debug build on tvOS and watchOS when the list of signers for iOS was empty. These systems have no checks, so they need no list.
- Documents: the first example of the README now only reports and blocks no user. New pages `doc/platform-setup.md`, `doc/rollout.md`, `doc/network-and-storage.md` and `doc/standards.md`. `doc/status.md` has the results of real phones and iPhones in a cloud test lab. **Correction:** the example that sends results to a server now sends reason keys only, because a full reason can name another app of the user. If you copied the old example, change it.
- Documents, corrected limits: `clean` does not prove that each source was read, `allowedInstallers` does not permit `installer_unknown`, `obfuscationIssues` also works on Apple TV, Tizen and other systems that are not web, hidden values have their key in the same file, `clone_or_private_profile` is strong and an honest user can have it, the iOS part always links CallKit, `setOverlayWindowsBlocked` and `setScreenControlBlocked` on Android 14 and later, and the Flutter versions that the package needs.
- Documents: `doc/limits.md` has a new part "Changed clock": what `timeSpoofing` finds and does not find after a restart of the app and of the device, what your app should do then, the change of the time zone, and a text for a user with an empty battery. `doc/network-and-storage.md` has a recipe for the server time. The README table of the weak reasons had no `timeSpoofing` reasons. The example marks the device time as a trusted time for tests only.
- New: `ThreatResult.reasonKeys`, the reasons without the part after the `:`. They name no other app, so send them to your server or your log.
- New page `doc/reasons.md`: each reason with its platform, its default strength and its meaning. In a debug build, a key in `reasonStrengths` or `ignoredReasons` that no check gives now prints one message. It never throws.
- New library `package:runtime_guard/testing.dart` for the tests of your app: `FakeRuntimeGuard` gives the results that the test sets and calls no platform code.
- New call `RuntimeGuard.copySensitive(text)`: copies a secret. Android marks it as sensitive, so the copy preview of Android 13 and later hides it. iOS keeps it on this device and removes it after `expiry`, 2 minutes by default. Android has no expiry. On web and desktop the call copies nothing and returns `false`.
- **Fix:** under the block screen, the Android back action went to the covered app and could close its pages. Now it leaves the app, as on the first page of an app, and the covered app gets no back action and no back gesture. After the block, back works as before. This is also so for your own block screen. See `doc/limits.md` for the limits.
- `simulator` on Android: the virtual device Cuttlefish of Google is found by its hardware name (`hardware:cutf_cvm`, strong). Not tested on such a device.
- `appIntegrity` on Android: new weak reasons `attested_package_name` and `attested_certificate`. The system writes the app that asked for a key into the key attestation, and it is not this app. The check uses the attestation of the `bootloader` check, so that check must also be on, and the sign can come one scan later. No attestation gives no reason.
- `privilegedAccess` on Android: new weak reason `system_certificates_replaced`, a mount on or below a folder with the certificate authorities of the system. The normal mount of the module `/apex/com.android.conscrypt` gives no reason.
- `hooks` on iOS: new weak reason `loose_library:<name>`, a loaded library inside the app that is not in a framework. The libraries that Xcode adds (Swift for old iOS versions, debug, preview, sanitizers, tests) give no reason.
- **Change:** `multiInstance` on iOS finds a host app that runs other apps, for example LiveContainer: new weak reasons `data_folder_inside_other_app` and `main_program_is_library`. Before, the check was `notSupported` on iOS. It still is on the simulator and on a Mac. A path or a header that cannot be read gives `unknown`.
- `hooks` on iOS: new weak reason `security_function_replaced:<name>`, a call of a security function (Keychain, certificate check, Face ID and others) that goes to code outside the system. Release builds only.
- New call `RuntimeGuard.updateTrustedTime(fetch)`: runs the request of your app for the server time and gives the answer to `timeSpoofing` only when it is fresh. It returns false when the request took more than 10 seconds, also when the system stopped the app in that time. When it returns false, the time check does not run with that answer. An error of `fetch` goes to your app. On desktop and web the saved error is half of the request time plus 2 seconds, not one minute, so the check finds smaller changes there. It replaces the long example in `doc/network-and-storage.md`. `setTrustedTime` stays as it is.
- New call `RuntimeGuard.trustedNow()` with the new class `TrustedTimeRange`: the earliest and the latest possible real time, never from the device clock, for an expiry or an unlock date. Linux, macOS and Windows give both ends until the device starts again, then only the earliest one. Web gives only the earliest one. **On Android and iOS the answer is always empty in this version.** `FakeRuntimeGuard` has `trustedRange` and `acceptsTrustedTime` for your tests. A class of your app that implements `RuntimeGuard` must add both calls.
- **Fix:** a block screen went away when the next scan gave `unknown`, for example after a time limit. `unknown` does not say that the threat went away, so the screen now stays until the check gives another answer.
- **Fix:** `protectFile()` gives `false` on a disk that keeps no owner or no rights for its files, for example many USB sticks and external disks. Before, it could give `true` there.
- **Fix:** `check_build` finds a private key in a JSON file under each name, not only under `private_key`.
- **Fix:** `setScreenCaptureBlocked` on Windows no longer misses a window of the app when a window of another app closes at the same moment.
- **Fix:** `SystemFact.changedAppCode` on Windows has no answer when Windows did not show each page of the code. Before, it could say that nothing changed.
- **Fix:** `hooks` on macOS: a library in `/System/Volumes/Data/` is no longer a part of the system.
- **Fix:** on macOS, `protectFile()` gave `true` for a file that got an access control list from its folder, and other users could still read it. Now it removes this list.
- **Fix:** on web, a saved trusted time with a very long number gave an error in the time check. Now it counts as a lost trusted time (`no_trusted_time`).
- New call `RuntimeGuard.serverReport(challenge)`: runs a new scan and gives one JSON text for your server, with the challenge, the name of the system (`platform`), the time of the device, and the state, `isThreat` and reason keys of each check. `platform` is what the app says, not a proof. The text has no name of another app and no device id. It throws when the guard is not started, or stops before the report is ready. It is a report, not a proof. New page `doc/server.md`, with a tested server sample in Python (`doc/server_report.py`).
- Documents: new page `doc/privacy.md`: what each check reads, what it stores, and what to declare in the stores. A test proves that each check has a row, and another one that the package code uses no network client. **Correction:** `doc/device-id.md` said that an app without `deviceId()` stores no identifier. On iOS `appReinstalled` stores a copy of the vendor identifier. The README example no longer sends `deviceId()` together with a signed-in user, because that can break a Google Play policy.
- Documents: `doc/limits.md` tells what an attacker can change, that a key attestation can be false also with no root, that `ro_debuggable` and `ro_secure_off` do not come on a normal phone from Android 14, and what a background isolate needs. `doc/rollout.md` tells what to do when your server does not answer, the Google Play rule 2.2.4, and points for users in the European Union.
- Documents: new page `SECURITY.md`: how to report a vulnerability in private, which versions get fixes, and the runtime dependencies.
- Documents: the README and `doc/limits.md` have the rules for the checks for desktop and web, `doc/rollout.md` has a switch for each check that you read before `start()`, and `doc/status.md` tells what ran on which system.
- The podspec of the iOS part names the MIT license.
- **Change:** new values at the end of 2 enums: `InstallSourceKind.microsoftStore`, `flatpak`, `snap`, `appImage`, `systemPackage`, `developerId` and `localBuild`, and `DeviceIdKind.localFile`. A `switch` of your app over one of these enums with no `default` or `_` case does not compile until you add one.
- New configuration classes `WindowsGuardConfig`, `MacosGuardConfig`, `LinuxGuardConfig` and `WebGuardConfig`, for the new fields `windows`, `macos`, `linux` and `web` of `RuntimeGuardConfig` and, for the desktops, of `RuntimeGuardSecrets.load`. All are null by default. **This version has no check that uses them**, so each check still gives `notSupported` there. They exist to fix the rules first: a system check runs only when its threat is in `checks` of both configurations, and it blocks only after the app raised its key with `reasonStrengths`. `strictThreats` does not count for the keys that start with `win_`, `mac_`, `linux_` or `web_`.
- **Change:** `unknownIsThreat` on desktop and web counts only for `timeSpoofing`. No other check gave `unknown` there before, so nobody gets another result.
- **Change:** the default block screen has other texts on desktop and web for `privilegedAccess`, `simulator`, `appIntegrity`, `deviceBinding`, `unsecureWifi`, `passcode` and `timeSpoofing`, because the phone texts do not fit there. For example, a translated web page is named. The texts on Android and iOS are the same.
- **Change:** on Windows, macOS and Linux the time check reads and writes its file, the registry and the identifiers in a helper isolate, so a slow disk or a company computer with no network does not stop the window. The clock and the trusted time stay in the main isolate, so a new trusted time counts at once. Now `scanTimeout` also ends this check, with `unknown` (`scan_timeout`). `setTrustedTime()` and `updateTrustedTime()` wait at most 5 seconds for the save, and `trustedNow()` at most `scanTimeout`. The Windows and Linux code ran on the GitHub runners only.
- Documents: new page `doc/false-alarms.md` with each system call on desktop and web, its purpose and its setting, and what to do when an antivirus product gives an alarm. The privacy page tells that Windows itself can use the company network for the encryption of the file of the time check.
- The clock check on Windows opens `advapi32.dll` and `crypt32.dll` by their full path in the system folder. Before, Windows could take a file with this name from the folder of the app. Tested on the GitHub runners.
- New option in use: with `closeApp: true` in `WindowsGuardConfig`, `MacosGuardConfig` or `LinuxGuardConfig`, `ThreatAction.close` ends the app on that system. Windows: each window is asked to close, and the process ends after 3 seconds. macOS and Linux: Flutter ends the app, and the process ends after 2 seconds. Data that is not saved is lost. Without this option, the action only covers the app there, as before.
- **Change:** `copySensitive()` works on Windows and macOS. **An app that already calls it there now copies the text and gets `true`.** Before, it copied nothing and returned `false`. Windows keeps the text out of the clipboard history and of other devices. macOS keeps it on this Mac and marks it as a secret. The app removes it after `expiry` when no other text came. On Linux and web nothing changes. Not tested on Windows yet: the CI job does it.
- New call `RuntimeGuard.clearSensitiveCopy()`: on Windows and macOS it removes the text of the last `copySensitive()` now, and never a text that came later. `ThreatAction.close` does it before the app ends.
- **Change:** `setScreenCaptureBlocked()` works on Windows. **An app that already calls it there now gets a window with no content in screenshots, recordings, screen sharing and remote support.** Before, it returned `false` and did nothing. True means that Windows gave the setting back for each window. Not tested on Windows yet: the CI job does it.
- New widget `RuntimeGuardCaptureBlock`: keeps the app out of screenshots and recordings while a page with a secret is open (Android and Windows). It counts the open pages, so the block ends only after the last one closes, and `onResult` tells when the system has no such block.
- `FakeRuntimeGuard.appliesProtections` in `testing.dart`: set it to false to test a system with no protection.
- New widget `RuntimeGuardProtectedKeyboard`: on macOS, other programs cannot read the keys while a field in it has the focus.
- New call `RuntimeGuard.hardenProcess()`: Windows then takes a library that has only a name from the folder of the app or from the system folder, and keeps the heap out of crash reports. Linux is asked to keep no memory image after a crash. Nothing changes for an app that does not call it. It cannot be undone on Windows, and a plugin that finds its library through `PATH` stops to work. Not tested on Windows and Linux yet: the CI job does it.
- New call `RuntimeGuard.protectFile(path)`: on Linux and macOS, only the user can then open the file or the folder.
- New option `RuntimeGuardScope(coverWhenInactive: true)`: on desktop and web, a plain color covers the app while its window is not active. Off by default.
- New option `RuntimeGuardIdleTimeout(lockWithSystem: true)`: on Windows it also calls `onTimeout` when the user locks the computer. Off by default. Not tested with a real lock yet.
- Documents: new table "What works where" in the README: each check and each call on Android, iOS, Windows, macOS, Linux and web. A test compares it with the code.
- In a debug build, `RuntimeGuard.start()` prints one line with your checks that this version has on the system, and the ones that it does not have there. A release build does not have this text.
- **Add:** `automation` on web gives `web_driver_names` when the page has the names of ChromeDriver, also in a browser that a person started. `doc/web.md` has a part about bots.
- **Change:** in a debug build, the line of `start()` also names the checks that you selected but did not turn on in the configuration of the desktop system or of the web page.

## 0.3.0

- **Breaking:** the threat `Threat.deviceID` is now `Threat.appReinstalled`, so it is not mixed up with the call `deviceId()`. The check is the same: on iOS the vendor identifier changed, so the app was removed and installed again. Android still reports `notSupported` (use `deviceBinding`).
- New call `RuntimeGuard.setAppSwitcherCovered(bool)` (iOS): a blur covers the app while it is not active, so the app switcher picture, which iOS also stores as a file, shows no data. Tested with a unit test on the simulator, not on a real iPhone.
- **Change:** `unofficialStore` on Android 11 and later reports a written installer name with no real installer as `detected`, with the strong reason `installer_of_record_only`. Before, `adb install -i com.android.vending` gave `clean` on Android 11 to 16. `installSource()` now gives `unknown` for this case, not the written store. An app installed before the phone updated to Android 11 and never installed again also gets this reason: to accept it, set `reasonStrengths: {'installer_of_record_only': ReasonStrength.weak}`.
- New `RuntimeGuardSecrets`: values from a `secrets.env` file that the package encrypts at each build (Flutter asset transformer, ChaCha20, a new random key for each build), so they are not readable text in the app file. No command to run. Optional binding (`binding: SecretsCheck.report` / `enforce`): the values open only in an app that your certificate or Team ID signed. Optional tool check (`toolCheck:`): the values open only when `hooks` and `debug` find no strong sign. Both are off by default and run in release builds only; an unknown result never closes the values. It hides values and does not make them secret; see `doc/hidden-values.md`.
- New `toJson()` on `ThreatResult`, `DeviceId` and `InstallSource`, for a server or a log. The package still sends nothing; see "Send results to your server" in the README.
- New call `RuntimeGuard.appSigners()`: the certificate hashes (Android) or the Team ID (iOS) of the installed app.
- New widget `RuntimeGuardIdleTimeout`: it calls the app when the user does not touch the app for a set time, for example to lock a banking app. The time in the background counts.
- `ongoingCall` now also works on iOS, with the reason `call_active`. The package uses the call observer of CallKit, which needs no permission. Not tested on a real iPhone.
- The API hardening guide (`docs/api-hardening/`) is no longer in this repository.
- **Change:** `proxy` on Android also reports a certificate authority that the user added, as the weak reason `user_certificate`. With no other reason the state is `detected` with `isThreat: false`. When the certificate store cannot be read and no sign is found, the state is `unknown` (`user_certificates_unreadable`).
- `privilegedAccess` on Android: a mount with the device name of KernelSU (`root_mount`), a module folder as a layer of an overlay mount (`module_mount`), and the new reason `magisk_binary`.
- **Fix:** `hooks` on Android gave `unknown` (`process_memory_unreadable`) in every release build, and the Frida memory marker worked only in debug builds: a release app cannot open its own memory file. The package now has a small native library (C, about 4 KB for each CPU type) that reads the memory of the app with `process_vm_readv`. Tested with Frida 17.10.1 on a release build. The app needs the Android NDK, which a Flutter app has by default. The scan also reads the read-only memory of the files of the app, so Frida Gadget in a changed copy of the app is found by its memory marker (tested with Frida Gadget 17.10.1 and the Florida gadget 17.9.1).
- `hooks` on Android: new reason `hook_framework_library`, a library of Zygisk, Riru, LSPosed or Xposed in the memory map of the app.
- `privilegedAccess` on iOS: 2 more files of a rootless jailbreak, and the URL scheme `cydia` (weak). Add `cydia` to `LSApplicationQueriesSchemes`.
- New list `AndroidGuardConfig.remoteAccessApps`: package names of common remote control apps, for `blockedPackageNames`.
- iOS: new switch `IosGuardConfig.denyDebugger`. When it is on, iOS refuses a debugger for this run of the app. It works only in a release build on a real device, and it is off by default. See "Block the debugger on iOS" in the README.
- **Reason strength.** Each reason is strong or weak. A `detected` result that has only weak reasons is not a threat (`isThreat: false`), and no action runs. New in `RuntimeGuardConfig`: `reasonStrengths` (change the strength of a reason), `ignoredReasons` (remove a reason) and `strictThreats` (weak reasons also count). See "Reason strength" in the README.
- **Change:** `privilegedAccess` now reports its weak reasons also when no strong reason is present: `test_keys` (Android), `url_scheme:<name>` and `rootless_link` (iOS). Before, the state was `clean`. Now the state is `detected` with `isThreat: false`. An app that reads `state` and not `isThreat` must change to `isThreat`.
- **Change:** iOS reports the `/var/jb` link as `rootless_link`, not as `path:/var/jb`.
- `malware`: new rule `AndroidGuardConfig.blockedSigningCertificateHashes`. It finds an app by its signing certificate, also when the app changes its package name. Reason `blocked_signer:<package>`.
- **Change:** `malware`: a permission set that an other app has gives the new strong reason `risky_permissions_granted:<package>`. A set that the app only requests keeps the reason `risky_permissions:<package>`, which is now weak: it is reported and is not a threat. To get the old behavior, add `Threat.malware` to `strictThreats`.
- New call `RuntimeGuard.installedApp(packageName)` (Android): the name and the icon of an other app, for your own "remove this app" screen.
- README: a new `<queries>` entry makes apps that have an accessibility service visible to `malware`, also when they have no launcher icon.
- `RuntimeGuardConfig.beforeClose`: the app can store and send the result before `ThreatAction.close` ends the app. The close waits for it, for a maximum of 3 seconds. Before, the close could end the app before an app listener sent the result.
- `ThreatAction.close` now also shows the block screen until the app process ends. If the close fails, the app stays covered.
- iOS `privilegedAccess` and `hooks`: new signs of tweaks that hide a jailbreak. Reason `hider_class:<name>` (Shadow, FlyJB, A-Bypass, VnodeBypass, HideJB, Choicy), new library names (`libblackjack`, `abypass`, `flyjb`, `vnodebypass`, `hidejb`), and `roothide_link` (the RootHide link `.jbroot-<hex>`). Not tested on a jailbroken device.

## 0.2.1

- First release on pub.dev, under the MIT license. The code and the checks are the same as in 0.2.0.
- `meta` is now a direct dependency (`^1.15.0`), because the generated platform code imports it.

## 0.2.0

An app that blocks on each reason of a check gets the new reasons of this version as block
reasons. Read this list before you update.

- `locationSpoofing` on Android: 4 new reasons. `location_service_replaced`,
  `passive_provider_missing` and `location_creation_time_invalid` find a location that an
  app-cloning host makes; the first 2 need no location and no permission.
  `location_method_native` reports a method of the location class that is marked as native code.
- `locationSpoofing` on Android: when the system does not let the app read the object of the
  location service and no sign is found, the result is `unknown` (`location_service_unreadable`).
- `locationSpoofing` on Android: the self-test behind `location_class_hooked` also reads the
  altitude, the speed, the bearing and the old method for the mock mark, and it makes a second test
  location with the name of the satellite provider.
- `simulator` on Android: 2 new strong signs. `computer_player_feature` is the system feature of
  Google Play Games on a computer. `cloud_phone_property:<name>` is a system property of a cloud
  phone service or of the container system that such services use. From public documents, not
  tested on those systems.
- `privilegedAccess` on Android: 2 signs from the mount table, `module_mount` and
  `system_services_replaced`. The manager app of SukiSU is found by its name before version 3.0.0.
- `hooks` on Android: `runtime_compiler_replaced` (a mount over the runtime compiler),
  `xposed_bridge_class` and `unnamed_executable_memory` (executable memory from a memory file with
  an empty name).
- `multiInstance` on Android: 2 more signs of a cloning host inside the process,
  `host_screen_starter` and `host_environment_variable`.
- `appIntegrity` on Android: the signing certificate is also read from the app file
  (`app_file_certificate`). A read that gives no certificate reports `unknown`
  (`app_file_certificate_unreadable`, `signing_certificate_unreadable`).
- `devMode` and `adbEnabled` on Android 17 and later: a setting that reads as off gives `unknown`
  (`developer_options_unreadable`, `usb_debugging_unreadable`, `wireless_debugging_unreadable`),
  because the system can hide the real value from apps. Only `detected` is an answer there.
- Android manifest of the package: one more package name in `<queries>`. No new permission.
- New call `installSource()`: tells the app how it came to the device (`appStore`, `testFlight`,
  `marketplace`, `web`, `adHoc`, `enterprise`, `googlePlay`, `otherStore`, `packageFile`,
  `otherInstaller`, `development`, `unknown`), with the installer name and signals. It is
  information for the app, not a check. On Android 11 and later it reads the app that did the
  install, which a tool cannot change. On iOS it reads the provisioning profile content, then the
  answer of the system, then the name of the store receipt path.
- New call `deviceId()`: gives one identifier for this app on this device, which stays the same when
  the app is removed and installed again. Android gives the identifier of the system
  (`ANDROID_ID`). iOS gives a random value that the package keeps in a Keychain item of this device.
  With `existingId`, an iOS app keeps the identifier that it already uses. The call needs no
  permission. It is information for the app, not a check and not a proof.

## 0.1.1

- Fix: an iPhone or iPad app that runs on a Mac stopped at the first scan. `unofficialStore` on iOS no
  longer asks the system about the distributor on a Mac. There it reads the provisioning profile and
  the store receipt, and reports `ios_app_on_mac` with `provisioning_profile` (`detected`),
  `testflight` or `app_store` (`clean`), or `no_store_receipt` (`unknown`).
- `unofficialStore` on iOS: a build with a provisioning profile reports `detected`
  (`provisioning_profile`) on each iOS version. A clean answer of the system has the reason
  `app_store` or `testflight`.
- `privilegedAccess` and `hooks` on iOS: signs of 2 current rootless jailbreaks (2 URL schemes and 2
  loader libraries).
- `devMode` on iOS: `notSupported` on a Mac.

## 0.1.0

- New checks on Android: `passcode`, `multiInstance`, `bootloader` (system boot values and a hardware
  key attestation, a local signal), `malware` (blocklist and risky permission sets from the app
  configuration). `hooks` also searches the process memory. `privilegedAccess` knows the manager apps
  of KernelSU, KernelSU Next, SukiSU and APatch.
- New checks on iOS: `passcode`, `secureHardwareNotAvailable`, `deviceBinding`, `deviceID`, `systemVPN`
  (a heuristic). `appIntegrity` on iOS also compares the Team ID (`IosGuardConfig.teamIds`).
- `locationSpoofing`: on Android it now also reads the selected mock location app and the old mock
  extra, it listens to each new location, and it finds a test provider that has taken the place of
  the satellite provider. On both platforms it finds a hook on the location classes inside the app.
- `multiInstance`: 2 more signals of an app-cloning host: app code loaded from the data area of an
  app, and a process user id that belongs to a different app.
- Example app: a control that asks for the location permission and reads one location. New on iOS: the simulation mark and the fixed values of
  a simulated location.
- New call `resetDeviceBinding()`: accepts this device after the app verified the user again.
- New configuration values: `AndroidGuardConfig.blockedPackageNames`, `riskyPermissionSets`,
  `trustedAppSources`.
- New integration test `check_timing_test.dart`: the time of each check on a device.
- `simulator` on Android: finds a desktop app player that shows the build values of a real phone, by
  its own files, its system property and the emulated graphics driver. Tested on BlueStacks Air.
- `ongoingCall`: the package listens for calls only while the app is on the screen, and reads the
  call state again when the app comes back. Before, a listener in the background lost changes when
  the system stopped the app, and it watched calls that the app has no use for.
- A scan now makes one call for each check, and the checks run at the same time. `scanTimeout` is the
  limit of each check: a slow check reports `unknown` and the other checks keep their results. Before,
  one slow check made all results of the scan `unknown`. A scan is also faster.
- Android live listeners: an error in the location check of the live listener can no longer stop the
  app. The window, call and location listeners are registered only for an activity that is on the
  screen, also when `start()` runs in the background. The location listener is registered when the
  user gives the location permission after `start()`.
- `multiInstance` and `locationSpoofing` on Android: a source that gives no answer (the memory map,
  the owners of the user id, the mock location setting of an app) now gives `unknown`, not `clean`.
- New integration test `stress_test.dart`: start, parallel scans and stop during a scan, 15 times.
- `simulator` on Android: signs of LDPlayer (one program), Nox (3 start files) and MuMu (2 system
  properties), from public sources and not tested on those players. The reason of a property signal now
  names the property: `app_player_property:<name>`.
- `locationSpoofing` on iOS: new option `IosGuardConfig.accessoryLocationIsThreat`. When it is on, a
  location that an external accessory gave to the iPhone is reported with the reason
  `accessory_location`. The simulation mark and the accessory mark are reported apart.
- Android build: the package now builds in an app that uses a different Android Gradle Plugin version
  than the package names (found with an app on 9.0.1).
- `devMode` on iOS: finds the developer disk image that a computer mounts on the device before it can
  debug an app or simulate a location (`developer_image_mounted`). It reads no private value and it
  does not read the Developer Mode setting. Not tested on a real iPhone.

## 0.0.1

- First version: 21 checks, 3 actions for each check (report, block screen, close), a default block
  screen, and 3 window protections for Android.
- After an independent review: a restart during a scan no longer loses the scan; start and stop run in
  order; platform errors and slow scans give `unknown` and never throw; a source that cannot be read
  gives `unknown`, not `clean`; "automatic time off" alone is not a threat; wrong certificate hashes
  are refused; stale locations are ignored; the iOS install-source call has a working time limit.
