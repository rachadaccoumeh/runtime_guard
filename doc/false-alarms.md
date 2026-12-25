# False alarms of antivirus products on desktop

An antivirus product can give an alarm for an honest app. Flutter had this too: in March 2023 Microsoft Defender
flagged unchanged Flutter files for two days
([Flutter](https://github.com/flutter/flutter/blob/master/docs/postmortems/Postmortem-Windows-Defender-alert-on-2023-03-26.md)).
This package makes few and open system calls to keep the risk low. **Nobody can promise that an alarm never comes, and
the only scan until now is the one in [Status](status.md#desktop-and-web).**

## What the package does not do

On desktop it reads only its own app and the values in the table below. It does not:

- read the memory of another process, or look for an antivirus product. It asks for the names of the running programs only
  when your app has a list `watchedPrograms`, and tells only names of this list. With `hooks`, it looks for the names of
  Frida in the libraries of your own app, and on Windows for libraries in its memory that Windows did not load;
- list the threads of the computer, open a thread or call `CheckRemoteDebuggerPresent`: such calls are typical for a
  harmful program. **`CreateToolhelp32Snapshot`, which `watchedPrograms` needs on Windows, is also common in harmful
  programs:** leave the list empty when you do not need it;
- start another program, add a library file to your app or change another app;
- encode or hide the name of a system function;
- open a network connection. For `systemVPN` it only asks the system which way the traffic would go. But Windows can
  open one for `CryptProtectData` and `CryptUnprotectData`: on a company computer it can ask a [domain controller](https://learn.microsoft.com/en-us/troubleshoot/windows-server/certificates-and-public-key-infrastructure-pki/dpapi-masterkey-backup-failures)
  for the key of the user.

## Each system call and its setting

"The time check" means: `Threat.timeSpoofing` is in `checks`, or your app calls `updateTrustedTime()`,
`setTrustedTime()` or `trustedNow()`. Before the first trusted time it reads only the name of the app and looks if there
is a record. The names of the functions for the time check are in each app of that system, also when your app does not use
it.

Each other row names the call or the option of your app that needs the function. Without it, the package does not call
the function. "Each call that needs a window" means `copySensitive()`,
`setScreenCaptureBlocked()`, `RuntimeGuardCaptureBlock` and `closeApp: true`. The names of the functions for
`lockWithSystem: true` can be in each Windows app that uses `RuntimeGuardIdleTimeout`.

"The own signature" means: `appIntegrity` or `unofficialStore` in the `checks` of the desktop configuration, or your app
calls `installSource()` or `appSigners()`. `RuntimeGuardSecrets.load` with a `binding` calls `appSigners()` too.

"The own package" means the same on Linux, but there `appSigners()` reads nothing. This also reads the environment values
`SNAP`, `SNAP_NAME`, `APPIMAGE` and `APPDIR`.

"The device record" means: `deviceBinding` is in the `checks` of the desktop configuration, or your app calls `deviceId()`
or `resetDeviceBinding()`.

The name of a check, for example "`debug`" or "`systemVPN`", means: this check is in the `checks` of the desktop
configuration. For `debug` and `hooks` also: `RuntimeGuardSecrets.load` has a `toolCheck` with this configuration. The
names of the functions of all these checks and the text `frida` are then in each app that has
the configuration object of that system.

### Windows

| Function or file | System | What the package uses it for | Setting |
|---|---|---|---|
| `GetTickCount64` | Windows | The time since the start of the computer | The time check |
| `GetCurrentPackageFamilyName` | Windows | The name of a store or MSIX app, for the name of its record and for `signers` | The time check, the device record, the own signature |
| `GetSystemDirectoryW` | Windows | The system folder, so that no library comes from the folder of the app | Each call of this table |
| `RegCreateKeyExW` | Windows | Opens the registry key of this app below `HKEY_CURRENT_USER\Software`. Windows keeps it only in memory | The time check |
| `RegQueryValueExW` | Windows | Reads the random value of this sign-in | The time check |
| `RegSetValueExW` | Windows | Writes this value one time after each sign-in | The time check |
| `RegCloseKey` | Windows | Closes the key | The time check |
| `CryptProtectData` | Windows | Encrypts the record for this user, with no window | The time check |
| `CryptUnprotectData` | Windows | Opens the record, with no window | The time check |
| `EnumWindows` | Windows | Goes through the windows of the desktop to find the ones of this app. It reads no title and no content | Each call that needs a window |
| `GetWindowThreadProcessId` | Windows | Tells if a window belongs to this app | Each call that needs a window |
| `GetCurrentProcessId` | Windows | The number of this app, for the same test | Each call that needs a window |
| `IsWindowVisible` | Windows | Leaves out the windows that nobody sees | Each call that needs a window |
| `PostMessageW` | Windows | Asks a window of this app to close | `closeApp: true` |
| `TerminateProcess` | Windows | Ends this app, never another one | `closeApp: true` |
| `GetCurrentProcess` | Windows | This app, for the calls that need it | `closeApp: true`, `hardenProcess()`, `hooks`, `systemFacts()` |
| `SetWindowDisplayAffinity` | Windows | Hides the windows of this app in screenshots and recordings | `setScreenCaptureBlocked()`, `RuntimeGuardCaptureBlock` |
| `GetWindowDisplayAffinity` | Windows | Reads this setting back | `setScreenCaptureBlocked()`, `RuntimeGuardCaptureBlock` |
| `OpenClipboard` | Windows | Opens the clipboard to write or to empty it. The package never reads it | `copySensitive()` |
| `EmptyClipboard` | Windows | Empties it before the copy, and after `expiry` when the text is still from this app | `copySensitive()` |
| `RegisterClipboardFormatW` | Windows | The numbers of the three marks that keep a text out of the clipboard history | `copySensitive()` |
| `SetClipboardData` | Windows | Puts the marks and the text there | `copySensitive()` |
| `CloseClipboard` | Windows | Closes it for the next program | `copySensitive()` |
| `GetClipboardSequenceNumber` | Windows | The count of changes, so a later text of another program stays | `copySensitive()` |
| `GetClipboardOwner` | Windows | Tells if the content is still from this app | `copySensitive()` |
| `GlobalAlloc` | Windows | Memory for the clipboard | `copySensitive()` |
| `GlobalLock` | Windows | Gives the address of this memory | `copySensitive()` |
| `GlobalUnlock` | Windows | Gives it back to Windows | `copySensitive()` |
| `GlobalFree` | Windows | Frees it when the copy failed. Also frees the texts of the proxy settings | `copySensitive()`, `proxy` |
| `SetDefaultDllDirectories` | Windows | Takes a library that has only a name from the folder of this app or from the system folder | `hardenProcess()` |
| `SetProcessMitigationPolicy` | Windows | Prefers the libraries of the system and refuses one that a program with low rights wrote | `hardenProcess()` |
| `GetProcessMitigationPolicy` | Windows | Reads this setting back | `hardenProcess()` |
| `WerSetFlags` | Windows | Keeps the heap out of the crash reports of this app | `hardenProcess()` |
| `WerGetFlags` | Windows | Reads this setting back | `hardenProcess()` |
| `WTSQuerySessionInformationW` | Windows | Asks each 2 seconds if the user locked the computer | `RuntimeGuardIdleTimeout(lockWithSystem: true)`, `systemFacts()` |
| `WTSFreeMemory` | Windows | Frees the answer | `RuntimeGuardIdleTimeout(lockWithSystem: true)`, `systemFacts()` |
| `GetCurrentPackageFullName` | Windows | The name of an MSIX app with its version, for the next two rows | The own signature |
| `GetCurrentPackagePath` | Windows | The folder of an MSIX app | The own signature |
| `GetStagedPackageOrigin` | Windows | Tells if the store, a file or a company installed an MSIX app | `installSource()`, `unofficialStore` |
| `WinVerifyTrust` | Windows | Tests the signature in the `.exe` of this app, with no window and no request to a server | `appIntegrity`, `appSigners()` |
| `WTHelperProvDataFromStateData` | Windows | Opens the answer of this test | `appIntegrity`, `appSigners()` |
| `WTHelperGetProvSignerFromChain` | Windows | Finds the signer in the answer | `appIntegrity`, `appSigners()` |
| `WTHelperGetProvCertFromChain` | Windows | Finds the certificate of the signer | `appIntegrity`, `appSigners()` |
| `CertGetNameStringW` | Windows | Reads the name and the organization in the certificate | `appIntegrity`, `appSigners()` |
| `IsDebuggerPresent` | Windows | Tells if a debugger is attached to this app. The Flutter template for Windows calls it too | `debug` |
| `K32EnumProcessModulesEx` | Windows | Lists the libraries of this app, never of another one | `hooks`, `systemFacts()` |
| `GetModuleFileNameW` | Windows | The file name of each library | `hooks`, `systemFacts()` |
| `GetSystemInfo` | Windows | The end of the memory of an app | `hooks` |
| `VirtualQuery` | Windows | Goes through the memory of this app to find code that belongs to no loaded library | `hooks` |
| `ReadProcessMemory` | Windows | Copies the header and the name of such a library, at most 256 bytes at a time and only from this app. A direct read would end the app when another thread frees the memory | `hooks`, `systemFacts()` |
| `GetTokenInformation` | Windows | Tells if this app has administrator rights, and if it runs in an AppContainer | `privilegedAccess`, `malware`, `systemFacts()` |
| `NtQuerySystemInformation` | Windows | Reads one value: how Windows tests the signatures of drivers. Never the list of the programs. The facts: memory integrity | `bootloader`, `systemFacts()` |
| `RegGetValueW` | Windows | Reads the names of the maker, the computer and the firmware. The device record: the identifier of this Windows (`MachineGuid`), only as a salted hash in the record. The facts: Secure Boot and the Developer Mode | `simulator`, the device record, `systemFacts()` |
| `MoveFileExW` | Windows | Gives the new record its name only when no other process of the app made one | The device record |
| `CreateToolhelp32Snapshot` | Windows | The list of the running programs, to find a name of your own list | `malware` with `watchedPrograms` |
| `Process32FirstW` | Windows | The first program of this list | `malware` with `watchedPrograms` |
| `Process32NextW` | Windows | The next one | `malware` with `watchedPrograms` |
| `ProcessIdToSessionId` | Windows | Leaves out the programs of another person who uses the computer at the same time | `malware` with `watchedPrograms` |
| `CloseHandle` | Windows | Closes this list, and the folder of the app after `CreateFileW` | `malware` with `watchedPrograms`, `systemFacts()` |
| `GetBestInterfaceEx` | Windows | Tells which network adapter the traffic would use. It sends nothing | `systemVPN` |
| `GetAdaptersAddresses` | Windows | The kind of this adapter | `systemVPN` |
| `WinHttpGetIEProxyConfigForCurrentUser` | Windows | Tells if the user has a proxy | `proxy` |
| `WinHttpGetDefaultProxyConfiguration` | Windows | Tells if the computer has a proxy | `proxy` |
| `Tbsi_GetDeviceInfo` | Windows | Tells if the computer has a TPM 2.0. It uses no key | `systemFacts()` |
| `WscGetSecurityProviderHealth` | Windows | Tells if an antivirus product is on. It reads no name | `systemFacts()` |
| `CertOpenStore` | Windows | Opens the list of the root certificates that this user added, only to read | `systemFacts()` |
| `CertEnumCertificatesInStore` | Windows | Counts them. It reads no name | `systemFacts()` |
| `CertCloseStore` | Windows | Closes this list | `systemFacts()` |
| `GetSystemMetrics` | Windows | Tells if the app runs over a remote desktop | `systemFacts()` |
| `IsWow64Process2` | Windows | Tells if the computer has an Arm processor | `systemFacts()` |
| `CreateFileW` | Windows | Asks for the right to add a file to the folder of the app. It makes no file | `systemFacts()` |
| `GetModuleHandleW` | Windows | The place of the program and of `flutter_windows.dll` in the memory of this app | `systemFacts()` |
| `K32QueryWorkingSetEx` | Windows | Tells which pages of their code are changed copies. Only for this app | `systemFacts()` |
| `LocalAlloc` | Windows | Memory for these calls | Each call of this table |
| `LocalFree` | Windows | Frees this memory | Each call of this table |

### macOS

| Function or file | System | What the package uses it for | Setting |
|---|---|---|---|
| `clock_gettime_nsec_np` | macOS | The time since the start of the computer | The time check |
| `sysctlbyname` | macOS | The identifier of this run of macOS (`kern.bootsessionuuid`) and a counter that goes on over a restart (`kern.monotonicclock_usecs`). `installSource()` in an app for Intel: tells if Rosetta runs it. The start arguments of macOS (`kern.bootargs`), and if it runs in a virtual machine (`kern.hv_vmm_present`). The facts: if Rosetta runs the app | The time check, `installSource()`, `privilegedAccess`, `simulator`, `systemFacts()` |
| `gethostuuid` | macOS | The identifier of the computer, only as a salted hash in the record | The time check, the device record |
| `CFBundleGetMainBundle` | macOS | The bundle of this app | The time check, the device record |
| `CFBundleGetIdentifier` | macOS | The bundle identifier, for the name of the record | The time check, the device record |
| `CFGetTypeID` | macOS | Tests the type of a value before a read | The time check, the device record, the own signature, `debug`, `systemVPN`, `proxy`, `systemFacts()` |
| `CFStringGetTypeID` | macOS | The same, for a text | The time check, the device record, the own signature, `debug`, `systemVPN` |
| `CFStringGetLength` | macOS | The length of a text | The time check, the device record, the own signature, `debug`, `systemVPN` |
| `CFStringGetCString` | macOS | Reads a text | The time check, the device record, the own signature, `debug`, `systemVPN` |
| `CFRelease` | macOS | Releases an object of the package | `copySensitive()`, the own signature, `debug`, `systemVPN`, `proxy`, `malware`, `passcode`, `systemFacts()` |
| `CFStringCreateWithCString` | macOS | Makes a text | `copySensitive()`, the own signature, `debug`, `systemVPN`, `proxy`, `malware`, `systemFacts()` |
| `CFNumberGetTypeID` | macOS | The type of a number | The own signature, `debug`, `proxy`, `systemFacts()` |
| `CFNumberGetValue` | macOS | Reads a number | The own signature, `debug`, `proxy`, `systemFacts()` |
| `CFBooleanGetTypeID` | macOS | The type of a yes or no value | The own signature, `systemFacts()` |
| `CFBooleanGetValue` | macOS | Reads a yes or no value | The own signature, `systemFacts()` |
| `CFArrayGetTypeID` | macOS | The type of a list | `malware`, `systemFacts()` |
| `CFArrayGetCount` | macOS | The size of a list | `malware`, `systemFacts()` |
| `CFDictionaryGetTypeID` | macOS | The type of a dictionary | The own signature, `debug`, `systemVPN`, `proxy`, `systemFacts()` |
| `CFDictionaryGetCount` | macOS | Tells if macOS gave an empty dictionary | `proxy` |
| `CFDictionaryGetValue` | macOS | Reads a value of a dictionary | The own signature, `debug`, `systemVPN`, `proxy`, `systemFacts()` |
| `SecCodeCopySelf` | macOS | The code object of this app | The own signature, `debug` |
| `SecCodeCheckValidity` | macOS | Tests the signature of the running app, with no request to a server | The own signature |
| `SecRequirementCreateWithString` | macOS | Makes the question for this test, for example "a Developer ID certificate" | The own signature |
| `SecCodeCopySigningInformation` | macOS | Reads the team, the flags and the entitlements of this app, and for `debug` if a debugger was attached | The own signature, `debug` |
| `sysctl` | macOS | Tells if a debugger is attached to this app | `debug` |
| `proc_pidinfo` | macOS | Lists the code in the memory of this app, with its file names | `hooks`, `systemFacts()` |
| `getxattr` | macOS | Tells if the folder of this app has the mark of a download | `installSource()`, `unofficialStore` |
| `SecStaticCodeCreateWithPath` | macOS | The files of this app | `checkFiles: true` |
| `SecStaticCodeCheckValidityWithErrors` | macOS | Compares the program and `App.framework` with their signature | `checkFiles: true` |
| `CFURLCreateWithFileSystemPath` | macOS | The path of these files | `checkFiles: true` |
| `CFErrorCopyUserInfo` | macOS | Tells if a file was changed or only added | `checkFiles: true` |
| `objc_msgSend` | macOS | Calls the clipboard of macOS (`NSPasteboard`) to write a text with its mark, to read the count of changes and to empty it. The package never reads the text. Also asks if a program of `watchedPrograms` runs, if the account has a password (with no prompt), and which protection the Wi-Fi has | `copySensitive()`, `malware`, `passcode`, `unsecureWifi` |
| `geteuid` | macOS | Tells if this app runs as root | `privilegedAccess` |
| `csr_get_active_config` | macOS | Reads the state of System Integrity Protection. It is not a public function. **A normal build does not have its name** | `privilegedAccess` in a build with `RUNTIME_GUARD_SIP` |
| `SCDynamicStoreCreate` | macOS | Opens the network state of macOS | `systemVPN` |
| `SCDynamicStoreCopyValue` | macOS | The name of the main network interface | `systemVPN` |
| `CFNetworkCopySystemProxySettings` | macOS | Tells if a proxy is on | `proxy` |
| `EnableSecureEventInput` | macOS | Hides the keys from other programs | `RuntimeGuardProtectedKeyboard` |
| `DisableSecureEventInput` | macOS | Ends this | `RuntimeGuardProtectedKeyboard` |
| `objc_getClass` | macOS | Finds a class of macOS | `copySensitive()`, `malware`, `passcode`, `unsecureWifi` |
| `sel_registerName` | macOS | Finds a function of a class | `copySensitive()`, `malware`, `passcode`, `unsecureWifi` |
| `objc_autoreleasePoolPush` | macOS | Starts a memory pool | `copySensitive()`, the own signature, `debug`, `malware`, `passcode`, `unsecureWifi` |
| `objc_autoreleasePoolPop` | macOS | Ends a memory pool | `copySensitive()`, the own signature, `debug`, `malware`, `passcode`, `unsecureWifi` |
| `CFArrayGetValueAtIndex` | macOS | Reads a value of a list | `systemFacts()` |
| `IOServiceMatching` | macOS | Makes the question for the next function | `systemFacts()` |
| `IOServiceGetMatchingService` | macOS | Tells if the Mac has a Secure Enclave. It opens no connection to it | `systemFacts()` |
| `IOObjectRelease` | macOS | Ends this read | `systemFacts()` |
| `CGSessionCopyCurrentDictionary` | macOS | Tells if the session of this user is on the screen | `systemFacts()` |
| `AudioObjectGetPropertyData` | macOS | Tells if an app uses the device of the main microphone. It records nothing and shows no prompt | `systemFacts()` |
| `SecTrustSettingsCopyCertificates` | macOS | The certificates with an own rule of the user or of an administrator | `systemFacts()` |
| `SecTrustSettingsCopyTrustSettings` | macOS | Tells if the rule is "trust". It reads no name | `systemFacts()` |
| `pthread_main_np` | macOS | Tells if this is the main thread | `copySensitive()`, `RuntimeGuardProtectedKeyboard` |

### Linux

| Function or file | System | What the package uses it for | Setting |
|---|---|---|---|
| `clock_gettime` | Linux | The time since the start of the computer | The time check |
| `/proc/sys/kernel/random/boot_id` | Linux | The identifier of this run of Linux, only as a salted hash in the record | The time check |
| `/etc/machine-id` | Linux | The identifier of the computer, only as a salted hash in the record | The time check, the device record |
| `g_application_get_default` | Linux | The GTK app | The time check, the device record |
| `g_application_get_application_id` | Linux | The identifier of the GTK app, for the name of the record | The time check, the device record |
| `/.flatpak-info` | Linux | The name of the Flatpak of this app, or only if there is one | The own package, `debug`, `systemFacts()` |
| `/proc/self/status` | Linux | The number of the process that traces this app, and the user of this app | `debug`, `privilegedAccess`, `systemFacts()` |
| `/proc/self/ns/pid` | Linux | Tells if the app runs in a container, where Linux hides this number | `debug` |
| `/proc/self/maps` | Linux | The file names of the libraries in this app | `hooks`, `systemFacts()` |
| `/proc/self/task` | Linux | The names of the threads of this app, and the process that traces one of them | `hooks`, `debug` |
| `/proc/self/uid_map` | Linux | Tells if the number 0 is the root user of the computer or only of a container | `privilegedAccess`, `systemFacts()` |
| `/sys/class/dmi/id` | Linux | The names of the maker, the computer and the firmware. No serial number | `simulator` |
| `/proc/net/if_inet6` | Linux | Tells only if the file is there: Linux has IPv6 | `systemVPN` |
| `/sys/class/net` | Linux | The kind of the network interface that the traffic uses | `systemVPN` |
| `socket` | Linux | Opens a datagram socket to ask for the way of the traffic | `systemVPN` |
| `connect` | Linux | Gives it an address that belongs to nobody (192.0.2.1 and 2001:db8::1). For this kind of socket Linux sends nothing | `systemVPN` |
| `getsockname` | Linux | Reads the own address that Linux chose | `systemVPN` |
| `close` | Linux | Closes the socket | `systemVPN` |
| `access` | Linux | Tells if this user can write the program of this app and its folder. The own package asks it only for a program in `/usr` or `/opt` | The own package, `systemFacts()` |
| `/run/.containerenv` | Linux | Tells if the app runs in Podman | `systemFacts()` |
| `/.dockerenv` | Linux | Tells if the app runs in Docker | `systemFacts()` |
| `/sys/firmware/efi` | Linux | The values `SecureBoot` and `SetupMode` of the firmware | `systemFacts()` |
| `/sys/class/tpm` | Linux | The version of the TPM | `systemFacts()` |
| `/proc/self/exe` | Linux | Tells if the program file of this app is gone | `systemFacts()` |
| `/etc/ld.so.preload` | Linux | Tells only if the file is there and not empty | `systemFacts()` |
| `/proc/self/mountinfo` | Linux | The disk of the folder with the app data | `systemFacts()` |
| `/sys/class/block` | Linux | Tells if this disk is encrypted | `systemFacts()` |
| `/sys/fs/btrfs` | Linux | The other disks of the same Btrfs volume | `systemFacts()` |
| `/app/.updated` | Linux | The mark of a Flatpak that got an update while it runs | `systemFacts()` |
| `gdk_display_get_default` | Linux | The display of the GTK app | `systemFacts()` |
| `g_type_name_from_instance` | Linux | Tells if it is Wayland or X11 | `systemFacts()` |
| `getrlimit` | Linux | Reads the limit of the memory image after a crash | `hardenProcess()` |
| `setrlimit` | Linux | Sets this limit | `hardenProcess()` |

### Linux and macOS

| Function or file | System | What the package uses it for | Setting |
|---|---|---|---|
| `chmod` | Linux, macOS | Closes a file of the app for other users | `protectFile()`, the device record, on Linux also the time check |
| `acl_get_file` | macOS | Tells if a file of the app has an access list, which it can get from its folder | `protectFile()`, the device record |
| `acl_init` | macOS | Makes an empty list | `protectFile()`, the device record |
| `acl_set_file` | macOS | Gives the file the empty list | `protectFile()`, the device record |
| `acl_free` | macOS | Frees the memory of a list | `protectFile()`, the device record |
| `statfs` | macOS | Tells if the disk of the file uses the owners of files | `protectFile()` |
| `statfs$INODE64` | macOS | The same on an Intel Mac | `protectFile()` |
| `link` | Linux, macOS | Gives the new record its name only when no other process of the app made one | The device record |
| `calloc` | Linux, macOS | Memory for these calls | `protectFile()`, `copySensitive()`, the time check, the device record, the own signature, the own package, on macOS also each other check |
| `free` | Linux, macOS | Frees this memory | `protectFile()`, `copySensitive()`, the time check, the device record, the own signature, the own package, on macOS also each other check |

### Web

| Function or file | System | What the package uses it for | Setting |
|---|---|---|---|
| `performance.now` | Web | The time since the page opened | The time check |
| `document.baseURI` | Web | The address of the app, for the name of a saved value and for the test of `closeAddress` | The time check, `acrossTabs: true`, `closeAddress`, `deviceKey()` |
| `localStorage` | Web | The storage of the record and of the time of the last action. `deviceKey()` only looks if the browser permits storage | The time check, `acrossTabs: true`, `deviceKey()` |
| `document.activeElement` | Web | Tells if a frame of the page has the focus. It reads only the kind of the element | `RuntimeGuardScope(coverWhenInactive: true)` |
| `location.origin` | Web | The address of the page | `appIntegrity` in `WebGuardConfig` |
| `window.origin` | Web | The same, as the browser uses it for its own rules | `appIntegrity` in `WebGuardConfig` |
| `location.ancestorOrigins` | Web | The addresses of the pages that show this one in a frame | `allowedFrameOrigins` |
| `window.top` | Web | Tells if the page is in a frame | `allowedFrameOrigins` |
| `window.self` | Web | The same | `allowedFrameOrigins` |
| `window.top.location.origin` | Web | Tells if the top page is from the same site | `allowedFrameOrigins` |
| `window.parent.location.origin` | Web | Tells if the parent page is from the same site | `allowedFrameOrigins` |
| `Object.is` | Web | Compares two windows | `allowedFrameOrigins` |
| `navigator.webdriver` | Web | Tells if software controls the browser | `automation` in `WebGuardConfig` |
| `cdc_adoQpoasnfa76pfcZLmcfl_Array` | Web | Looks for the name that ChromeDriver puts in each page | `automation` in `WebGuardConfig` |
| `navigator.userAgent` | Web | Looks for the name of Chrome with no window | `automation` in `WebGuardConfig` |
| `location.replace` | Web | Leaves the app | `ThreatAction.close` with `closeAddress` |
| `CSSStyleSheet` | Web | Makes one rule for a printed page | `setPrintHidden()` |
| `document.adoptedStyleSheets` | Web | Adds this rule to the page | `setPrintHidden()` |
| `isSecureContext` | Web | A fact | `systemFacts()` |
| `crossOriginIsolated` | Web | A fact | `systemFacts()` |
| `navigator.standalone` | Web | A fact | `systemFacts()` |
| `matchMedia` | Web | A fact | `systemFacts()` |
| `navigator.storage.persisted` | Web | A fact. The package never asks the user for persistent storage | `systemFacts()` |
| `PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable` | Web | A fact, with no prompt | `systemFacts()` |
| `Intl.DateTimeFormat` | Web | The name of the time zone | `systemFacts()` |
| `navigator.serviceWorker` | Web | The address of the service worker | `systemFacts()` |
| `performance.getEntriesByType` | Web | The servers that the page used | `systemFacts()` |
| `document.createElement` | Web | Makes the harmless elements for the test of the policy | `systemFacts()` with a policy fact |
| `trustedTypes` | Web | Tells if the page has a default policy that can accept the test text | `systemFacts()` |
| `document.head` | Web | The place for the test script | `systemFacts()` with a policy fact |
| `Function` | Web | Tests if the policy stops code from a text. The text is empty | `systemFacts()` with a policy fact |
| `crypto.subtle` | Web | Makes a signing key and signs with it | `deviceKey()` |
| `indexedDB` | Web | The storage of this key | `deviceKey()`, `deleteDeviceKey()` |

On desktop the time check also reads and writes one file in the data folder of the user, see
[Privacy](privacy.md#what-stays-on-the-device). A test compares this table with the code.

## When an alarm comes

1. **Find the cause.** Build the same app one time with this package and one time without it. Sign both in the same way
   and scan both files. When both give the alarm, the package is not the cause.
2. **Sign the app.** A program with no signature and few users gets more alarms.
3. **Report it to the vendor** of the antivirus product, with the file, its version and the name of the alarm. For Microsoft
   Defender see [Microsoft](https://learn.microsoft.com/en-us/defender-xdr/developer-faq). Microsoft takes no
   requests for its list of known programs, so report a new version again when the alarm comes back.
4. **Tell us** in an issue of the package: the name of the alarm, the product and the version. Do not send your app.

Never tell your users to turn off the antivirus product.
