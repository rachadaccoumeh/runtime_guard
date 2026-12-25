# Privacy

**This page is information, not legal advice.** You are responsible for the store forms and the privacy text of
your app. Compared with the code on 2026-12-25 (after version 0.3.0).

- The code of this package makes no network call. It has no analytics, no ads and no tracking. On a company computer,
  Windows itself can ask a domain controller for the key that encrypts the file of the time check.
- The author gets no data of your users.
- A result leaves the device only when **your app** sends it.
- No check is on by default, and a check that you do not select does not run. One exception:
  `RuntimeGuardSecrets` with `binding` or `toolCheck` runs the checks that it needs.

## What each check reads

The last column is for an app that sends the result to a server. The types are our suggestion: no store confirmed
them.

| Check or call | What it reads | If your app sends it |
|---|---|---|
| `privilegedAccess` | Android: known files, mounts, system values, 13 names of root apps. iOS: known paths outside the app folder, 7 URL schemes, class names in your app, and one write test outside the app folder. Desktop: if your app runs as administrator or root. macOS also: the start arguments of the system, of which only 5 fixed names can be in the reason | Diagnostics. With an app name: Installed apps |
| `hooks`, `debug` | Threads, memory, open files, libraries and debugger state of your own app. Android also: the mount table. macOS also: if `DYLD_INSERT_LIBRARIES` is set. On desktop a reason can hold the file names of at most 10 libraries or threads in your app, never a path. On macOS such a name can show which program or device the user has | Diagnostics. With the name of a library: Installed apps |
| `simulator`, `automation` | Model and build values, known files, system values and libraries of your app. Android also: 5 names of test and emulator apps. Windows and Linux: the names of the maker, the computer and the firmware, never a serial number. The result has only the name of a known virtual machine. Windows also: the account name, only to compare it with the one of the Windows Sandbox. macOS: if it runs in a virtual machine. Web: `navigator.webdriver` and the name of the browser | Diagnostics. With an app name: Installed apps |
| `appIntegrity`, `appSigners()` | Name, file path and certificate of your app (Android), its bundle identifier and Team ID (iOS). macOS: the signature of your app, with its Team ID, and with `checkFiles` the files of its Dart code and assets. Windows: the name in the certificate of your app, or the family name of its MSIX package. Linux: the name of its Flatpak or Snap. Web: the address of the page and of the pages that show it in a frame, only scheme, host and port. The address is in the reason, after the first `:` | Diagnostics |
| `unofficialStore`, `installSource()` | Android: the names of the apps that installed your app and that can update it. iOS: the distributor, the provisioning profile and the name of the store receipt. macOS: the kind of certificate, the folder of your app and its mark of a download. Windows: the source of the MSIX package. Linux: the kind of package and the folder of your app. The answer never holds the folder | Diagnostics. With an app name: Installed apps |
| `obfuscationIssues` | Names in the code of your app | Nothing about the user |
| `bootloader` (Android) | Boot values, and the certificate of a key that the check makes and deletes. The certificate also names your app. Android itself can [get certificates for such keys](https://android-developers.googleblog.com/2022/03/upgrading-android-attestation-remote.html) from a server | Diagnostics |
| `bootloader` (Windows) | One value: how Windows tests the signatures of drivers | Diagnostics |
| `secureHardwareNotAvailable` | If keys are in secure hardware | Diagnostics |
| `passcode`, `devMode`, `adbEnabled` | If a screen lock exists, and developer settings. iOS: if a developer disk image is mounted. macOS: if the account has a password, with no prompt. Never the code of the lock | Diagnostics |
| `systemVPN`, `proxy`, `unsecureWifi` | If a VPN, a proxy, a private DNS server, a user certificate (Android) or an open Wi-Fi is in use. Never traffic or web addresses. The answer of the system can also hold the address of the proxy, the name of the DNS server, the network addresses of the device (Android), or the name and the hardware address (BSSID) of the Wi-Fi (iOS). The package does not use these. Desktop: which network interface the traffic uses, with the own network addresses on Linux and the list of the adapters on Windows. The environment of the app can hold the address of a proxy. A result never has an address, an interface or the name of a network | Diagnostics |
| `timeSpoofing`, `updateTrustedTime()`, `setTrustedTime()`, `trustedNow()` | The clock, the time since the start of the device, and the saved values in the next table. Android also: the build date of the system and the automatic time setting | Diagnostics. On iOS keep it on the device, see [Apple](#apple) |
| `locationSpoofing` | The last location, when your app already has the permission. Android also: new locations that the device gives while the app is on the screen, and the permissions of all visible apps, to find an app that can give false locations. The result never holds the position. Android can count these reads as a location use of your app, for example on the privacy page of the settings | Diagnostics. With an app name: Installed apps |
| `multiInstance` | Folder, process and header of your app. Android also: its loaded files, user id, profile, environment names and the class that starts its screens | Diagnostics. The part after `:` of `host_screen_starter` can name another app: Installed apps |
| `riskyAccessibilityService` (Android) | Names and rights of the accessibility services | Best: do not send it. If you do: Installed apps, and possible health data |
| `malware`, `installedApp()` (Android) | Name, permissions, installer, certificate and icon of other apps that your manifest makes visible | Installed apps |
| `malware` (Windows, macOS) | If a program of your own list `watchedPrograms` runs. Windows gives the names of all running programs: the package leaves out the ones of other people who are signed in, compares the rest and keeps none. macOS is asked only for the names of your list. The reason has the name from your list | Installed apps |
| `deviceBinding` | A key (Android) or a random value (iOS) that the package made. Desktop: the record of the next table, and the identifier of the computer (`MachineGuid` on Windows, `gethostuuid` on macOS, `/etc/machine-id` on Linux), only to compare it. It is never in a result | Diagnostics |
| `appReinstalled` (iOS) | The vendor identifier. It is not in the result | Diagnostics |
| `screenshot`, `screenRecording`, `ongoingCall` | That it happens. Never the picture, the sound or the number | App activity |
| `deviceId()` | Android: `ANDROID_ID`. iOS and desktop: a random value, or the identifier that your app gave. Desktop also: the identifier of the computer, as for `deviceBinding`. It is never in the answer | Device or other IDs (Google), Device ID (Apple) |
| `serverReport()` | A new scan of all your selected checks, and the clock. The text has your challenge, the name of the system (for example `windows`), states and reason keys: no name of another app, no device id | Each type of the checks in it |
| `RuntimeGuardSecrets` | A file of your app. `binding` also runs `appIntegrity`, `toolCheck` also runs `hooks` and `debug` | Nothing about the user. Its status: Diagnostics |
| `deviceKey()` (Web) | Nothing. It makes a random key, and your app gets the public part. **A public key that stays the same is an identifier,** see below | Device or other IDs |
| `systemFacts()` (Web) | Only the facts that you name: for example the time zone, if the app is installed, if a passkey is possible, and the servers that the page used, with no path | Diagnostics. Many facts together: see the warning below |
| `systemFacts()` (Windows, macOS, Linux) | Only the facts that you name, for example if the computer has a TPM. `foreignLibraries` gives the file names of libraries, so it can show which programs a person has, also ones for a disability. `microphoneInUse` tells that an app uses the device of the microphone, and never the sound. `addedRootCertificates` gives only a number | Diagnostics. `foreignLibraries`: Installed apps, and possible health data. Best: do not send it |
| `copySensitive()` | Nothing. It puts your text on the clipboard | Not a result |

**Many facts together are a fingerprint.** The time zone, the browser and some more values can recognise one visitor, also
with no name and no cookie. The facts of a computer can do the same. Privacy law treats this as an identifier. So read only the facts that you need, use them in
the app or the page, and do not send or save them together.

**The public key of `deviceKey()` recognises a browser,** as a cookie does. So use one key for each account, delete it at
the sign-out with `deleteDeviceKey()`, and never send it together with `deviceId()`. The signed bytes need no data of the
user but the account. In the EU it must have consent, or be strictly necessary for the service that the user asked for.

**Send `reasonKeys`, not `reasons`.** A reason can hold the name of another app or of its library after the first `:`.

## What stays on the device

| System | What is stored | When | How it goes away |
|---|---|---|---|
| Android | The key of `deviceBinding`, and a file with its hash | The check runs | `resetDeviceBinding()`, or the user clears the data or removes the app |
| Android | A key for the hardware test | `secureHardwareNotAvailable` or `deviceBinding` runs | The user clears the data or removes the app |
| Android | A file with the trusted time, the time since the start of the device, and salted hashes of `ANDROID_ID` and of the boot identifier | `updateTrustedTime()` or `setTrustedTime()` | The user clears the data or removes the app |
| iOS | Keychain: the random value of `deviceBinding`. The same value is in a file of the app that is in the backup | The check runs | `resetDeviceBinding()` |
| iOS | Keychain: a plain copy of the vendor identifier | `appReinstalled` runs | `resetDeviceBinding()` |
| iOS | Keychain: the `deviceBinding` value that version 0.3.0 or earlier wrote. An other app of your team can still use it, so it stays after an update | An update from that version | Erase of the device. The package has no call for it |
| iOS | Keychain: the value of `deviceId()` | You call it | Erase of the device. The package has no call for it |
| iOS | Keychain: the trusted time and the time since the start of the device. No identifier | `updateTrustedTime()` or `setTrustedTime()` | Erase of the device. The package has no call for it |
| iOS | Keychain: a fixed test word, no data of the user | `appIntegrity` with `teamIds`, `appSigners()` or `binding` | Erase of the device. The package has no call for it |
| macOS, Linux | A file with the trusted time, the time since the start of the device, and salted hashes of the boot identifier and of the computer identifier. macOS also: a system counter that goes on over a restart | `updateTrustedTime()` or `setTrustedTime()` | The user deletes the file |
| Windows | An encrypted file with the same data, but with a hash of the computer name. Also a random value in the registry | `updateTrustedTime()` or `setTrustedTime()` | The user deletes the file. The registry value goes away at sign-out |
| Windows, macOS, Linux | A file with a random identifier of the app (or the one that your app gave), a random salt, and a salted hash of the identifier of the computer. It is not encrypted. On macOS and Linux only the user can open it | You call `deviceId()`, or `deviceBinding` runs. `resetDeviceBinding()` writes a new hash and keeps the identifier | The user deletes the app data. Windows removes it with an MSIX app, and Linux with a Snap. After the uninstall of another app it can stay |
| Web | One item in `localStorage`: the trusted time, the time since the page opened, and hashes of a random value | `updateTrustedTime()` or `setTrustedTime()` | The user clears the site data |
| Web | One item in `localStorage`: the time of the last action of the user in any tab, and the start of this use: two numbers | `RuntimeGuardIdleTimeout(acrossTabs: true)` | The user clears the site data |
| Web | One record in IndexedDB for each name: a random signing key. No script can read its private part | `deviceKey(name)` | `deleteDeviceKey(name)`, or the user clears the site data. Safari also deletes it after 7 days with no use of the site |

- `updateTrustedTime()` and `setTrustedTime()` store the value also when `timeSpoofing` is not selected. The request of
  `updateTrustedTime()` is code of your app: the package makes none.
- Keychain items normally stay when the user removes the app. They do not sync to other devices.
- The text of `copySensitive()` is on the clipboard of the system. iOS removes it after `expiry`, Android has no
  expiry. On Windows and macOS the app removes it after `expiry`, or when you call `clearSensitiveCopy()`, but not when
  the app ended before. The package keeps no copy and never reads the clipboard.

## Google Play: Data safety

- **You send nothing:** nothing to declare for this package. Google does
  [not count data](https://support.google.com/googleplay/android-developer/answer/10787469) that stays on the device.
- **You send results:** we suggest "App info and performance", then "Diagnostics". Purpose: "Fraud prevention,
  security, and compliance".
- **You send names of other apps:** also "Installed apps". Google treats this list as
  [personal and sensitive data](https://support.google.com/googleplay/android-developer/answer/10144311). Tell the
  user in the app and ask for consent first.
- **You send `deviceId()`:** also "Device or other IDs". Read [Device id](device-id.md) first.
- **Apps for children:** this package was not checked for them. Google names the Android ID in its
  [Families policy](https://support.google.com/googleplay/android-developer/answer/9893335). Do not send
  `deviceId()` from such an app.

## Apple

- The package has a privacy manifest: no tracking, no collected data, and the boot time reason `35F9.1`. You do not
  copy it into your app.
- **With this reason, Apple [permits an app to send](https://developer.apple.com/documentation/bundleresources/app-privacy-configuration/nsprivacyaccessedapitypes/nsprivacyaccessedapitype)
  only the time between two events in the app.** It is not clear if a `timeSpoofing` result may leave the device.
  The careful choice is to keep it there. `serverReport()` has each selected check, so it has this one too.
- **You send nothing:** nothing to declare for this package.
- **You send results:** we suggest [these types](https://developer.apple.com/app-store/app-privacy-details/): "Other
  Diagnostic Data", for names of other apps "Other Data Types", for `deviceId()` "Device ID". Purpose: "App
  Functionality". Say "linked to the user" when you send it with an account.
- [Guideline 5.1.1(ii)](https://developer.apple.com/app-store/review/guidelines/) asks for consent also for anonymous
  usage data, or for the full GDPR terms on legitimate interest. A paid function must not depend on this consent.
- Do not combine results to identify a device. Apple
  [forbids it](https://developer.apple.com/support/user-privacy-and-data-use/).

## European Union and United Kingdom

- **A read that stays on the device:** the European data protection board says that it is
  [not "access"](https://www.edpb.europa.eu/system/files/documents/2024-10/edpb_guidelines_202302_technical_scope_art_53_eprivacydirective_v2_en_0.pdf)
  while the information, and all that is made from it, stays there (paragraph 44).
- **A stored value is a separate case.** The law
  [names storage](https://eur-lex.europa.eu/eli/dir/2002/58/2009-12-19/eng) next to access (Article 5(3)). We found no
  source that says if a value that never leaves the device needs consent. Use the checks of the table above only when
  the service that the user asked for needs them, and name them in your privacy text.
- **A result that you send, also only a key:** you need consent, or it must be strictly necessary for the service that
  the user asked for. Protection of a login or a payment fits best. A report at each start of the app fits badly.
- **GDPR:** fraud prevention can be a [legitimate interest](https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng)
  (recital 47). Write down your test, the storage time and who gets the data. Give a way to object.
- **United Kingdom:** the law [names fraud](https://www.legislation.gov.uk/uksi/2003/2426/schedule/A1) in connection with
  the requested service as an example of "strictly necessary". It is no general permission to inspect a device.
- **An accessibility service can point to a disability.** Treat the result as possible health data. Also the key alone
  can show it.

## Text for your privacy policy

Change the parts in brackets, and delete what you do not use:

> To protect your account from fraud, the app checks on your device if [the system or the app was changed]. We receive
> only [the result, the time, the app version and the system version] when you [sign in or make a payment]. We use this
> only for security and keep it for [90 days]. If a check stops you by mistake, contact [address].

> The app stores [a random value] on your device to [see if its data was copied to a different device]. This value does
> not leave your device.

> We receive an identifier of this app on your device. It can stay the same after you install the app again. We use it
> only to [recognise your devices].
