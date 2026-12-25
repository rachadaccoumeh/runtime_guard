# Device id

`deviceId()` gives one identifier for this app on this device. On a phone, the identifier stays the same when
the user removes the app and installs it again. **On a desktop it is in the app data and goes away with it.** It is information for the app, not a check: it has
no state and no action, and the guard does not need to be started. An example of its use: the app
compares it with the value that it saved before.

```dart
final id = await RuntimeGuard.instance.deviceId();
if (id.value != null) {
  // Before you send id.value, read "Privacy and store rules" below.
}
```

The call needs no permission and shows no prompt. The package sends nothing: your app decides if
the value leaves the device. An app that does not use the call stores no value of `deviceId()`,
except on a desktop with the check `deviceBinding`, see [Desktop](#desktop). Some checks store a
value of their own on the device. On iOS, `appReinstalled` stores a copy of the vendor identifier.
On Android, `setTrustedTime` stores a salted hash of the `ANDROID_ID`. The full list is in
[Privacy](privacy.md#what-stays-on-the-device).

| Platform | `kind` | Source of the value | Stays the same after | New value after |
|---|---|---|---|---|
| Android | `androidId` | The identifier that the system gives to the app (`Settings.Secure.ANDROID_ID`). Since Android 8 it is different for each signing key, each user of the device and each device. | The app is removed and installed again with the same signing key. A clear of the app data. | A factory reset. A new signing key. |
| iOS | `keychain` | A random value that the package makes on the first call. It is in a Keychain item that stays on this device and does not sync. | The app is removed and installed again (see the limits). A restore of a backup to the same device. | The user erases the device. A restore of a backup to a different device. |
| Windows, macOS, Linux | `localFile` | A random value that the package makes on the first call. It is in a file of the app, see [Desktop](#desktop). | A new start or an update of the app. | The app data is deleted. |

On web there is no identifier. A browser can sign for your server with
[`deviceKey()`](web.md#a-key-that-signs-for-this-browser).

`kind` is `unknown` when there is no identifier. `value` is then null, and `signals` gives the reason.

| Signal | Meaning |
|---|---|
| `new_identifier` | iOS, desktop: this call made the identifier. It is the first call on this device, or the stored value was lost. `isNew` is true. On a desktop it does not come when the check `deviceBinding` was first. |
| `existing_id_stored` | iOS, desktop: the package stored the identifier that the app gave. |
| `existing_id_differs` | The app gave an identifier that is not the identifier of the answer. |
| `existing_id_rejected` | iOS, desktop: the identifier of the app was empty or longer than 128 characters. It was not used. |
| `keychain_unavailable` | iOS: the device cannot read the item now, for example before the first unlock after a restart. `canRetry` is true: call again later. |
| `identifier_not_stored` | iOS: the Keychain refused the new item. No identifier is returned, because it would change on the next start. |
| `android_id_unavailable` | Android: the system gave no value. |
| `shared_by_all_apps` | Android 7: all apps of one user get the same value. |
| `ios_app_on_mac` | An iPhone or iPad app that runs on a Mac. |
| `win_identifier_from_other_device`, `mac_identifier_from_other_device`, `linux_identifier_from_other_device` | Desktop: another computer made the identifier, so the app data moved. The value is still there. See `resetDeviceBinding()` below. |
| `win_identifier_unreadable`, `mac_identifier_unreadable`, `linux_identifier_unreadable` | Desktop: the file, its folder or the identifier of the computer could not be read, or the file could not be written. The package keeps the file. |
| `win_id_from_path`, `mac_id_from_path`, `linux_id_from_path` | Desktop: the system has no identifier for this app, so its folder has a name from the path of the program. **When the app moves to another folder, it gets a new identifier.** Each Windows app that is not an MSIX package has this signal. |
| `platform_error`, `error:<name>` | The platform side failed. |
| `native_side_missing` | The native code of the package did not answer. |
| `platform_not_supported` | The system has no such identifier, for example web. |

## An app that already has an identifier

Give the identifier that your app uses today as `existingId`:

```dart
final id = await RuntimeGuard.instance.deviceId(existingId: identifierFromYourOldCode);
```

- **iOS and desktop:** when the package has no identifier yet, it stores your value in place of a random one
  (`existing_id_stored`). From then on the package returns it, so your users keep their identifier.
  When the package already has an identifier, that one wins. A different value from the app then
  gives `existing_id_differs`.
- **Android:** the answer is always the identifier of the system. An app that already uses
  `ANDROID_ID` gets the same value. An app that used a different identifier cannot keep it: no
  value that an app stores stays after an uninstall. `existing_id_differs` shows this case.

## Desktop

The file is `runtime_guard_device.record`. It has a random identifier, a random salt and a hash of the salt with the
identifier of the computer. The identifier of the computer itself is never in the file, in an answer or in a log, and
also not as a plain hash.

| System | Folder | Identifier of the computer |
|---|---|---|
| Windows | `%LOCALAPPDATA%`, then the family name of the MSIX package or `runtime_guard_<hash of the path>`. In an MSIX app, Windows keeps it with the package | `MachineGuid` in the registry |
| macOS | `~/Library/Application Support/<bundle identifier>`, with the App Sandbox in the container of the app | `gethostuuid` |
| Linux | `$XDG_DATA_HOME` or `~/.local/share`, then the application id | `/etc/machine-id` |

- **The value is random and in the app data.** It goes away when somebody deletes this data, also when the user removes an
  MSIX app or a Snap. After the uninstall of another app it can stay, for example with an EXE installer.
- **Each user of the computer has an own identifier.** A copy of the file for another user of the same computer gives the same
  identifier and no signal.
- **Two computers from one disk image share the identifier** when the image already has the file. They get no signal when
  they also have the same identifier of the computer.
- **A copy of the app data on another computer** gives the old identifier with the signal `..._from_other_device`. After
  you verified the user, `resetDeviceBinding()` accepts the new computer and keeps the identifier. It deletes a file
  with damaged content, and the next call then makes a new identifier. When the disk gives an error, nothing changes. A
  home folder that more than one computer uses gives this signal at each change of the computer, see
  [Limits](limits.md#checks-for-desktop-and-web).
- **The check `deviceBinding` uses the same file and also makes it.** Then a later `deviceId()` gives the value with no
  `new_identifier`, and it does not store your `existingId`. So call `deviceId()` before the first `start()` with this
  check when your app uses `isNew` or `existingId`. See also [Limits](limits.md#checks-for-desktop-and-web).

## Limits

- **The identifier is a claim, not a proof.** A changed app or a script can send any value. On the
  server, use it together with a device and app proof (Play Integrity, App Attest).
- **iOS, after the app is removed:** the Keychain item stays today, but the system does not promise
  it. Apple calls it an implementation detail. When the item is lost, the next call makes a new
  identifier with `new_identifier`.
- **iOS, a changed system:** a jailbroken device can read and change the item.
- **Android:** a second user of the device, a work profile and an app that runs inside another app
  get a different value. A device with root access can change the value.
- **Desktop:** the user can read, change, copy and delete the file.
- The call identifies an install on a device. It does not identify a person, and it does not
  survive an erase of the device.

## Privacy and store rules: the duty of the app

The package only gives the value. An app that sends it to a server must do these things:

- Tell the users in the privacy text, and declare a device identifier in the privacy forms of both
  stores.
- Never link the value to an advertising identifier.
- **Google Play:** read the User Data policy before you use the call on Android. It prohibits a link
  between a persistent device identifier and personal data, with IMEI, IMSI and SIM serial number as
  its examples. It does not name `ANDROID_ID`. But Google calls it (SSAID) a persistent device identifier
  in its [policy on the advertising identifier](https://support.google.com/googleplay/android-developer/answer/9857753).
  So a link between this value and a signed-in user can break the policy. Google's guidance for
  identifiers prefers a value that is new after a reinstall, and Play Integrity for protection against
  abuse. The app owner decides if the use fits the policy.
- **Apple:** an app must not derive data from a device to identify it. The value here is random and
  is not derived from the device.

## Tested state

State on 2026-12-09, example app:

| Device | Result |
|---|---|
| Android 12 emulator | The same value on the first install, on a second start, after the app was removed and installed again, and after a clear of the app data. |
| Android 17 emulator | The same value after the app was removed and installed again. A different value from the Android 12 emulator. |
| iOS 27 simulator | The first call gives `new_identifier`. The same value after the app was removed and installed again. A different `existingId` gives `existing_id_differs`. |

In a cloud test lab on 2026-12-13 (see [Status](status.md)), a real phone with Android 11 gave the kind
`androidId`, and a real iPhone gave the kind `keychain` with `new_identifier`.

On a desktop, see [Status](status.md#device-id-and-copied-app-data-on-desktop).

Not tested: a second install on a real phone, a factory reset, a restore of a backup to a different
device, the Keychain before the first unlock, an iPhone app on a Mac, a second user or a work
profile. The step that stores `existingId` on iOS has unit tests only.
