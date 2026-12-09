# 9. What a device id can be

File 2.8 requires a device id on every request and registers the device at sign-in.
The platforms offer several values. Each one has limits. This file gives the facts, a pattern
that works on the two platforms, and the store rules.

"Not documented" in this file means: the vendor pages do not say it. Test it on your own devices.

## 9.1 The values on iOS

- **Vendor identifier (`identifierForVendor`):**
  - The same value for all apps of one vendor on one device.
  - It changes when the user deletes all apps of that vendor and installs one again.
  - It can also change for test builds.
- **A random value in the Keychain:**
  - With a `ThisDeviceOnly` class, it does not move to another device. It comes back only with
    a restore to the same device.
  - Today it usually stays after the user deletes the app. Apple says that this was never part
    of the interface contract. Apple removed it one time in a test version of iOS, then
    brought it back.
- **DeviceCheck bits:**
  - Apple keeps 2 bits for each device and developer team. Your server reads and writes them.
  - The app gets no id.
  - Apple says (in a conference session, not in the reference pages) that the bits stay after a
    reinstall, a change of owner and a full erase of the phone.
  - You decide when to reset them, for example when a device is sold.
- **App Attest key:**
  - One key for each user account on each device, in the secure hardware.
  - It stays through app updates.
  - It does not survive a reinstall, a move to another device or a restore from a backup.

## 9.2 The values on Android

- **`ANDROID_ID`** (Android 8 and higher):
  - One value for each combination of app signing key, user and device.
  - It stays when the app is removed and installed again with the same signing key.
  - It can change after a factory reset, or when the signing key changes.
  - Each user of a device gets a different value.
  - Before Android 8, it was one value for all apps of a device user.
- **An Android Keystore key:**
  - It cannot be exported. On many devices it stays in secure hardware.
  - It is a key, not an id. The app can prove that it holds the key (file 6.4).
- **Content protection id (Widevine):** an identifier for each app, made for protected media.
  Google recommends it only for that purpose. What it survives is not documented.
- **Play Integrity device recall** (in beta, only for apps that Google accepts):
  - Google keeps 3 bits for each device and developer account. Your server reads and writes them.
  - They stay after a reinstall and after a device reset.
  - Google keeps them for 3 years after the last read or write.
  - They are only for protection against abuse. Google forbids their use to track a user or a device.
  - They need a user account with a Play licence. They do not work on emulators.
- **Hardware ids** (IMEI, serial number, MAC address): normal apps cannot read them on current
  Android versions.

## 9.3 A random id that the app makes

- Google recommends this (or a Firebase installation id) for most uses that are not advertising.
- It is new after each reinstall. On Android it is also new after "clear data".
- Keep it out of the backup (file 6.2). If not, a restore copies the same id to the new phone,
  and two phones show one id.

## 9.4 Comparison

| Value | Scope | App removed and installed again | New phone (backup or transfer) | Factory reset | The app can read it |
|---|---|---|---|---|---|
| iOS vendor identifier | vendor + device | new value, if all apps of the vendor were removed | new value | not documented | yes |
| iOS Keychain value, `ThisDeviceOnly` | app (or a group of apps of one team) | usually stays (no promise by Apple) | does not move | not documented | yes |
| iOS DeviceCheck bits | developer team + device, on Apple's servers | stay | not documented | stay | no: the server only, 2 bits |
| iOS App Attest key | user account + install | new key | new key | new key | no: the key stays in the hardware |
| Android `ANDROID_ID` | signing key + user + device | stays (same signing key) | new value | can change | yes |
| Android Keystore key | app | not documented | does not move | not documented | no: the key cannot be exported |
| Play Integrity device recall | developer account + device, on Google's servers | stays | not documented | stays | no: the server only, 3 bits |
| Random id made by the app | install | new value | copied, if it is in a backup | gone | yes |

## 9.5 A pattern: one id that stays after a reinstall

Many apps need one id for "this app on this phone" that stays when the user removes the app
and installs it again, and that is gone after a factory reset. Neither platform has one call
for this. This pattern gives it. It needs no permission from the user.

| Platform | Value |
|---|---|
| Android 8 and higher | `ANDROID_ID` |
| iOS | a random value that the app makes one time and keeps in the Keychain, with the class "after first unlock, this device only" (`AfterFirstUnlockThisDeviceOnly`), not synchronised |

Rules for the pattern:

- **iOS, the Keychain class.** Use "after first unlock, this device only". The default class
  ("when unlocked") cannot be read each time the phone is locked, so it also fails when the app
  runs in the background.
- **iOS, Keychain not readable.** After a restart, the item cannot be read until the user
  unlocks the phone one time. The app then has no id. It sends no id and tries again later.
  It never sends a substitute value (for example the vendor identifier): the server then sees
  a different device.
- **iOS, token cleanup.** The cleanup of old tokens after an install (file 6.2) must not delete
  this item. If it does, the id is new after each reinstall.
- **An app that already has an id from another source** keeps that value when it moves to this
  pattern. If not, every user looks like a new device on the same day.
- **A second user or a work profile** on the same phone gets another value on Android.
- **A new signing key** gives a new value on Android. Plan this before a key change.
- **iOS gives no promise** that the Keychain value stays after the app is deleted (9.1). The
  server rule for a new device (file 2.8) must work when the value is new.
- **Test these events** on your own test phones: reinstall, clear data, restore of a backup to
  another phone, factory reset. Write down what the server does for each one.
- The id is a claim (9.7). It does not replace the device and app proof (file 1).

This package has a call that follows this pattern (see the package README, section "Device id").

## 9.6 Store and privacy rules

The owner of the app reads the current store rules and decides. This guide does not decide it.

- **Apple:** the developer agreement forbids data that is derived from a device to identify it
  uniquely (fingerprinting). The vendor identifier is allowed for analytics across the apps of
  one provider.
- **Google, best practices for identifiers:**
  - avoid hardware ids;
  - prefer an id that the user can reset (an installation id or a random id);
  - for abuse detection, use Play Integrity;
  - Google does not recommend to keep data through a reinstall for user preferences.
- **Google Play, user data policy:** a persistent device identifier may not be linked to other
  personal and sensitive user data, or to an identifier that the user can reset. The exceptions
  are telephony linked to a SIM identity and enterprise device management.
  - The policy text gives IMEI, IMSI and SIM serial number as examples. It does not name `ANDROID_ID`.
  - Another Google page names `ANDROID_ID` (SSAID) in a list of persistent device identifiers.
  - So a link between `ANDROID_ID` and a user account can come under this rule. Read the
    current policy text, decide, and write the decision down.
- **Privacy:** a device id that is linked to a user is personal data in many countries.
  - Tell the user about it in the privacy text and in the data forms of the stores.
  - Write its purpose and its retention period into the log inventory (file 7).
  - Delete the device record when the account is deleted.

## 9.7 What no value can do

- No value that the app can read survives a factory reset, cannot be faked, and is allowed by
  both stores.
- The values that survive a reset (DeviceCheck bits, device recall) are a few bits on the
  vendor's server. They are not an id.
- An attacker who controls the phone can copy or change every value that the app reads.
- So the server identifies an **install**, not a physical phone:
  - Treat a new install as a new device, with the rules of file 2.8.
  - Bind the device record to a key in secure hardware when you can: an App Attest key (file 1)
    on iOS, or a Keystore key together with a Play Integrity proof on Android. A copied id
    string is then not enough.
  - Use the vendor bits for facts like "this phone already did this action".
