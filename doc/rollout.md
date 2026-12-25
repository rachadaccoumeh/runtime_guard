# Rollout

A check that blocks an honest user costs you that user. So measure first, and block later.

## 1. Report only

Release the app with `enforce: false` and `ThreatAction.report` for each check, as in the first example
of the [README](../README.md#use). Send the results to your server with the reason keys only, see
[Send results to your server](../README.md#send-results-to-your-server).

For each result, store the check, the state, `isThreat`, the reason keys, the system version, the device
model and the app version.

## 2. Count devices, not events

One device can send the same result many times. Count how many different devices reported a strong
reason, and how many devices ran the check.

No false alarm in a test does not mean that the rate is zero. The true rate can still be about 3 divided
by the number of devices (with 95 percent confidence):

| Devices with no false alarm | The true rate can still be |
|---|---|
| 300 | about 1 percent |
| 3,000 | about 0.1 percent |

This is true only for devices that are like your users. Look at each system version and each phone maker
separately. A small app never gets enough devices for each group: it can stay on `report`, or protect only
one action (step 4).

This package has no public number for its rate of false alarms.

## 3. Read the reasons that honest users have

These reasons are strong by default, and an honest user can have them:

| Reason | Who has it | What to do |
|---|---|---|
| `service:<service>` | A user of a password manager. On Android 7 to 11 also a user of a screen reader | `acceptedApps` |
| `clone_or_private_profile` | A user of a dual app or of the private space (Android 13+) | `report`, or make it weak |
| `system_proxy`, `http_proxy`, `https_proxy`, `socks_proxy`, `automatic_proxy` | A user in a company, in a school or with some mobile carriers | `report`, or make them weak |
| `vpn_transport`, `tunnel_interface` | A user with a VPN. On iOS some system services too | `report`, or make them weak |
| `installer:<name>` | A user of another store or of a phone transfer tool | `allowedInstallers` |
| `installer_unknown`, `installer_of_record_only` | A user who removed the store app later, who got the phone with the app on it, or with an install from before Android 11 | `report`, or make them weak. `allowedInstallers` does not permit them |
| `vendor_identifier_changed` | On iOS, a user who removed all your apps and installed one again. A developer [reported on iOS 11](https://openradar.appspot.com/35746735) that a restore of the same iPhone from its own backup, and a change between a TestFlight and an App Store build, do the same. Not tested here | `report`, verify the user again, then call `resetDeviceBinding()` and `scan()`. Never `blockScreen`: it covers the sign-in page |
| `device_key_missing` | On iOS, a user who restored a backup on a new iPhone | `report`, verify the user again, then call `resetDeviceBinding()` and `scan()` |
| `ro_debuggable` | A user of a custom system (for example LineageOS or /e/OS) on Android 13 or earlier, also with no root. Such a build permits root through `adb` | `report`, or make it weak when you accept these systems. `trustedBootKeys` changes only the `bootloader` check |
| `audio_mode` | A user with another app that holds the call mode with no call, see [Limits](limits.md) | `report`, or stop only one action |
| `clock_skew` | A user whose mobile carrier sends a wrong time, or who keeps the clock some minutes ahead, see [Limits](limits.md#changed-clock) | `report`, or use the server time for the action and do not block |
| `win_data_from_other_device`, `mac_data_from_other_device`, `linux_data_from_other_device` (weak) | A user who moved to a new computer with the old data. With a home folder on a network, each change of the computer | `report`, verify the user again, then call `resetDeviceBinding()` |
| `verified_boot_yellow`, `attested_boot_self_signed` | A user of a locked phone with another system | `trustedBootKeys` |
| `developer_options`, `usb_debugging` | A developer, or a user who changed a setting one time | `report` |
| `computer_player_feature` | A user of Google Play Games on a computer | `ignoredReasons`, when you publish there |

To make a reason weak:

```dart
reasonStrengths: {'clone_or_private_profile': ReasonStrength.weak},
```

[Limits](limits.md) has more cases for each check.

## 4. Turn on one action at a time

1. Select one check with a clean record on your users.
2. Use `blockScreen` first. The user reads what is wrong and can try again. `close` ends the app, and the
   user can think that it crashed.
3. Set `enforce: kReleaseMode`, so that development builds stay open. Keep all other checks on `report`.
4. Wait, read the reports, then take the next check.

You can also protect one action and not the full app. `isThreat` has the same meaning with `report`:

```dart
final results = await RuntimeGuard.instance.scan();
final isHooked = results.any((r) => r.threat == Threat.hooks && r.isThreat);
if (isHooked) {
  // Refuse the payment and tell the user why. The rest of the app stays open.
}
```

## 5. Keep a way back

Let your server tell the app if it enforces. When a check goes wrong, you change one value and do not wait
for a store update. A second `start()` replaces the configuration:

```dart
RuntimeGuardConfig guardConfig({required bool enforce}) => RuntimeGuardConfig(
      enforce: enforce && kReleaseMode,
      checks: {
        Threat.privilegedAccess: ThreatAction.blockScreen,
        Threat.hooks: ThreatAction.report,
      },
    );

await RuntimeGuard.instance.start(guardConfig(enforce: enforceFromYourServer));
```

You can also have one switch for each check. Then a bad check goes off and the others stay. This is most
important for desktop and web, where a new check meets many different computers. Read your switches **before**
`start()`, from the value that you saved in the last run:

```dart
/// The names of the checks that your server turned off, for example {'hooks'}.
RuntimeGuardConfig guardConfig(Set<String> turnedOff) => RuntimeGuardConfig(
      enforce: false,
      checks: {
        for (final threat in const [Threat.hooks, Threat.debug])
          if (!turnedOff.contains(threat.name)) threat: ThreatAction.report,
      },
    );
```

Call `start()` after `runApp()` on desktop. A native error in a check can end the app, and Dart cannot catch it. Before
the first frame, the app would then end at each start, and no switch could come from your server.

The switch is not a protection: a person who controls the phone can change it, as each other part of the
app. A person can also block the request, so plan for no answer:

- **Save the last value on the device and use it when the server does not answer.** Do not read "no answer" as
  "off": then each user can turn off all blocks with no network.
- **Choose the value for the first start with care.** With `false`, a blocked request turns the blocks off.
  With `true`, a check that goes wrong also stops an honest user who has no network.

## 6. Be careful with `unknown`

`unknown` means that the check got no answer. It never blocks, unless you put the check in
`unknownIsThreat`. Some checks give `unknown` on honest phones, for example `locationSpoofing` with no
location permission, and `timeSpoofing` before the first `setTrustedTime` and after a restart of the device
(on iOS also of the app) with no new one.

On desktop and web, `unknownIsThreat` counts only for `timeSpoofing`. An update of the app that runs, a slow computer
or a read that the system refuses gives `unknown` there and never a block.

`unknownIsThreat` is one set for all systems. The configuration holds normal Dart values, so select them
for each system:

```dart
unknownIsThreat: {
  if (defaultTargetPlatform == TargetPlatform.android) Threat.bootloader,
},
```

An emulator and some phones give no boot state, so this example can block them.

## 7. Before you update the package

Read [CHANGELOG.md](../CHANGELOG.md). A new strong reason, or a `clean` that becomes `unknown`, can block
users with no change in your app. Go back to `report` for the checks that changed.

## The texts for the user

The default texts are in English, and some of them tell the user to change a setting, for example "Please
turn off your VPN to continue." App Review guideline 2.4.4 says that an app must not suggest changes of
system settings that are [unrelated to its core functionality](https://developer.apple.com/app-store/review/guidelines/).
We know of no app that was refused for this text. To be safe on iOS, extend `RuntimeGuardMessages` and only
name the problem: "This app does not work while a VPN is active."

On Google Play, rule 2.2.4 does not permit an app to
[encourage or incentivize users](https://support.google.com/googleplay/android-developer/answer/17006354) to disable
other apps or to change settings, unless it is part of a "verifiable security service". A block that ends only
after the change can be such an incentive, with any text. So use `report`, or stop only one action.

## Users in the European Union

This is information, not legal advice. See also [Privacy](privacy.md#european-union-and-united-kingdom).

- The French authority CNIL recommends to tell the user about a device that is not intact,
  [and not to block](https://www.cnil.fr/sites/default/files/2025-04/recommandation-applications-mobiles-modifiee.pdf)
  (in French).
- Shops and consumer banks must [work with assistive technology](https://eur-lex.europa.eu/eli/dir/2019/882/oj/eng)
  since 28 June 2025. Very small service companies are exempt. So do not block all users of
  `riskyAccessibilityService`: on Android 7 to 11 a screen reader from a store gives this result too.
