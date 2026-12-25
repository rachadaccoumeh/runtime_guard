# Location spoofing

The check has these signals. Each one is a reason of the result.

| Reason | Platform | Meaning |
|---|---|---|
| `mock_location` | Android | A location of the last 5 minutes has the mock mark. The system sets the mark itself, so a fake GPS app cannot remove it. |
| `mock_app_selected:<package>` | Android | The device permits this app to give mock locations (Developer options, "Select mock location app"). It needs no location permission. |
| `satellite_provider_replaced` | Android | A test provider has taken the place of the satellite provider of the system and does not declare that it needs satellites. It needs no location and no location permission, so it is found before the first false location arrives. A test provider that copies the real values is not found by this signal. |
| `location_class_hooked` | Android, iOS | A hook inside the app has replaced code of the location classes, or the device has a changed system that does the same (found on a desktop app player, see [Status](status.md)). The check makes a location with known values and reads them back; on iOS it also checks that the code of the location methods is in a system library. It makes one test location with a provider name of its own and one with the name of the satellite provider, and it reads the position, altitude, accuracy, speed, bearing, the old mock extra and both methods that give the mock mark. Tools that change positions inside the app fail this test: the source code of 5 current tools (HideMockLocation, UnMockGPS, LocationSpoofer, GpsSetter, XposedFakeLocation) shows that each one changes a value that the test reads, while the tool is active inside the app. Tested with GpsSetter 1.2.10 (found); the other 4 tools are not tested. A tool that hides the mock mark fails it on Android 12 and later; on Android 7 to 11 the app cannot set the mark on its test location, so there only the old mock extra is tested. On iOS the value of the simulation mark cannot be tested, only the place of its code. It needs no location and no permission. |
| `location_method_native` | Android | The system reports a method of the location class as native code. The system has these methods in managed code, and some old hook frameworks set this mark on a method that they replace. A current hook framework does not set it. From one source, not tested with a tool. It needs no location and no permission. |
| `location_service_replaced` | Android | The object through which the app talks to the location service is not the object of the system. An app-cloning host with a location function puts its own object there, so that it can answer in the place of the system. The common open-source families (VirtualApp, BlackBox and its forks) do it. It needs no location and no permission. Proven with Dual Space 6.0.8 from Google Play and with NewBlackbox 2.0. |
| `passive_provider_missing` | Android | The provider list of the location service has no passive provider. The system has it on each device. The BlackBox family answers with a fixed list that does not have it. It needs no location and no permission. Proven with NewBlackbox 2.0. |
| `location_creation_time_invalid` | Android | A location has a creation time (counted from the device start) inside the first second. The system gives each location a real creation time. The BlackBox family leaves the value at 0, and VirtualApp uses one fixed small value; their locations have no mock mark. It needs a location permission. Not produced in a test. |
| `simulated_location` | iOS 15+ | The system marks the location as software simulation. Many computer tools that change the iPhone location use this service and get the mark. Developers report tools that do not get it, so no mark is not proof of a real location. |
| `accessory_location` | iOS 15+, only with `IosGuardConfig(accessoryLocationIsThreat: true)` | The system marks the location as given by an external accessory. CarPlay and a satellite receiver that connects to the iPhone set this mark, so most such locations are honest. A tool that sends false positions as an accessory gets this mark and not the simulation mark. Off by default: decide in the app what it means for your users, for example [record it and do not block](#record-an-accessory-location-and-do-not-block). |
| `simulated_values` | iOS | The location has the fixed values of a simulated location: accuracy of exactly 5 meters, no altitude, no speed, no course. On the simulator, a simulated route that moves has a speed: there only the system mark shows it, so iOS 13 and 14 give no sign for such a route. |

How to use it:

- Give the app its location permission first, then call `start()`. The package never asks for a
  permission. Without one, the mock mark cannot be read and the result is `unknown`.
- Judge the position that the app uses, too. The app and the package can read different locations, and
  `scan()` reads only the recent locations that the system holds. Read the mark on your own position:
  `Location.isMock` on Android 12 and later (`isFromMockProvider` before),
  `sourceInformation?.isSimulatedBySoftware` of the location that the delegate gives on iOS 15 and
  later. This mark means "send it to review". No mark means "not known", not "real": a Flutter location
  plugin can also give `false` when it has no value.
- Call `scan()` at the moment that the location counts, for example before a check-in. On Android
  the package also listens to each new location and reports a change at once.
- A false location can have no mark, for example from a rooted or jailbroken device with a changed
  system, or from an app-cloning host that gives its own locations to the app. The location check
  does not always see these. Select these checks together with `locationSpoofing`: `privilegedAccess`,
  `bootloader`, `hooks`, `multiInstance`, `simulator`, `appIntegrity` and `devMode`. Use
  `ThreatAction.report` for `devMode` and `bootloader`: honest developers and owners of an unlocked
  phone have these states.
- An external satellite receiver on Android can work as a mock provider. Its honest user, for example
  a field worker, gets `detected`. Give this user another way, for example a review by a person.
- The location button of Android 17 gives the precise location only for a session. An app that uses
  only this button should call `scan()` after the tap, in that session. A scan at the start of the
  app can give `unknown` (`no_location_permission`). Not tested.
- Satellite data (number of satellites, raw measurements) is not used: current root tools send
  false satellite data too, so it gives no proof.
- A comparison of the satellite position with cells, Wi-Fi networks or motion sensors is not built in. On real phones
  under false radio signals, [a comparison with the network position](https://arxiv.org/pdf/2506.12580) found 36 to
  54 % of the false positions, with 5 to 15 % false alarms. On an honest phone each of these sources can be absent or
  old. So a missing source means "unknown", and a conflict is a reason for a review on your server and not for a block.
- Send the location to your server and check it there too, see [Steps on your server](#steps-on-your-server).
- To let the check see a mock location app that is not in the built-in list, add the launcher
  `<queries>` entry of [Platform setup](platform-setup.md) to your app.

## Record an accessory location and do not block

CarPlay sets the accessory mark, so do not block for it. This configuration records it:

```dart
const RuntimeGuardConfig(
  enforce: kReleaseMode,
  checks: {Threat.locationSpoofing: ThreatAction.blockScreen},
  ios: IosGuardConfig(accessoryLocationIsThreat: true),
  reasonStrengths: {'accessory_location': ReasonStrength.weak},
)
```

The state is `detected` with the reason `accessory_location`, but `isThreat` is false and no action
runs. A strong reason, for example `simulated_location`, still blocks. Do not add
`Threat.locationSpoofing` to `strictThreats`: then the weak reason blocks too.

## Steps on your server

Only a server has a trusted time and the history of the user. No step proves that a position is real.

1. **Record.** Save the position, its accuracy and age, its own mark, the state and the reasons of the
   scan, and an event ID. Keep the time of the event and the time of the upload apart: a record that
   waited offline comes late. Mark such a record as "not checked yet", also when the result is `clean`.
2. **Check.** Count each event ID only one time, and do not judge a repeated upload as an attack: an
   honest app sends a record again when the answer was lost. An attestation (Play Integrity, App Attest) shows a
   changed app or device, not a false position.
3. **Review.** Compare the distance and the time between two records that were sent live. Subtract both
   accuracy values from the distance first, and do not judge two positions that are only seconds
   apart. Do not use the upload time of an offline record. A jump is a reason for a review, not for a
   block: a plane, a bad accuracy or a radio signal that disturbs the satellites of a whole area can
   give an honest user a jump. A position that does not agree with the network address is also only
   a hint. We know no measured limit for the speed, so select your own and test it.
4. **Second proof.** When the action has a high value, or the review has a doubt, ask for one more proof
   at the place, for example a code that changes or a check by a person.
