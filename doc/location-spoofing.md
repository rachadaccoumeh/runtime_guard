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
| `location_creation_time_invalid` | Android | A location has a creation time (counted from the device start) inside the first second. The system gives each location a real creation time. The BlackBox family leaves the value at 0, and VirtualApp uses one fixed small value; their locations have no mock mark. It needs a location permission. Not tested with a host. |
| `simulated_location` | iOS 15+ | The system marks the location as software simulation. Computer tools that change the iPhone location use this service. |
| `accessory_location` | iOS 15+, only with `IosGuardConfig(accessoryLocationIsThreat: true)` | The system marks the location as given by an external accessory. CarPlay and a satellite receiver that connects to the iPhone set this mark, so most such locations are honest. A tool that sends false positions as an accessory gets this mark and not the simulation mark. Off by default: decide in the app what it means for your users, for example record it and do not block. |
| `simulated_values` | iOS | The location has the fixed values of a simulated location: accuracy of exactly 5 meters, no altitude, no speed, no course. |

How to use it:

- Give the app its location permission first, then call `start()`. The package never asks for a
  permission. Without one, the mock mark cannot be read and the result is `unknown`.
- Call `scan()` at the moment that the location counts, for example before a check-in. On Android
  the package also listens to each new location and reports a change at once.
- A false location with no mock mark needs a changed environment: a rooted device with a changed
  system, or an app-cloning host that gives its own locations to the app. The location check
  cannot see these two. Select these checks together with `locationSpoofing`: `privilegedAccess`,
  `bootloader`, `hooks`, `multiInstance`, `simulator`, `appIntegrity` and `devMode`.
- Satellite data (number of satellites, raw measurements) is not used: current root tools send
  false satellite data too, so it gives no proof.
- Send the location to your server and check it there too: a jump that no real travel can make, and
  a position that does not agree with the network address. An attestation from your server (Play
  Integrity, App Attest) shows a changed app or device.
- To let the check see a mock location app that is not in the built-in list, add the launcher
  `<queries>` entry of [Platform setup](../README.md#platform-setup) to your app.
