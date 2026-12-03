## Unreleased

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
- Android build: the package now builds in an app that uses a different Android Gradle Plugin version
  than the package names (found with an app on 9.0.1).

## 0.0.1

- First version: 21 checks, 3 actions for each check (report, block screen, close), a default block
  screen, and 3 window protections for Android.
- After an independent review: a restart during a scan no longer loses the scan; start and stop run in
  order; platform errors and slow scans give `unknown` and never throw; a source that cannot be read
  gives `unknown`, not `clean`; "automatic time off" alone is not a threat; wrong certificate hashes
  are refused; stale locations are ignored; the iOS install-source call has a working time limit.
