# Standards

**This package alone does not meet any standard.** It gives signs from inside the app. Your app and your
server must do the rest. This page is not legal advice, and no test lab checked the package.

## OWASP MASVS

OWASP says about the resilience controls:

> The absence of these measures does not in itself constitute a vulnerability.

It also warns that the many different phone systems "can lead to false positives, potentially excluding
legitimate users" ([MASVS-RESILIENCE](https://github.com/OWASP/masvs/blob/master/Document/11-MASVS-RESILIENCE.md)).
So start with `report`, see [Rollout](rollout.md).

| Control | The package | Your app | Your server |
|---|---|---|---|
| [RESILIENCE-1](https://github.com/OWASP/masvs/blob/master/controls/MASVS-RESILIENCE-1.md): integrity of the platform | `privilegedAccess`, `bootloader`, `simulator`, `secureHardwareNotAvailable`, `multiInstance` | Select the actions | Device proof: Play Integrity, App Attest |
| [RESILIENCE-2](https://github.com/OWASP/masvs/blob/master/controls/MASVS-RESILIENCE-2.md): protection against a changed app | `appIntegrity`, `unofficialStore` | Give the certificate values | App proof |
| [RESILIENCE-3](https://github.com/OWASP/masvs/blob/master/controls/MASVS-RESILIENCE-3.md): protection against static analysis | `obfuscationIssues` only reports a build with no obfuscation. [Hidden values](hidden-values.md) hides the values of one file from a text search | Build with `--obfuscate` and code shrinking | Keep real secrets here |
| [RESILIENCE-4](https://github.com/OWASP/masvs/blob/master/controls/MASVS-RESILIENCE-4.md): protection against dynamic analysis | `hooks`, `debug`, `automation`, `denyDebugger` (iOS) | Select the actions | - |
| [PLATFORM-3](https://github.com/OWASP/masvs/blob/master/controls/MASVS-PLATFORM-3.md): secure use of the screen | `setScreenCaptureBlocked`, `setOverlayWindowsBlocked`, `setScreenControlBlocked` (Android), `setAppSwitcherCovered` (iOS), `coverWhenInactive` (desktop and web) | Text field settings, short notifications | - |
| [STORAGE-2](https://github.com/OWASP/masvs/blob/master/controls/MASVS-STORAGE-2.md): no leak of data | `copySensitive` for the clipboard, `protectFile` and `hardenProcess` on some desktops | Logs, backups | - |
| [NETWORK-2](https://github.com/OWASP/masvs/blob/master/controls/MASVS-NETWORK-2.md): pinning | Nothing. `proxy` only reports a sign | Pinning, see [Network and storage](network-and-storage.md) | Plan each change of a certificate |
| [CODE-1](https://github.com/OWASP/masvs/blob/master/controls/MASVS-CODE-1.md): an up-to-date system | Nothing | The lowest system version of the app | - |

[Limits](limits.md) says what each check cannot find, and [Status](status.md) says what was tested.

## Payments and banks

- **PCI MPoC** (card payments on a phone): the package does not meet it. By a
  [vendor summary](https://promon.io/resources/knowledge-center/pci-mpoc-compliance-mobile-payments-cots),
  the standard asks for attestation and monitoring and for an attack rating of parts of the software. We did
  not read the standard itself.
- **Bank rules** are different in each country. Read the original text. One example, for banks in India
  ([directions of the RBI, paragraph 68](https://www.rbi.org.in/scripts/NotificationUser.aspx?Id=13642&Mode=0)):

| The rule names | Sign or part of the package | What is missing |
|---|---|---|
| Checks for a vulnerable system, bad apps and insecure Wi-Fi | `privilegedAccess`, `malware`, `unsecureWifi` | The system version. iOS cannot list other apps |
| Find remote access apps "to the extent possible" and stop the login | `malware` with `AndroidGuardConfig.remoteAccessApps` | iOS cannot list other apps |
| Check for a rooted or jailbroken device (the bank "may explore" it) | `privilegedAccess` | A hidden root tool, see [Limits](limits.md) |
| Bind the app to the device | `deviceBinding`, `deviceId()` | The registration of the device on your server |
