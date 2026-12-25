# Hidden values (`secrets.env`)

`RuntimeGuardSecrets` keeps values such as an API key out of the app file as readable text. It is
optional: nothing changes until you add the file.

> **Limit: this hides values, it does not make them secret.** The app must open a value to use it,
> so a person who can run code on the phone (root and a hook tool) can read it. **The key that opens the
> values is in the same file, and the format is public.** So a person who takes the file out of the app can
> open it with no run of the app. It stops automatic scanners and a person who searches the app file for
> readable text, not more. A real secret, for example a payment key or a key that can change data, stays on
> your server.

**First, restrict each key at its provider.** This helps more than hiding it. For example, Google Maps can
limit a key to [your app and to selected services](https://developers.google.com/maps/api-security-best-practices).

**Keep a real key on your server.** This is also the first choice of
[OWASP](https://mas.owasp.org/MASWE/MASVS-STORAGE/MASWE-0004/) and
[Google](https://developer.android.com/privacy-and-security/risks/insecure-api-usage):

| Value | Where it belongs |
|---|---|
| A key that its provider limits to your app, for example a maps key. The Firebase configuration | In the app. `secrets.env` hides it from scanners |
| A key that costs money, reads private data or changes data | Only on your server. The app calls your server, and your server calls the provider with the key |
| The proof of the signed-in user | A token with a short life from your server, for example 1 hour |

- Your server then checks the user, limits the count of requests, and can ask for a device proof, see
  [Server report](server.md).
- **To stop a stolen key, cancel it at its provider.** A value that a person copied works until then. An update
  of the app or a flag from your server does not stop it.
- **Do not put a real key into Firebase Remote Config** or a file that the app loads: the user can read
  [each value](https://firebase.google.com/docs/remote-config) that the app gets. A flag that turns off an old
  app version is a good use of it.

**Export form of Apple.** The values open with ChaCha20 in Dart, which is not from the system of Apple. For such
encryption, App Store Connect can ask for a
[French declaration](https://developer.apple.com/help/app-store-connect/reference/app-information/export-compliance-documentation-for-encryption)
when you publish in France. HTTPS with `dart:io` is also such encryption, so an app that uses it has this
question already.

**Do not use it on web.** Each visitor can download the file, and the checks below do not run there.

**Set up (one time)**

1. Make `secrets.env` in the root of your app, and add it to `.gitignore`:

   ```
   # comment
   MAPS_KEY=AIza...
   TOKEN="text with spaces"
   ```

   A comment must have its own line: in `A=1 # note`, the text ` # note` becomes a part of the value.
   `export A=1` stops the build.

2. Add it to `pubspec.yaml` with the transformer of this package:

   ```yaml
   flutter:
     assets:
       - path: secrets.env
         transformers:
           - package: runtime_guard
   ```

3. Read the values:

   ```dart
   final secrets = await RuntimeGuardSecrets.load();
   final mapsKey = secrets.read('MAPS_KEY');
   ```

At each `flutter run` and `flutter build`, Flutter runs the transformer. It encrypts the file with
ChaCha20 and a new random key, and only the encrypted file goes into the app. **You never run a
command, so the app can never have old values.** The random key also means that two builds of the same
source are not equal. After you change `secrets.env`, use hot restart.

| Problem | Result |
|---|---|
| `secrets.env` is missing (new computer, CI) | The build fails. In CI, write the file from a CI secret. |
| A line is not `KEY=value`, or a key is in the file 2 times | The build fails and shows the line number, never the value. |
| `read` of a key that is not in the file | Debug build: an error at once. Release build: `null`. |
| The file cannot be read when the app runs | `read` gives `null` and `status.reasons` tells why. `load` does not throw. |

**Binding to your signature (optional)**

With `binding`, `load()` gives the values only in an app that your certificate (Android) or your Team ID
(iOS) signed. A copy of your app that an other person changed and signed again then gets no value from
`load()`. **The binding does not protect the file:** the key is in it, so a person with time can still open
it. It uses the same check and the same lists as `appIntegrity`:

```dart
const android = AndroidGuardConfig(signingCertificateHashes: ['<Google Play app signing SHA-256>']);
const ios = IosGuardConfig(teamIds: ['ABCDE12345']);

final secrets = await RuntimeGuardSecrets.load(
  binding: SecretsCheck.report, // first release; then SecretsCheck.enforce
  android: android,
  ios: ios,
);
if (secrets.status.binding == CheckState.detected) {
  // Send secrets.status.reasons and secrets.status.appSigners to your server.
}
```

| Mode | When the signer is not in the lists |
|---|---|
| `off` (default) | No check. |
| `report` | The values open. `status.binding` is `detected` and `status.appSigners` shows the signer. Use it for the first release. |
| `enforce` | The values do not open. |

Rules that keep honest users safe:

- The binding runs only in a release build. Debug and profile builds have an other key, so they skip it.
- An `unknown` result (for example, the system gives no certificate) never closes the values.
- A weak reason alone, for example `app_file_in_data_folder`, does not close the values.
  `status.binding` is `detected` and `status.reasons` shows it. To change the strength of a reason,
  use `reasonStrengths`, for example `{'app_file_in_data_folder': ReasonStrength.strong}`.
- With the binding on and an empty list for the platform, a debug build stops with an error.
- With Play App Signing, Google signs the app again with its own key. Put the **app signing key** of
  Play Console (Setup → App integrity) in the list. If you also install builds that you sign
  yourself, add your upload key too.
- To see the signer that a build has, install it from the Play internal test track or TestFlight and
  read `status.appSigners`, or call `RuntimeGuard.instance.appSigners()`.
- Start with `report`. When your reports show no problem, change to `enforce`.

**On Windows, macOS and Linux**, `load()` also takes `windows`, `macos` and `linux`, the same objects as in
`RuntimeGuardConfig`, with `Threat.appIntegrity` in `checks`. With no such object the binding is `notSupported` and the
values open. Each reason there is weak, so `SecretsCheck.enforce` closes the values only for a key that you raise:

```dart
final secrets = await RuntimeGuardSecrets.load(
  binding: SecretsCheck.enforce,
  android: android,
  ios: ios,
  windows: const WindowsGuardConfig(checks: {Threat.appIntegrity}, signers: ['CN=Example Ltd; O=Example Ltd']),
  macos: const MacosGuardConfig(checks: {Threat.appIntegrity}, teamIds: ['ABCDE12345']),
  reasonStrengths: const {
    'win_other_signer': ReasonStrength.strong,
    'win_not_signed': ReasonStrength.strong,
    'win_signature_broken': ReasonStrength.strong,
    'mac_signature_mismatch': ReasonStrength.strong,
  },
);
```

Do this only when each copy that you give to a user has your signature. On Linux the binding compares only the name of
the Flatpak or the Snap (`linux_other_package`), and a copy can keep it.

If a key is lost or changes:

| Event | Effect on the binding |
|---|---|
| You lose the upload key (Play App Signing on) | None. Google gives you a new upload key. Phones keep the Google key, and the binding checks that key. Add the new upload key only for builds that you sign yourself. |
| Google Play key upgrade (key rotation) | None, if you add the new hashes in an update before the upgrade. For Android 17 an upgrade gives two new certificates, see `appIntegrity` in [Limits](limits.md). Keep the old hash too. |
| You lose the app signing key (Play App Signing off) | Android refuses all updates of the app, so you must publish a new app with a new list. The binding adds no new problem. |
| The iOS certificate expires or you renew it | None. The binding checks the Team ID, and the Team ID does not change. |
| The app moves to an other Apple account | Add the new Team ID in an update before the transfer. |

Limit of the binding: a person who also hooks the signature check can get past it. The binding stops a
copy of the app that someone changed and signed again. It does not stop a skilled attacker on a
rooted phone. A tool can also keep the original app file in the folder of the app, so that the
certificate reads see the original signer. Such a copy can show only the weak reason
`app_file_in_data_folder`, and then the values open. To close them, make that reason strong as shown
above. Start with `report`: a host app that makes a copy of an app can give the same reason.

**Tool check (optional)**

With `toolCheck`, the values open only when `hooks` and `debug` find no strong sign at that moment:
no debugger, and no hook tool such as Frida or LSPosed. It stops a person who runs your real,
unchanged app with such a tool attached from the start. It has the same modes as the binding:

```dart
final secrets = await RuntimeGuardSecrets.load(
  toolCheck: SecretsCheck.report, // first release; then SecretsCheck.enforce
);
if (secrets.status.tools == CheckState.detected) {
  // Send secrets.status.toolReasons to your server.
}
```

| Mode | When `hooks` or `debug` finds a sign |
|---|---|
| `off` (default) | No check. |
| `report` | The values open. `status.tools` is `detected` and `status.toolReasons` shows why. |
| `enforce` | A strong sign keeps the values closed. A weak sign does not. |

- It runs only in a release build: a debug build always has a debugger.
- An `unknown` result never closes the values.
- To accept a sign that you trust, make it weak: `reasonStrengths: {'unnamed_executable_memory': ReasonStrength.weak}`.
- Start with `report` and read the reasons from real users before you change to `enforce`. A wrong
  sign on an honest phone closes the values for that user.

**On a desktop,** give the same `windows`, `macos` and `linux` configuration as for `start()`, with `hooks` and `debug` in
its `checks`. Without it `status.tools` is `notSupported` and the values open. Each sign there is weak, so `enforce`
closes the values only for a key that you raise, for example
`reasonStrengths: {'win_debugger': ReasonStrength.strong}`. A clean answer says only that no known sign was found: see
[Limits](limits.md#checks-for-desktop-and-web).

Tested on a release build (Android 12 emulator): the values open in the clean app, and stay closed in a
changed copy with Frida Gadget (`frida_thread`, and the text of Frida that now has the name `frida_marker_in_app_file`).

Limit of the tool check: like the binding, it does not protect the file. It checks once, when `load` runs. A tool that attaches after the values open
is not stopped, so a skilled attacker can still read them. For the rest of the app session, use
`RuntimeGuard.start` with `hooks` and `debug`.
