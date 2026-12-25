# Server report

`serverReport(challenge)` runs a new scan and gives one text for your server. Use it for one sensitive
action, for example a sign-in or a payment.

> **It is a report and not a proof.** A hook inside the real app can send `clean`, also with a valid device
> proof. Your server can act on a threat in the report. It must never use `clean` as a proof.
> `clean` can also hide a source that was not read, see [Limits](limits.md#all-checks).

```json
{"format":1,"challenge":"AAEC...","platform":"android","time":"2027-01-01T00:00:00.000Z",
 "results":[{"threat":"hooks","state":"unknown","isThreat":false,"reasons":["scan_timeout"]}]}
```

- `platform` is the system: `android`, `ios`, `windows`, `macos`, `linux` or `web`. Another system has its own name,
  for example `tvos`. An iPhone app on a Mac gives `ios`. **It is what the app says, not a proof:** a changed app can
  send another name.
- `time` is the clock of the device. The user can change it, so your server uses its own clock.
- `results` has each check that your app selected, also with the state `unknown` or `notSupported`. `screenshot`,
  `screenRecording` and `ongoingCall` are never in it: they are events, and a scan does not read them.
- The text follows the configuration of your app. A reason in `ignoredReasons` is not in it. When no other reason is
  left, `state` is the state that the check has without it: often `clean`, or `unknown` when a source was not read.
  With `unknownIsThreat`, also `unknown` has `isThreat: true`.
- `reasons` has the keys only. [Reasons](reasons.md) tells what each one means.

## In the app

```dart
final guard = RuntimeGuard.instance;
// api: your client. deviceProof: the package that you use for Play Integrity or App Attest.
final challenge = await api.post('/challenge', {'action': 'pay-7'});
final bytes = utf8.encode(await guard.serverReport(challenge));
final hash = sha256.convert(bytes); // package:crypto
await api.sendBytes('/pay', bytes, proof: await deviceProof(hash));
```

1. **Send exactly these bytes.** Do not read the text and write it again: another space gives another hash.
2. **Bind the bytes to a device proof.** Without it, a script with no app can send any report.
   - Play Integrity, standard request: give the hash as hex text in `requestHash`.
   - App Attest: the hash is the `clientDataHash` of the assertion. Some packages make this hash themselves. Give
     them the bytes then, not the hash.
3. **A `StateError` means that there is no report:** the guard is not started, or it stopped or started again
   before the report was ready. Try one more time. Do not send an empty report.
4. The results also go to `results`, and their actions run. So do not call `serverReport` from a listener of
   `results`: it makes an endless loop. With `ThreatAction.close` the app can end before it sends the report.
   Use `report` for these checks, or send the threat in `beforeClose`.

## On the server

[server_report.py](server_report.py) is a sample in Python with no packages. Run it to see its tests:
`python3 server_report.py`. Its fixed test values also work for a server in another language. It does not check
the device proof: use the service of Google or a library for that, and do it first.

1. **Challenge:** a new random value for one user and one action, for 2 minutes and one use. Save the action
   with it, for example the payment and its amount, and do only that action. A scan can take 15 seconds
   (`scanTimeout`), and up to 45 when other scans run or wait.
2. **Hash the received bytes before you read them,** and compare the hash with the verified proof.
3. **Delete the challenge in one step** when you read it. Then a replay finds nothing.
4. **Compare `platform` with the system of the proof.** Play Integrity is from Android, and App Attest here is from
   your iOS app. When they differ, refuse: a changed Android app could say `windows`, where fewer checks answer. The
   sample knows no such proof for desktop and web. There it never answers `ok`, it asks for one more step.
   **`clean` from a page proves less than from a phone:** the visitor can change each answer, and a script with no
   browser can send the same text. See [Web](web.md).
5. **List the checks that must answer,** one list for each system. `notSupported` is right only from a system that does
   not have the check, see [What works where](../README.md#what-works-where). So do not put such a check in the list of
   that system. A missing check is no good report. Leave out
   the checks that often give `unknown` on honest phones, for example `locationSpoofing` with no permission.
   In the sample, a threat of a check in this list refuses the action. A threat of another check asks for one more
   step, because an honest user can have it, for example a VPN. See [Rollout](rollout.md#3-read-the-reasons-that-honest-users-have).
6. **`unknown` is not good, and it is not an attack.** Ask for one more step, for example the password or a code.
   Do the same when the proof service has an error, and when an honest phone cannot give a proof.
7. **Set a lowest app version.** An old changed copy has none of the new checks. Play Integrity gives the version
   in its answer. A version that only the app sends can be false. This helps only for actions that need your server.

The answer for the user must not say which check found something. A person must be able to ask for help from a human.

## Read the answer of Play Integrity

From the documentation of Google, read on 2026-12-24. Read the
[page of the verdicts](https://developer.android.com/google/play/integrity/verdicts) again before you build.

| Value | What it says | Use |
|---|---|---|
| `MEETS_DEVICE_INTEGRITY` | A certified Android device. On Android 13 and later with a hardware proof that the bootloader is locked | The main sign for the device |
| `MEETS_STRONG_INTEGRITY` | On Android 13 and later also a security update from the last year. On Android 12 and earlier only a hardware proof of the start | More trust when it is there. Do not block when it is missing: a good phone with old updates does not have it |
| `MEETS_BASIC_INTEGRITY` | Little: the bootloader can be open | Never alone |
| `PLAY_RECOGNIZED` | The app and its certificate are the ones that Google Play has | The main sign for the app |

- **Honest users can fail:** a phone with no Google Play services, an app from another store, a user who is not
  signed in to Google Play, a bad network. By default a project also has a limit of 10,000 requests for each day.
- **Start with no block.** Save the answers first, then ask for one more step, and block only the most
  sensitive actions. For an error that can go away, try again after 5, 10 and 20 seconds.
- **Google has dialogs that help the user** to repair the problem, for example to install the app from Google Play.
- **A good answer is not a full proof.** Google changes its answers when it finds a stolen key. No public number
  says how many changed phones pass until then.

## Sign a request in a browser

`deviceKey(name)` works only on web. The browser keeps the private key and gives it to no script. When each sensitive
request has a new signature, a copied cookie, a copied token or an old request does not work in another browser.

> **It shows that the same browser signs again, and nothing more.** A script in your page can use the key while the page
> is open. A false client can register a key of its own, so the sign-in must be strong. It does not show that the page is
> genuine, and it does not make `clean` in a report true.

With a session only in an `HttpOnly` cookie, no script can copy the session, so the key adds little. It helps most when a token is in the page.

```dart
/// The same bytes as on the server. No value can have a line break.
Uint8List bytesToSign({
  required String challenge,
  required String account,
  required String action,
  required String bodyHash,
}) =>
    utf8.encode(['device-key-1', challenge, account, action, bodyHash].join('\n'));
```

```dart
// At the sign-in, in the same request as the password or the passkey.
final key = await RuntimeGuard.instance.deviceKey('session-$accountNumber');
await api.post('/sign-in', {..., 'key': key?.publicJwk});

// For one payment. body: the exact bytes that you send.
final challenge = await api.post('/challenge', {'action': 'pay-7'});
final signature = await key?.sign(bytesToSign(
  challenge: challenge,
  account: accountNumber,
  action: 'pay-7',
  bodyHash: '${sha256.convert(body)}', // package:crypto
));
await api.sendBytes('/pay/7', body, challenge: challenge, signature: signature);

// At the sign-out, after the server ended the session.
await RuntimeGuard.instance.deleteDeviceKey('session-$accountNumber');
```

[device_key.py](device_key.py) is a sample for the server in Python, with the package `cryptography`. Run it to see its
tests: `python3 device_key.py`. A browser made its fixed signature, so you can use it for a server in another language.

1. **Take a key only in a fresh sign-in,** in the request with the password or the passkey, and save it with the new
   session. A person with a copied session could bring an own key later. Send the key in each sign-in, not only when
   `isNew` is true: the registration before can have failed.
2. **The signed bytes have** a challenge for one use, the action, the account and the hash of the exact body. The server
   makes these bytes from its own values. A signature over only the challenge fits any action.
3. **Delete the challenge in one step** when you read it, as for a report.
4. **No key is normal, and it is no attack:** a page with no `https`, a browser with its storage turned off, a phone app.
   Ask for one more step. But a session that has a key must always sign.
5. **A lost key means a new sign-in.** Safari deletes it after 7 days with no use of the site, and a private window loses
   it at its end. See [Limits](limits.md#protections).
6. **An error of `deviceKey()` is not a lost key.** The package makes no new key then. Try again. When the error stays,
   call `deleteDeviceKey(name)` and ask the user to sign in again.

You can also sign the bytes of `serverReport(challenge)`. This shows which browser sent the report, not that the report
is true. The sample above still asks for one more step.

## When you check an Android key attestation yourself

This package does not give you the certificate chain. When another package does, follow the
[page of Google](https://developer.android.com/privacy-and-security/security-key-attestation) and use its
[Kotlin library](https://github.com/android/keyattestation). A check of your own must do at least this:

- **Check the full chain up to a Google root.** Load the [list of roots](https://android.googleapis.com/attestation/root),
  because Google adds new ones. A phone with no Google Play can have another root.
- **Compare each certificate with the [status list](https://android.googleapis.com/attestation/status) at each use,**
  not only when the user registers. Its `Cache-Control` header tells how long you can keep a copy. A leaked key passes
  until it is in the list.
- **Read the first attestation extension from the root side.** An attacker can add more certificates at the other end.
- **Save the type of the key:** from the factory, or from remote key provisioning (RKP). An expired factory
  certificate below the old Google root is still good. An expired RKP certificate is not.
- **Check the boot state.** Read `rootOfTrust` only from the list that the hardware enforces. Accept `deviceLocked` true
  with `verifiedBootState` Verified, or SelfSigned with a boot key that you permit. `attestationSecurityLevel` must be
  TrustedEnvironment or StrongBox. On a phone with an open bootloader, a changed system can put any app name and signing
  certificate into the attestation.
- **Compare the challenge, the app name and the signing certificate** inside the attestation with your own values.

## Privacy

This is information, not legal advice. [Privacy](privacy.md) has what each check reads and the store forms.

- **Do not send a report at each start of the app.** A result that leaves the phone starts the privacy duties of your
  app, also when it is only a key. In the EU the read must then have consent, or be strictly necessary for the
  service that the user asked for. One report for one sign-in or payment fits best.
- **The report has each selected check.** `riskyAccessibilityService` can show that a person uses a screen reader, also
  with no name of the service, and that can point to a disability. `malware` tells about the other apps of
  the user. A check that you select only for the app is in the text too. Do not store the answers that your server
  does not use.
- Do not add `deviceId()` to the report. Do not put data of the user into the challenge.
- Keep the reports for a short time, name the purpose in your privacy policy, and add them to the privacy forms of the
  stores (App Store privacy details, Google Play data safety).
