# Sources

Vendor values change: quotas, token lifetimes, label rules, beta states.
Each vendor fact in this guide has a source here, with the date of the last check.
Facts from standards and guidance pages (RFC, NIST, OWASP) are listed too.

**Check these pages again before you enforce a check, and at least each 6 months.**
When a value changed, correct the file that uses it and the date here.

## Checked on 2026-12-09

| Fact | Used in | Source |
|---|---|---|
| Play Integrity: 10,000 token requests per day (classic requests and warm-ups of standard requests together), 10,000 decryptions per day, for each cloud project. A higher quota needs an app on Google Play and a linked cloud project; the answer can take up to 1 week. Sudden peaks can be slowed down. | file 1 | https://developer.android.com/google/play/integrity/setup |
| Play Integrity answer: check the request details first. The package name in the answer can be faked. Meaning of the app, licence and device answers. Rules of the device labels on Android 13 and higher. `BASIC` and `STRONG` only for a licensed app on Android 13 and higher. An empty device answer. | file 1 | https://developer.android.com/google/play/integrity/verdicts |
| Standard and classic requests: speed, warm-up, replay protection, how often to use each. Check order: request, app, licence, then device. Google Play Store and Google Play services are required. | file 1 | https://developer.android.com/google/play/integrity/overview and https://developer.android.com/google/play/integrity/classic |
| Standard requests: Google Play stops reuse of a token automatically. Send a hash, never sensitive data in clear text. | file 1 | https://developer.android.com/google/play/integrity/standard |
| The fix dialogs that Google Play can show to the user. | file 1 | https://developer.android.com/google/play/integrity/remediation |
| App Check session token: lifetime from 30 minutes to 7 days, default 1 hour, renewed at about half of the lifetime. A short lifetime uses more quota. | file 1 | https://firebase.google.com/docs/app-check/android/play-integrity-provider |
| App Check with Play Integrity: by default it requires only that Play recognizes the app. The licence rule and the device level are settings that are off by default. | file 1 | https://firebase.google.com/docs/app-check/android/play-integrity-provider |
| App Check with App Attest: the environment must be production. App Check does not accept proofs from the App Attest sandbox. | file 1 | https://firebase.google.com/docs/app-check/ios/app-attest-provider |
| The default provider on Apple platforms is DeviceCheck (Flutter library). App Attest is a selection. | file 1 | https://firebase.google.com/docs/app-check/flutter/default-providers |
| What a server checks in an App Check token: signature, issuer, project, expiry, app id. Consume is beta, in the server libraries for Node.js, Python, Go and Java. The server must refuse an "already consumed" token itself. Consume adds one network call. | file 1 | https://firebase.google.com/docs/app-check/custom-resource-backend |
| Limited-use token: lifetime 5 minutes, not adjustable. Without consume it can be used again until it expires. The app library does not cache it. | file 1 | https://firebase.google.com/docs/ai-logic/app-check |
| The console switch protects only the vendor's own services, and can take up to 15 minutes to start. | file 1 | https://firebase.google.com/docs/app-check/enable-enforcement |
| Debug tokens give access from devices that are not checked. Keep them private, never in a release build or a repository, delete a leaked one at once. | files 1, 4 | https://firebase.google.com/docs/app-check/android/debug-provider |
| Known library bug: on Apple platforms a request for a limited-use token returned a normal 1-hour token. The correction was merged on 2026-09-28. | file 1 | https://github.com/firebase/flutterfire/pull/18719 |
| DeviceCheck: the server API verifies that the token comes from your app on an Apple device. App Attest is for an app that a person changed and distributes outside the App Store. App Attest cannot definitely find a device with a compromised operating system. | file 1 | https://developer.apple.com/documentation/devicecheck |
| App Attest rollout: fewer than about 100 attestations per second, no more than about 10 million users per day, send fewer requests on errors. Sandbox and production modes; TestFlight and store builds are always production. | file 1 | https://developer.apple.com/documentation/devicecheck/preparing-to-use-the-app-attest-service |
| App Attest on the server: one-time challenge, checks of the attestation, key stored for each user and device, a key not linked to another user, counter must go up, assertions for sensitive requests. | file 1 | https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server |
| App Attest risk number: approximate count of attested keys for the app on the device in the last 30 days. Reinstall, restore and a move to another user make it go up. | file 1 | https://developer.apple.com/documentation/devicecheck/assessing-fraud-risk |
| App Attest support: check support first. Most app extension types are not supported. Server not available: try again with the same key; other errors: a new key. | file 1 | https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity |
| Android: apps that target API level 24 or higher do not trust user-added certificates. Plain traffic is off by default from API level 28. Pins are hashes of the public key, with a backup key and an optional expiration date. Debug exceptions apply only to debug builds. | file 3 | https://developer.android.com/privacy-and-security/security-config |
| iOS: pinned domains in the app's settings file, more than one key, authority pins. Apple says that pinning is not required and that you use it with caution. | file 3 | https://developer.apple.com/news/?id=g9ejcf8y |
| iOS: a certificate from a manually installed profile needs "full trust" in the settings. Certificates installed by device management are trusted at once. | file 3 | https://support.apple.com/en-us/102390 |
| The 10 risks of the OWASP API Security Top 10, 2023. | file 2 | https://owasp.org/API-Security/editions/2023/en/0x11-t10/ |
| App Check lists reCAPTCHA Enterprise as a provider for Apple, Android and web apps. It prevents some, but not all, abuse. | files 1, 8 | https://firebase.google.com/docs/app-check |
| App Check for web: score-based reCAPTCHA Enterprise keys, not visible to the user. Score from 0.0 (high risk) to 1.0 (low risk). Recommended default threshold 0.5. Scores below the threshold are refused. | file 8 | https://firebase.google.com/docs/app-check/web/recaptcha-enterprise-provider |
| App Check token: the subject is the app id. The page names no field for the provider. | files 1, 8 | https://firebase.google.com/docs/app-check/custom-resource-backend |
| iOS Keychain: an item whose class ends with `ThisDeviceOnly` can be restored to the same device and does not move with the backup of another device. "When unlocked" is the default class, and such an item can be read only while the device is unlocked. "After first unlock" is the level for an item that the app reads in the background; it becomes readable after the first unlock that follows a restart. | files 6, 9 | https://developer.apple.com/documentation/security/restricting-keychain-item-accessibility |
| iOS Keychain items after the app is deleted: kept by iOS, except in a test version of iOS 10.3. Apple staff call it an implementation detail that was never part of the interface contract (developer forum answers, not reference pages). | files 6, 9 | https://developer.apple.com/forums/thread/36442 and https://developer.apple.com/forums/thread/72271 |
| iOS vendor identifier: the same for the apps of one vendor on one device. It changes when all apps of the vendor are deleted and one is installed again, and it can change for test builds. | file 9 | https://developer.apple.com/documentation/uikit/uidevice/identifierforvendor |
| Apple: no data derived from a device to identify it uniquely. The vendor identifier may be used for analytics across the apps of one provider. | file 9 | https://developer.apple.com/app-store/user-privacy-and-data-use/ |
| DeviceCheck: 2 bits for each device. The developer decides when to reset them. The reference page does not say what the bits survive. | file 9 | https://developer.apple.com/documentation/devicecheck/dcdevice |
| DeviceCheck bits stay after a reinstall, a change of owner and a full erase. All apps of one developer share them. Source: a conference session of 2021, not a reference page. | file 9 | https://developer.apple.com/videos/play/wwdc2021/10244/ |
| App Attest key: valid through app updates. It does not survive a reinstall, a device migration or a restore from a backup. One key for each user account on each device. | file 9 | https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity |
| Android automatic backup: default content, excluded folders, data extraction rules for the cloud backup and the device-to-device transfer (Android 12 and higher). On some devices "backup off" does not stop a device-to-device transfer. The system store for credentials (Block Store). | file 6 | https://developer.android.com/identity/data/autobackup |
| Android Keystore: the key material cannot be exported and can be bound to secure hardware. | files 6, 9 | https://developer.android.com/privacy-and-security/keystore |
| Jetpack `security-crypto`: all interfaces are deprecated in favour of the platform interfaces and the Android Keystore (version 1.1.0, 2025). | file 6 | https://developer.android.com/jetpack/androidx/releases/security |
| `ANDROID_ID` from Android 8: one value for each signing key, user and device. It does not change on uninstall or reinstall with the same signing key. It can change after a factory reset or a signing key change. Before Android 8: one value for each device user. | file 9 | https://developer.android.com/reference/android/provider/Settings.Secure and https://developer.android.com/about/versions/oreo/android-8.0-changes |
| Android identifiers: avoid hardware ids; an installation id or a random id for most uses; Play Integrity for abuse detection; the content protection id is for each app; IMEI and serial number are restricted from Android 10; apps cannot read the MAC address; SSAID is named as a persistent device identifier; keeping data through a reinstall is not recommended for user preferences. | file 9 | https://developer.android.com/identity/user-data-ids |
| Play Integrity device recall: beta, only for eligible apps. 3 bits for each device and developer account. They stay after a reinstall and a device reset. Kept for 3 years after the last access. Not on emulators. Needs a Play licence. Not for tracking. | file 9 | https://developer.android.com/google/play/integrity/device-recall |
| Google Play user data policy: persistent device identifiers may not be linked to other personal and sensitive user data or to resettable identifiers. Exceptions: telephony linked to a SIM identity, enterprise device management. Examples in the text: IMEI, IMSI, SIM serial number. | file 9 | https://support.google.com/googleplay/android-developer/answer/10144311 |

## Standards and guidance, checked on 2026-12-09

| Fact | Used in | Source |
|---|---|---|
| RFC 9700 (January 2025): refresh tokens of public clients are bound to the sender or rotated. A refresh token that is used a second time shows a breach. Refresh tokens expire after a time without use. Revocation on password change or sign-out (optional in the RFC). Access tokens with a fixed audience. Client authentication with a private key is recommended. | files 6, 8 | https://www.rfc-editor.org/rfc/rfc9700 |
| RFC 9449 (September 2023), DPoP: the refresh token of a public client is bound to the public key. The proof has a unique id against replay. With a key that cannot be exported, an attacker cannot take the key but can make proofs while the client is online. | file 6 | https://www.rfc-editor.org/rfc/rfc9449 |
| RFC 8252 (October 2017): native apps use the browser for OAuth, not a web view. They use PKCE. A secret inside an app is not confidential. | file 6 | https://www.rfc-editor.org/rfc/rfc8252 |
| NIST SP 800-63B-4 (page dated 2025-08-26): time until a new sign-in (level 1: 30 days; level 2: 24 hours, 1 hour without activity). At most 100 failed attempts in a row. A new secret does not reset the count (rule for out-of-band codes). No knowledge-based questions. Recovery codes that the server sends: 10 minutes by SMS or voice, 24 hours by email, at least 6 digits. Saved recovery codes: stored as a hash, replaced after use. Recovery at level 2. A notice on each recovery and on each new authenticator. | file 6 | https://pages.nist.gov/800-63-4/sp800-63b.html |
| OWASP ASVS 5.0.0: items 6.3.4, 6.3.8, 6.4.3, 6.4.4, 6.4.6 (sign-in and recovery); 7.4.1, 7.4.3, 7.5.1 (sessions); 10.4.5, 10.4.8 (refresh tokens; 10.4.5 is the source for "revoke all refresh tokens of that sign-in"); 16.1.1, 16.2.2, 16.2.3, 16.2.5, 16.4.1, 16.4.2, 16.4.3 (logs). | files 6, 7, 8 | https://github.com/OWASP/ASVS/tree/v5.0.0/5.0/en |
| OWASP API Security Top 10 2023, risk 2: recovery endpoints are sign-in endpoints. A new sign-in before sensitive changes. Know all sign-in flows. | files 2, 6, 8 | https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/ |
| OWASP Forgot Password page: the same message and the same time for known and unknown accounts. Rate limits. No automatic sign-in after a reset. Codes: secure random, single use, expiry, stored safely. For the sessions it says: ask the user, or end them automatically. This guide takes the stricter choice. | file 6 | https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html |
| OWASP Authentication and Multifactor Authentication pages: a notice to the current address before an email change. Training of the help desk. A new check with an existing factor before a factor change; the active session alone is not enough. A wait time for high-value accounts. SMS is open to SIM swap attacks. | file 6 | https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html and https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html |
| OWASP Logging page: data that does not go into a log. Retention: not deleted before the period and not kept after it. Detection of changes. Each access is recorded. Detection of stopped logging. Masking and pseudonymisation. | file 7 | https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html |
| OWASP REST Security page: API keys alone do not protect sensitive resources. | file 8 | https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html |
| OWASP CORS, CSRF and HTML5 pages: CORS is not access control, and a client outside a browser can send any origin. No copy of the origin without a check. Browsers send cookies automatically. XSS defeats CSRF protection. `SameSite` is an added layer only. Custom request header. `__Host-` prefix. No session tokens in local storage or IndexedDB. | file 8 | https://cheatsheetseries.owasp.org/cheatsheets/CORS_Security_Cheat_Sheet.html, https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html and https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html |

## Read one time only

A research run read these pages on 2026-12-09. The second check did not confirm them (the page
did not load, or there was no second read). Read them yourself before you rely on them.

- iOS: an item with the default Keychain class moves to a new device with an encrypted backup
  (Apple reference page of the "when unlocked" class).
- NIST SP 800-63B-4: a change of the registered phone number counts as a new authenticator, and
  a SIM change is a risk sign.
- OWASP ASVS 5.0.0, items 3.3.2 to 3.3.4 (cookie attributes) and 3.4.2 (fixed list of origins).
- OWASP API Security Top 10 2023, risks 6 and 9: clients that are machines, and a second host
  without limits.
- NIST SP 800-92 Rev. 1 (a draft): a retention period for each log, and orders to keep logs.
- GDPR, Art. 5(1)(c) and 5(1)(e): the text of the two principles in file 7.6.
- OWASP MASWE-0005 (sensitive data in app logs): only the title loaded in the second check.
- Android key attestation: what it proves about a Keystore key.

## Not checked against a vendor page

These statements come from general knowledge or from the definitions above. Test them in your
own project before you rely on them.

- A build from a test track of Google Play is recognized and licensed.
- The test answers for chosen tester accounts in the Play Console.
- A rooted phone can add a system certificate.
- Some app frameworks do not use the platform pinning and the phone's proxy setting.
- An Android Keystore key is not in a backup, and it is deleted when the app is removed.
- The app deletes old tokens on its first start after an install. This is common practice;
  Apple documents no method for it.
- The app runs only one token refresh at a time.
- `ANDROID_ID` does not change after "clear data". This was seen in a test on two emulators
  (Android 12 and Android 17) on 2026-12-09. No vendor page says it.
- The iOS Keychain value stays after the app is removed and installed again. This was seen in a
  test on a simulator on 2026-12-09. Apple gives no promise (see the forum answers above).
- What stays on an iPhone after a full erase (Keychain value, vendor identifier).
- An attacker who controls the phone can copy or change every value that the app reads.
- A browser cannot give a proof like Play Integrity or App Attest. This is the reading of a
  score-based check; the vendor says only "some, but not all, abuse".
- A change of device is like an account recovery. This is a judgement of this guide.
- A hash of the user id as masking, and the check result in place of the raw position. These
  are uses of the "keep only what you need" principle; no page names them.
