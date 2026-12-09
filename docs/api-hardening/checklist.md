# Checklist

Copy this list for each app and each server. Tick each line.

Each line has a **proof**: a test or a record that shows that the line is true.
Tick a line only when its proof is done. A line with no proof stays open.
Do the tests on a test environment. Test on production only with the OK of the server owner.

## Server rules (file 2)

- [ ] The server takes the user from the verified token, never from a body or URL field.
  - *Proof:* Send a request with your own token and the id of another user in the body. The record is made for your user, or the request is refused.
- [ ] Unknown tenant, user or device → refused and logged.
  - *Proof:* Send an invented tenant, user and device, and the value `0`. Each request is refused, and each has a log line.
- [ ] The server uses its own time for actions.
  - *Proof:* Send an action with a client time of yesterday. The stored time is the server time.
- [ ] Location and other client data are checked against server rules.
  - *Proof:* Send a location outside the allowed area. Send two actions that are too far apart for the time between them. Both are refused or marked.
- [ ] No "passed" or score value from the app is accepted as a result.
  - *Proof:* Send the action with a made-up "passed" value and no real check. It is refused.
- [ ] The server keeps the reference data; the client never sends what it is compared against.
  - *Proof:* Read one request of the app: it has only the new data. Add the stored value to the request by hand: the server ignores it.
- [ ] No shared API key or secret in the app (build config, `.env` and obfuscated values count as public).
  - *Proof:* Search the release app file with a secret scanner and a text search. No value is found that the server or a third-party service accepts alone.
- [ ] Checks by other services: the server calls the service itself (first choice).
  - *Proof:* Read the traffic of the app during the action. It has no call to the service and no key of the service.
- [ ] Or, when the app must call the service: single-use ticket from the server, proof id checked server to server (passed, same user, same device, short window, single use).
  - *Proof:* Send a proof id two times, a proof id of another user and an old proof id. Each one is refused.
- [ ] Device id and app version are required on every request; empty values are refused.
  - *Proof:* Send one request with no device id and one with no app version. Both are refused and logged.
- [ ] The device is registered at sign-in; actions from a device not registered for the user are refused.
  - *Proof:* Sign in on device A. Send a sensitive action with the id of device B. It is refused.
- [ ] Time rules between actions are checked on the server, with a setting per user or group.
  - *Proof:* Do the action two times inside the minimum time, with a script and not with the app. The second one is refused.
- [ ] Authorization is checked on every request, for each object and for each function (role).
  - *Proof:* With the token of user A, read and change a record of user B, and call an admin function. Each is refused, with the same error as "not found".
- [ ] Only allowed fields are returned; only a fixed list of fields can be changed by the client.
  - *Proof:* Compare one answer with the list of allowed fields. Send an update with a role, status or owner field: the field does not change.
- [ ] Limits on request size, upload size, page size, run time and paid-service spending.
  - *Proof:* Send a body, an upload and a page size above the limit. Each is refused. The console of each paid service shows its spending limit.
- [ ] Harmful business flows are listed, with limits per account and device over long windows.
  - *Proof:* The list exists, with a limit for each flow. Do one flow more times than its daily limit: it stops.
- [ ] Server-side URL fetches allow only known hosts; internal and metadata addresses are blocked.
  - *Proof:* Give the server a URL to an internal address and to the cloud metadata address. Both are refused.
- [ ] Debug features, test routes and old API versions are off in production; API inventory is kept.
  - *Proof:* Call the known debug routes, test routes and an old API version on production: not found. The inventory names an owner for each host.
- [ ] Data from third-party APIs is validated; timeouts, size limits, no blind redirects.
  - *Proof:* In a test environment, give the server a provider answer with a wrong type, a very large body and a redirect. The server refuses each.
- [ ] Rate limits by user, device and IP address; for server-to-server callers also by client key.
  - *Proof:* Send the same call 100 times in a short time: from one user, then one device, then one IP address. The limit stops each run, and an alert arrives.
- [ ] Logs: time, request id, user, tenant, device, IP address, User-Agent, app version, result of each check.
  - *Proof:* Do one sensitive action. Find its log line by the request id: all these fields are there.
- [ ] No passwords, tokens or keys in the logs (server and app).
  - *Proof:* Use a known test password and a known test token for one day. Search the server logs and the app logs for them: no match.
- [ ] Errors are general; details only in the log.
  - *Proof:* Cause each kind of refusal. The answer has a general message and a request id, with no stack trace and no server version.

## Device and app proof (file 1)

- [ ] App Check (or Play Integrity / App Attest directly) is on in the app.
  - *Proof:* Read one request of the release app: it has the proof token.
- [ ] iOS uses App Attest (DeviceCheck only as a logged fallback).
  - *Proof:* The provider settings of the iOS app show App Attest. The logs count each DeviceCheck fallback.
- [ ] Android with App Check: the device level and the licence rule are set on purpose (by default only "Play recognizes the app" is checked).
  - *Proof:* The provider settings of the Android app show the chosen levels. An emulator and a rooted test phone get no valid token.
- [ ] App Check: no score-based provider (reCAPTCHA Enterprise) is registered for a mobile app id.
  - *Proof:* The provider list of each mobile app id in the console has only Play Integrity, App Attest or DeviceCheck.
- [ ] App Attest used directly: one-time server challenge, key stored per user and device, counter must go up, checks on the server only.
  - *Proof:* Send an old assertion again, and an assertion with a counter that is not higher. Both are refused.
- [ ] "Not supported" or a failed attestation is a risk signal and is logged, not an automatic block.
  - *Proof:* A device with no support makes a log line with the reason, and it gets the behaviour that is written down.
- [ ] Session token on all API calls; limited-use token on sensitive actions.
  - *Proof:* Read the traffic: a sensitive action has a token with a lifetime of 5 minutes. The other calls have the session token.
- [ ] The server checks every token itself (the console switch protects only the vendor's own services).
  - *Proof:* Call the API with no token, a random token, an expired token and a token of another project. Each is refused when the check is on "enforce".
- [ ] The server checks: signature, app id, project, expiry; for limited-use tokens it consumes them and refuses "already used".
  - *Proof:* Send one limited-use token with two different requests. The second one is refused.
- [ ] Limited-use tokens are single use. A retry of the same request uses an idempotency key; a new attempt gets a new token.
  - *Proof:* Send the same request two times with the same key: the action is done one time, and both answers are the same. Send a used token with a new key: refused.
- [ ] Android: only the Play app signing certificate is registered.
  - *Proof:* The list of registered fingerprints has only the Play app signing certificate. A build signed with the debug key gets no valid token.
- [ ] Play Integrity quota is enough for the expected requests, with an alert at about 70 % of the daily quota.
  - *Proof:* The usage graph of the last 30 days stays below the quota. The alert rule exists.
- [ ] Direct Play Integrity checks: request details and time first, then app and licence, then device level; an empty device answer is handled.
  - *Proof:* Send a token of another request and an old token: both stop at the first step. An answer with no device label gets the behaviour that is written down.
- [ ] Decision written down for devices without Google Play services.
  - *Proof:* The written decision exists. A device with no Google Play services gets that behaviour.
- [ ] Debug tokens: only named people, none in release builds, old ones deleted.
  - *Proof:* Each debug token in the console list has a named owner. A search of the release app file and of the repository finds no debug token.
- [ ] Rule written down for test builds: testers use a store test channel or a named debug token. No switch in the release app or on the production server skips the proof.
  - *Proof:* The written rule exists. A search of the server code and settings finds no test user list, header or version number that skips the proof.
- [ ] Rollout: log only → warn → enforce, with a server switch.
  - *Proof:* Turn one check to "log only" and back to "enforce" on a test environment. Record how long it takes.

## Transport (file 3)

- [ ] HTTPS only; plain traffic is off in release builds.
  - *Proof:* A search of the app and its settings finds no `http://` address and no permission for plain traffic in the release build. A plain HTTP call to the server is refused or redirected.
- [ ] Android release builds do not trust user-installed certificates.
  - *Proof:* On a test phone with a user-installed proxy certificate, the release app does not connect through the proxy.
- [ ] Pinning (highly recommended): key pins, three pins (current, offline backup, second authority), remote switch outside your own certificate, report mode first.
  - *Proof:* On a test phone that fully trusts a proxy certificate, the release app refuses the connection. The pin list of the app has 3 keys.
- [ ] Pinning is inside the app framework's own HTTP client when it does not use the platform pinning.
  - *Proof:* Do the same proxy test on a screen that uses the framework's HTTP client. The connection is refused.
- [ ] Plan for a key change is written down.
  - *Proof:* The plan exists. It names the place of the backup key and the person who does the change.
- [ ] Pin failure → connection refused, simple message, report.
  - *Proof:* In the proxy test, the app shows the simple message and does not fall back to normal trust. A report arrives after the next good connection.
- [ ] Rollout: report mode first, then block.
  - *Proof:* The reports of the report-mode release exist, and a person read them before the change to "block".

## App self-protection (this package)

- [ ] The checks that this app needs are selected and are on in release builds (for example root / jailbreak, hooks, emulator, fake location).
  - *Proof:* The list of selected checks exists, with the reason for each. A release build on a test device with the threat (for example an emulator) gives the finding.
- [ ] Only proven findings block; unknown results never block.
  - *Proof:* A release build on a normal phone blocks nothing. An unknown result (for example a value that the system hides) does not block.
- [ ] Findings are recorded for review (in a monitoring service, or sent to the server with sensitive actions), as log fields only. The server never uses them as proof.
  - *Proof:* A finding from a test device is visible in the monitoring service or in the server log. A request with a made-up "clean" finding and no valid proof token is still refused.

## Accounts and keys (file 4)

- [ ] Named accounts only; no shared accounts in any console.
  - *Proof:* Export the member list of each console. Each account is one named person.
- [ ] Few owners; two-factor authentication for everyone.
  - *Proof:* The member list shows the owners. The security report of each console shows two-factor authentication on for each member.
- [ ] Keys only on the server, in a secret store; none in a repository.
  - *Proof:* A secret scan of each repository, with its full history, finds nothing.
- [ ] Key list: where, who, last rotation.
  - *Proof:* The list exists. Each key has a place, the people with access and a rotation date.
- [ ] Console audit logs are on.
  - *Proof:* Open the audit log of each console. It has entries of this month.

## Rollout and monitoring (file 5)

- [ ] Each check has its own switch.
  - *Proof:* The list of switches, with the state of each one now.
- [ ] App version share is measured; enforce only when old versions are rare (forced update optional).
  - *Proof:* The graph of requests for each app version in the last 7 days.
- [ ] Behavior written down for each action when a service is down.
  - *Proof:* Block the service in a test environment. Each action does what is written down.
- [ ] Alerts for: unknown values, fast repeated calls, the same proof sent again.
  - *Proof:* Cause each case in a test environment. The alert arrives.
- [ ] Weekly and monthly reviews are planned.
  - *Proof:* The dates and the notes of the last weekly review and the last monthly review.

## User sessions and account recovery (file 6)

- [ ] Tokens are in the iOS Keychain with a `ThisDeviceOnly` class, or in a file that is encrypted with an Android Keystore key. They are never in plain preferences or plain files.
  - *Proof:* On a test phone, read the preferences and the files of the app (debug build or backup tool). No token is found in clear text.
- [ ] The token store is out of the cloud backup and out of the device-to-device transfer.
  - *Proof:* Back up a signed-in test phone and restore the backup to a second phone. The app on the second phone asks for a new sign-in.
- [ ] After a new install, the app deletes tokens that are left from an old install. It keeps the device id item.
  - *Proof:* Sign in on iOS, delete the app and install it again. The app starts signed out, no old token is sent, and the device id is the same as before.
- [ ] Refresh tokens rotate. A refresh token that is used a second time revokes all refresh tokens of that sign-in, with a log line and an alert.
  - *Proof:* Use refresh token A one time and get refresh token B. Send A again: it is refused, B stops working, and the alert arrives.
- [ ] The server revokes the tokens on sign-out, password change, reset, recovery, device change and a disabled account.
  - *Proof:* Keep a copy of the access token and the refresh token. Do each event. The copies are refused after each event.
- [ ] Access tokens are short-lived and have a fixed audience. Refresh tokens have an absolute lifetime and an idle lifetime.
  - *Proof:* The written token settings show the lifetimes. A token for another audience is refused.
- [ ] Optional, stronger: tokens are bound to a key that cannot be exported (DPoP).
  - *Proof:* Send a copied token from another device with no proof, and with a proof from another key. Both are refused.
- [ ] The reset and recovery paths do not show if an account exists.
  - *Proof:* Ask for a reset for a known account and for an unknown one. Text, status code and time are the same.
- [ ] Reset, recovery and each check of a code have rate limits by account, device and IP address.
  - *Proof:* Ask for 50 resets for one account, and send 50 wrong codes. The limit stops both runs, and an alert arrives.
- [ ] Codes are random, single use and short-lived (SMS at most 10 minutes, email at most 24 hours). A new code does not reset the count of failed attempts.
  - *Proof:* Use a code two times, use an old code, and use the code of an earlier request. Each is refused.
- [ ] A reset does not skip the second factor. There are no security questions.
  - *Proof:* On a test account with two factors, reset the password with the email link only. The sign-in still asks for the second factor.
- [ ] A change of email, phone number or second factor needs a full sign-in, and the old address gets a notice.
  - *Proof:* Change the email with a valid session only: refused. Do it with the full sign-in: the old address gets the notice.
- [ ] After a reset or a recovery, all sessions, refresh tokens and open reset links are revoked, and the user gets a notice.
  - *Proof:* Keep a token and a second reset link from before the reset. After the reset, both are refused. The notice arrives.
- [ ] The help-desk reset procedure is written down and logged. The help desk cannot choose or see the password.
  - *Proof:* The written procedure exists. One test reset has a log line and a notice to the user.

## Logs (file 7)

- [ ] A log inventory exists: for each kind of log, the fields and their purpose, the place, the readers and the retention period.
  - *Proof:* The inventory. Take 3 kinds of log: each has all entries.
- [ ] Session ids are logged only as a hash. No payment data, health data or government identifiers are in the logs.
  - *Proof:* Do one sign-in with a known session id. Search all log stores, backups included, for the value: no match.
- [ ] Logs are deleted at the end of the retention period, unless a written hold is active.
  - *Proof:* Look for records older than the period in the log store and in its backups. None is found, or each has a hold record.
- [ ] Only named people read the logs, and each read is recorded.
  - *Proof:* Export the list of readers. Read one log as a test. The read shows in the access record.
- [ ] Logs go to a separate system. A record cannot be changed without detection.
  - *Proof:* With the account of the API server, try to change or delete a stored log record. It is refused, or an alert arrives.
- [ ] Log data is encoded against inserted lines. Log times use UTC or a time zone offset. An alert arrives when logging stops.
  - *Proof:* Send a request with line breaks in a logged field: the log shows one encoded line. Stop the log sender on a test environment: the alert arrives.
- [ ] The release app writes no sensitive data to the system log, and verbose logging is off.
  - *Proof:* Run the release app with the system log open and sign in. No token, password or personal data appears.
- [ ] A legal adviser checked the rules for the logs. The result is in the inventory.
  - *Proof:* The note, with the date and the name of the adviser.

## Other clients (file 8)

- [ ] A written list of client types exists, with the proof, the token form, the limits and the allowed actions of each.
  - *Proof:* The list. Each API route names the client types that may call it.
- [ ] The server takes the client type from a verified credential, never from a header or a body field.
  - *Proof:* Send a mobile-only action with a valid web token and a header that says "android". Send it again with a header that says "web" and no proof. Both are refused.
- [ ] Sensitive actions that need a strong device proof are refused from weaker client types, or need an extra step there.
  - *Proof:* Call such an action with a valid web session. It is refused, or it asks for the extra step.
- [ ] All sign-in paths, hosts and API versions have the same checks and limits.
  - *Proof:* Run the rate-limit tests for sign-in and reset on each host and each version in the inventory. Each run is stopped.
- [ ] Partner servers have their own credentials (with a private key when possible), their own limits and the smallest set of actions.
  - *Proof:* Call a user-only action with a partner credential: refused. Go above the partner limit: stopped.
- [ ] Cross-origin rules allow only a fixed list of exact origins and are not used as access control.
  - *Proof:* From a script outside a browser, send a request with a foreign `Origin` and no user token. It is refused, and the answer does not repeat the foreign origin.
- [ ] Cookie sessions have CSRF protection and the cookie attributes `Secure`, `HttpOnly`, `SameSite` and the `__Host-` prefix. No session token is in the browser storage.
  - *Proof:* From another site, send a request that changes data, with the cookie of the user. It is refused. The browser storage holds no token.

## Device id (file 9)

- [ ] The written device id rule names the value on each platform, and what the server does after a reinstall, "clear data", a restore to another phone and a factory reset.
  - *Proof:* The written rule. Do each of the 4 events on a test phone. The server does what the rule says.
- [ ] When the id cannot be read, the app sends no id and tries again. It never sends a substitute value.
  - *Proof:* On an iOS test phone, start the action after a restart and before the first unlock (for example from a notification). No request with another id reaches the server.
- [ ] An id that the app makes is out of the backup and out of the device-to-device transfer.
  - *Proof:* Restore a backup of phone A to phone B. Phone B sends a new device id.
- [ ] The device record is bound to a key in secure hardware, not only to an id string.
  - *Proof:* Send the device id of phone A from phone B, with the valid proof of phone B. The sensitive action is refused.
- [ ] No hardware ids and no fingerprinting. The store rule for a persistent device id that is linked to a user account was read, and the decision is written down.
  - *Proof:* A code search finds no IMEI, serial number, MAC address or fingerprint library. The written decision exists, with its date.
- [ ] The device id is in the privacy text and in the data forms of the stores. The device record is deleted with the account.
  - *Proof:* The privacy text and the store forms name the id. Delete a test account: its device records are gone.
- [ ] When vendor bits are used (DeviceCheck or device recall): the meaning of each bit, the reset rule and the age rule are written down.
  - *Proof:* The written list. In a test, a bit older than the age rule is ignored.
