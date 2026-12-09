# 1. Device and app proof

The server must know that a request comes from **your real app** on a **real device**.
The platform gives a signed proof for this. The server checks the proof.

## The services

| Service | Platform | What it proves |
|---|---|---|
| **Play Integrity** | Android | The app is your app from Google Play, signed with your key. The device passes Google's checks. It also tells if the user got the app from Play. |
| **App Attest** | iOS | The app is signed by your developer team with your bundle id. A key that is held in the device's secure hardware signs each request. |
| **DeviceCheck** | iOS | The token comes from your app on an Apple device. It has no key for each install and no signed challenge. It is **not** made against a changed copy of your app. |
| **Firebase App Check** | Android + iOS (+ web) | One token format for all platforms. It uses Play Integrity on Android and App Attest **or** DeviceCheck on iOS. The server checks one kind of token. |

**Recommendation:** use App Check for normal API calls. It is one check on the server
for all platforms. Use the platform services directly only when you need a detail
that App Check does not give (for example the device verdict level).

### iOS: choose App Attest, not DeviceCheck

App Check is only a wrapper: on iOS its strength comes from the provider you select.
App Check with DeviceCheck is weak; App Check with App Attest is strong.
App Check on iOS often uses **DeviceCheck** by default. **Select App Attest yourself.**

| | DeviceCheck | App Attest |
|---|---|---|
| The proof comes from your app on an Apple device | yes | yes |
| Made against a changed copy of your app | **no** | **yes**: Apple attests a key for your team id and bundle id |
| Key in secure hardware for each install | no | yes |
| That key signs a one-time challenge from the server | no | yes |
| A counter that shows a copied key | no | yes |

So DeviceCheck stops emulators and simple scripts, but it is not made against a changed copy
of your app. App Attest is made for that case. Use DeviceCheck only as a fallback for very old
devices that cannot use App Attest, and log each fallback.

### Android: set the App Check levels yourself

With Play Integrity as the provider, App Check checks by default only that Play **recognizes
the app**. By default it does **not** look at the device level, and it does not require that
the user got the app from Play.

- Set the minimum device level in the App Check settings of the app (see the device labels below).
- Turn on the licence rule only when all your users get the app from Google Play.
- Look at the answers of your real users before you raise a level: many real, older phones do
  not have the higher levels.

### Mobile apps: register only the strong providers

App Check also lists reCAPTCHA Enterprise as a provider for Apple and Android apps. That
provider gives a risk score (file 8.1), not a proof of the app and the device.

- For each mobile app id, register only Play Integrity (Android) or App Attest (iOS). Check
  this in the console.
- The vendor page that tells a server how to check a token names no field for the provider.
  So do not rely on the token to tell you which provider made it.

## How it works

1. The app asks the platform for a proof. The platform checks the app and the device.
2. The platform (or Firebase) gives a **signed token**.
3. The app sends the token with the request, in a header.
4. The server checks the signature with the public keys of the service.
5. The server checks: the app id, the project, the expiry time.
6. For a limited-use token, the server also marks the token as used ("consume").

The app cannot make a valid token itself. A copy of the app that is signed with
another key gets no valid token. A known app id and a known config file do not help
an attacker: the check uses the signing key or the developer team, not the name.

**The console switch is not enough.** The "enforce" switch in the Firebase console protects
only the vendor's own services (for example its database, file storage and sign-in service). It takes up to 15 minutes to
start. **Your own API server gets nothing from it: it must check the token itself.**

## Two kinds of tokens

| | Session token | Limited-use token |
|---|---|---|
| What it is | the normal App Check token | an App Check token that you ask for one action |
| Lifetime | 30 minutes to 7 days, you choose (1 hour is a good value) | **5 minutes, fixed** |
| Use for | **every** API call | sensitive actions: sign-in, attendance, payments, password change |
| Server check | signature, app id, expiry. Local, no extra call | the same **plus "consume"**: one extra call that marks the token as used |
| Copied and sent again | works until it expires | works one time only, **if** the server consumes it |

### Why the app renews the session token at about half of its lifetime

The app keeps the token and asks for a new one when about half of the lifetime is gone
(about 30 minutes for a 1-hour token). It does not wait until the end, so that:
- a request never leaves with a token that expires on the way to the server;
- a slow network or a short outage of the service does not stop the user: the old token
  is still valid while the app gets the new one.

Effect on cost: each renewal is one request to the platform. A shorter lifetime means more
renewals and more quota. A longer lifetime means a copied token works longer.

### Limited-use token: "consume" is the part that makes it single-use

- **Without consume**, a limited-use token works again and again for its 5 minutes.
- **With consume**, the server asks the service to mark the token as used. The answer tells
  if the token was **already used**. The server must then **refuse** the request itself:
  the service does not refuse it for you.
- Consume is still marked **beta**. Only the server libraries for Node.js, Python, Go and Java
  support it (see [sources.md](sources.md)). Each consume is one more network call. Check this
  before you build on it.
- The app library does not keep a limited-use token: each one is a new request to the platform.
  Count these requests in the quota (see below).

### One token, one request. A retry uses an idempotency key

A limited-use token is for **one request**. The server consumes it and refuses "already used".
The server never accepts a used token a second time: each accepted reuse is a way to replay.

Real users repeat requests in two ways. Treat the two cases differently:

| Case | The app | The server |
|---|---|---|
| **Retry of the same request** (network error, no answer) | sends the request again with the **same idempotency key**: a random value that the app makes one time for that action | finds the key for that user and returns the stored result. It does not do the action again and does not consume a token again. |
| **New attempt** (the first one was refused, or the user starts the action again) | asks for a **new token** and makes a new idempotency key | does all checks again |

- The server stores each idempotency key with the user, the action, the result and the time. It
  keeps the key at least as long as the app can retry.
- Order on the server: check the user token, look for the idempotency key, and only for a new
  key consume the proof token and do the action. Then store the result with the key.
- **Sign-in has no user token yet.** For a sign-in request, the server binds the idempotency key
  to the account name and the device id, and looks for the key with these two values.
  The server checks the password or the code on the retry too, before it gives the stored
  result. The key stops only a second consume of the proof token. It never replaces the check
  of the user.
- The same key from another user, or with other request data, is refused and logged.
- A used token with an unknown key is refused (the first request stopped half way). The app then
  makes a new attempt.
- Each new attempt is one more request to the platform. Count the attempts in the quota.

## Limits and quotas

- **Play Integrity:** 10,000 token requests per day per cloud project, for all installs
  together, plus a separate 10,000 per day for decryption on Google's servers. Classic
  requests and the warm-ups of standard requests share the first number.
  - Measure the expected use (users × renewals per day + sensitive actions per day).
  - **Add an alert** when the daily use passes about 70 % of the quota.
  - A higher quota needs a cloud project linked in the Play Console, and the app must be
    on Google Play. The answer can take **up to 1 week**. Ask early.
  - A request over the quota fails. Sudden peaks can be slowed down.
- **App Attest** is free. Apple limits only the first step (the attestation, one time for
  each key and device). Later proofs (assertions) are made on the device and do not go to
  Apple. Apple's guide values (checked 2026-12-09, see [sources.md](sources.md); Apple can change them):
  - fewer than about **100 attestations per second** for all installs together;
  - when you turn it on, add users step by step: **no more than about 10 million users per day**;
  - when Apple's server is not available, the app tries again later with the same key and
    sends fewer requests. For another error, the app makes a new key.
  After the first rollout, only new users, new devices and reinstalls make new attestations.
- **App Check** caches the session token on the device. This keeps the number of
  platform requests low.
- Never block a user only because the service is slow or down. See file 5.

## Play Integrity used directly: the order of server checks

When the server reads a Play Integrity answer itself, it checks in this order and stops
at the first failure:

| Step | Check | Question it answers |
|---|---|---|
| 1. **Request details** | the package name, the request hash or the one-time value, and the time of the token | "Is this proof for **this** request, from **now**, for **my** app?" A token from another request or from yesterday stops here. |
| 2. **App and licence** | the app is recognized by Play (`PLAY_RECOGNIZED`); the user got it from Play (`LICENSED`) | "Is the app my real, unchanged app?" A changed or copied app stops here. |
| 3. **Device level** | the device labels (see below) | "Is the phone a real, not changed phone?" Emulators and many rooted phones stop here. |

Why this order: steps 1 and 2 are about **this** request and **your** app. If they fail, the
device answer has no value. The package name inside the answer can be faked, so the server
compares it with its own value, never only with what the app sent.

When a check fails, give the user a way to fix it (Google offers a fix dialog in the app),
not only a hard refusal.

### Device labels

| Label | Meaning | Note |
|---|---|---|
| `MEETS_BASIC_INTEGRITY` | passes basic checks; the bootloader can be unlocked. On Android 13+ the hardware proof must come from Google | opt-in |
| `MEETS_DEVICE_INTEGRITY` | a real Android device with Google Play services; on Android 13+ with a locked bootloader | the default answer |
| `MEETS_STRONG_INTEGRITY` | as DEVICE, with hardware proof; on Android 13+ also a security update in the last year | opt-in; the rules change with the Android version |

- The default answer has only `MEETS_DEVICE_INTEGRITY`, or nothing. **The server must
  handle an empty answer.**
- Do not require `STRONG` for everyone: many real, older phones do not have it. Use
  levels: for example DEVICE to allow, STRONG for extra trust, BASIC only with more checks.
- On Android 13 and higher, `BASIC` and `STRONG` come only when the app is licensed (installed or
  updated from Google Play). A test build that is installed from a file gets none of the two.

### Standard and classic requests

| | Standard request | Classic request |
|---|---|---|
| Speed | a few hundred milliseconds (after a warm-up) | a few seconds |
| Bound to the request | by a hash of the request content | by a one-time value from the server |
| Replay protection | Google does it automatically | the server must keep and check the one-time value |
| Use for | normal checks, often | rare, high-value checks |

App Check uses this for you. You choose only when you call Play Integrity directly.
Send a **hash** of the request content, never personal data in clear text.

## App Attest used directly: what the server does

App Check does these steps for you. Read this when the server uses App Attest itself.

1. **Attestation, one time for each key and device.** The app asks the server for a one-time
   challenge, makes a key in the secure hardware and asks Apple to attest it. The server checks
   the answer: Apple's certificate chain, the challenge, the app id, the counter is 0, the key id.
   Then the server stores the public key **for that user and device**, with Apple's receipt.
   It also checks that this key is not already linked to another user.
2. **Assertion, on each critical request** (for example sign-in or a sensitive action, not every
   call). The app asks the server for a new one-time challenge and signs the request and the
   challenge with the key. No call to Apple.
3. **The counter.** Each assertion carries a counter that only goes up. The server stores the
   last value for each key and refuses an assertion whose counter is **not higher**. A counter that
   stays the same or goes down can show a copied key or a changed app.
4. **Check on the server only.** A changed app can turn off checks that run in the app.

**Risk number.** With Apple's receipt, the server can ask Apple for an approximate count of
attested keys for this app on this device in the last 30 days. A high number is a risk signal
(many reinstalls or a farm of copies). Reinstalls, restores and device moves also make it go up.

**Not supported everywhere.** App Attest is not available in most app extensions and on some
devices. Check support first. Treat "not supported" or an attestation failure as a **risk signal**,
not as an automatic block, and watch for a sudden increase of these answers.

**Not absolute.** A changed app on a normal iPhone cannot make valid assertions. But an attacker who
changes the operating system itself (jailbreak) can get around it. Use App Attest as one strong signal,
together with the server rules (file 2) and app self-protection.

## What the proof does not prove

- It does not prove **who** the user is. That is the user token (file 2).
- It does not prove that the **data** in the request is true (location, time, photo).
  The server must check the data (file 2).
- It does not stop a real app on a real phone that an attacker controls with
  tools. A strong device level and app self-protection make this harder.
- It does not stop an attacker who copies a session token out of the app. Use
  limited-use tokens and certificate pinning for this.
- Client libraries have bugs. One known bug returned a normal 1-hour token when a
  limited-use token was asked for. **The server checks the token and the consume answer;
  it never trusts the app's word.**

## Debug tokens

App Check has **debug tokens** for development and emulators.
**A debug token skips all checks.**

- Only named developers make debug tokens. Never share one.
- Never put a debug token in a release build or in a repository.
- Read the list of debug tokens in the console regularly. Delete old ones.

## Test builds

A build that does not come from the store gets a different answer from the proof service.
Without a written rule, a team adds a bypass, and the bypass stays. Decide this before you enforce.

| Test build | Answer of the proof service | How it passes |
|---|---|---|
| Android, installed from a test track of Google Play | a Play build: recognized and licensed (test this one time in your project) | the normal check |
| Android, a package file installed directly (build server, file share, test distribution service) | not licensed. Not recognized when Play does not know its signing key or version. On Android 13+ no `BASIC` or `STRONG` label | a debug token of a named developer, or the test server (see below) |
| iOS, from TestFlight | App Attest in production mode, the same as the store | the normal check |
| iOS, started from Xcode on a registered phone | App Attest in **sandbox** mode. App Check does not accept sandbox proofs | set the App Attest environment of the build to production, or use a debug token |
| Emulator, simulator, build server | no valid proof | a debug token |

- Testers use a store test channel when they can. It passes the real check, so the test is also
  a test of the proof.
- A debug token is for one named developer or one build job. It is a key: keep it secret (file 4).
- A separate **test server with its own cloud project** can run the checks in "log only".
  The production server never does.
- No switch in the release app and no switch on the production server skips the proof for
  testers: no test user list, no special header, no special version number.
- Do not register a debug key or an upload key to make test builds pass (see below).
- Sandbox keys and production keys of App Attest are separate. The server keeps them apart.
- To test a bad answer on the server, use the test answers that the Play Console gives for
  chosen tester accounts.

## Register the correct certificate (Android)

Register only the **app signing certificate** from Google Play (Google holds that key).
Do not register the upload key or a debug key: a build signed with them could pass.

## Devices without Google Play services

Some Android devices have no Google Play services. Play Integrity does not work there.
Decide before you enforce: block them, or allow them with other checks and a log entry.
Write the decision down.
