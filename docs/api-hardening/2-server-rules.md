# 2. Server rules

These rules stop attacks that do not use your app at all.
Do them first.

## 2.1 Never trust a client field

The app sends data. A script can send any data. Treat each field as a claim, not a fact.

| Field from the client | What the server does |
|---|---|
| user id, employee id, account id | ignore it. Take the user from the verified user token. |
| tenant, company, organization | check that it exists and that the user belongs to it |
| device id | **required**. Check that it is the device registered for that user (2.8) |
| time of the action | use the **server time**. Keep the client time only as a log field. |
| location | check it against the server's own rules (allowed area, distance, speed between two actions). Keep in mind that a location can be faked. |
| "passed" / "approved" / score values from the app | never accept them. The server gets the result from the service that made the check. |
| findings of app self-protection (root, hooks, emulator, fake location) | keep them as log fields and risk signals. Never use a "clean" finding as proof: a changed app can send it. |
| app version | **required**. Use it for logs and for a minimum version. Never use it as proof. |
| "wait" or "cool-down" timers | never trust a timer in the app. The server checks the time since the user's last action (2.9). |

A request with an unknown tenant, an unknown user or a value like `0` is refused and logged.

### The server keeps the reference data

Many checks compare a new value with a stored value: a new photo with the stored
photo, a code with the stored code, an amount with a stored limit.

- **The server keeps the stored value.** The client sends only what it captures now
  (for example the new photo and the gesture), nothing more.
- **The client never sends what it is compared against.** If it does, a caller can
  send the same data two times and always pass.
- The server reads the stored value from its own database, for the user in the
  verified token, not for a user named in the request.

## 2.2 Per-user tokens, no shared secret in the app

- Each user gets their own token after sign-in. The token expires.
- The server can revoke one user's token without effect on other users.
- Where the app keeps the token, how refresh tokens rotate and when the server revokes them: file 6.
- **Never put a shared API key or secret in the app.** Anyone can take it out of the
  app file. When a third-party service needs a key, the app calls your server, and
  your server calls the service with the key.
- **There is no static secret in the app package.** Build-time config, `.env` files,
  values given at build time, obfuscated strings and native code are all inside the app
  file. Tools read them in minutes. Obfuscation makes this slower, not impossible.
  Treat every value that ships in the app as public.
- The only exceptions are values that are **not** in the package: a key that the device
  makes itself in its secure hardware (it never leaves the device), and a short-lived
  per-user token that the server gives after sign-in.
- When a shared key is already in a released app: plan a server-side route, release
  the app that uses it, then rotate the old key after the old versions stop.

## 2.3 Proofs from other services

When an action needs a check by another service (for example a face check, a
payment or a one-time code), there are two ways. Use the first one when you can.

### Way 1 (first choice): the server calls the service itself

1. The app sends the action and the captured data (for example the new photo and
   the gesture) to **your server**, in one request.
2. Your server takes the stored reference data from its own database (2.1).
3. Your server calls the service, server to server, with its own key.
4. Your server reads the result and decides. The app gets only "accepted" or "refused".

Good: one place decides, the app holds no key and no ticket, nothing to replay.
Cost: your server carries the captured data (larger requests) and waits for the service.

### Way 2: the app calls the service, the server checks a proof id

Use this only when the client must talk to the service directly (for example the
service must stream from the camera, or your server cannot carry the data).

1. Your server gives the app a short, single-use ticket for that user. The app never
   holds a shared key for the service.
2. The service takes the reference data from your server, not from the app.
3. That service gives a **proof id** when the check passes.
4. The app sends only the proof id with the action.
5. Your server asks that service directly: is this proof id valid?
6. Your server checks all of these:
   - the result is "passed", not rejected and not pending;
   - it is for **the same user** and **the same device**;
   - it is **new** (a short window, for example 30 to 120 seconds);
   - it was **not used before** (mark it as used).
7. If one check fails, the action is refused and logged.

In both ways the app never sends the result itself. The server-to-server call carries
the truth.

## 2.4 Authorization on every request

- Check that the user may do this action on this record, on each request.
- Never trust ids in the URL or in the body to choose the owner.
- Return the same error for "does not exist" and "not yours", so an attacker
  cannot find valid ids.

## 2.5 Rate limits

Set limits by user, by device and by IP address. For server-to-server callers, also set
limits by their client key:

- sign-in attempts;
- password reset, account recovery and each check of a code: these are sign-in paths (file 6.6);
- sensitive actions (a small number per minute is enough for a real person);
- calls to expensive services (face check, SMS, email).

Many fast calls (for example one each second) are not a real user. Block them and alert.

## 2.6 Logs

For each sensitive request, log:

- server time, request id;
- user, tenant, device;
- IP address and User-Agent;
- app version and platform;
- the result of each check (proof, user, data) and the reason for a refusal.

Never log passwords, tokens, keys or full personal data. To follow one session, log a hash of the
session id, not the value. Logs are what show an attack (file 5).
Retention, privacy and protection of the logs: file 7.

## 2.7 Errors

- Do not tell the caller which check failed in detail. Give a general error and a
  request id. Keep the details in the server log.
- Do not show stack traces or server versions.

## 2.8 Device registration

- **The device id and the app version are required on every request**, not only on sign-in
  and sensitive actions. A request with an empty or missing value is refused and logged.
  This lets you trace each request and see problems per app version.
- The server **registers the device at sign-in**: this user, this device, this app version,
  this platform, the time.
- A sensitive action from a device that is **not registered** for that user is refused and
  logged. A sign-in from an unknown or random client (no valid device and app proof) is refused.
- Decide the rules for a **new phone** (for example: a new sign-in moves the user to the new
  device and logs it; or an administrator must approve it) and for **one phone used by
  several users**. Write them down. With many users, approval of every change by one central
  team does not scale: consider an automatic change with a limit per period (logged and
  alerted, more needs approval), or approval by the user's direct manager.
- A device id is a claim too: combine it with the device and app proof (file 1). It helps to
  find patterns, it is not a proof alone.
- An id string can be copied. When you can, bind the device record to a key in the secure
  hardware of the phone (file 9.7).
- A change of device is like an account recovery: the user gets a notice, on the old device or
  on a registered address (file 6.9).
- What a device id can be, what each kind survives, and the store rules: file 9.

## 2.9 Time rules between actions

A rule like "at least N minutes between two actions" belongs on the **server**:

- The server reads the time of the user's last action from its own database and compares it
  with the **server time**.
- The minimum time is a **setting for each user, group or company**, not a fixed number in the app.
- A timer in the app is only a help for the user (it shows when they can try again). A script
  does not use the app, so the app timer stops nothing.

## 2.10 Versioned or optional fields

Old app versions must keep working while you add checks:

- add new fields as **optional** first;
- log when they are missing;
- make them required only when the old versions are gone (force update, file 5).

## 2.11 Other API risks (OWASP API Security Top 10, 2023)

The rules above cover object access (2.4), authentication (2.2, 2.8) and part of the load
limits (2.5). Also do these:

**Field-level access (read and write)**
- Return only the fields that this user may see. Never send the full record and hide fields in the app.
- Accept only a fixed list of fields that the client may change. Never copy all client fields into
  a stored record (for example role, status, owner, approval or balance fields).

**Function-level access**
- Deny by default. Check the user's role for **each function**, admin functions especially.
- A hidden or unknown URL is not protection.

**Load and cost limits**
- Limit request size, upload size, page size and run time.
- Set spending limits on paid third-party services (face check, SMS, email, maps).

**Business flows that cause harm when used too much**
- List them (for example sign-up, attendance, bookings, rewards, referrals, purchases).
- For each one, set limits for each account and each device over long time windows (hours, days),
  not only per minute: an attack can use many valid accounts and many IP addresses.
- Look for patterns that no person makes (fixed timing, the same data again, many accounts on one device).
- Use the device and app proof (file 1) on these flows.

**Server fetches a URL (SSRF)**
- When the server fetches a URL or a file that a client gave, allow only known hosts and schemes.
- Block internal addresses and the cloud metadata address.

**Configuration**
- Turn off debug features, test routes and HTTP methods that are not used.
- Set security headers and cross-origin rules on purpose. Cross-origin rules are not access
  control (file 8.3). Keep server software up to date.

**Inventory**
- Keep a list of all API hosts, versions and environments, and who owns each one.
- Turn off old versions and test endpoints. A test environment never uses production data.

**Data from other APIs**
- Check the security of a provider before you connect to it. Use TLS for every server-to-service call.
- Validate data from another API the same as user input.
- Do not follow redirects blindly. Set timeouts and size limits on their answers.
