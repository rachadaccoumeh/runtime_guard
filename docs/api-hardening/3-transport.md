# 3. Transport: TLS and certificate pinning

## 3.1 TLS everywhere

- Use HTTPS for every call. No plain HTTP, also not for images or files.
- TLS 1.2 or higher on the server.
- Turn on HSTS on the server.
- Release builds do not allow plain traffic (Android network security config, iOS ATS).
- Test or debug exceptions are only in debug builds.

## 3.2 What certificate pinning does

Normally the app trusts every certificate that the phone trusts.
A user can add their own certificate to the phone and put a proxy between the app and
the server. Then the user can read and change all traffic, tokens included.

- **iOS:** a user can install a profile with a proxy certificate on a normal phone, then turn
  on "full trust" for it in the settings (Certificate Trust Settings). Both are normal settings;
  no jailbreak is needed. Certificates installed by device management are trusted at once.
- **Android:** apps that target API level 24 or higher do not trust user certificates by
  default. Do not turn this back on in the network security config of a release build; keep
  test exceptions in debug builds only. A rooted phone can still add a system certificate.

With **pinning**, the app trusts only your server's key. The proxy certificate is refused.

## 3.3 What pinning does not do

- It does **not** stop a script that calls the API directly. The script does not use the app.
- It does not help on a rooted or jailbroken phone where the attacker turns pinning off
  with hooks. App self-protection (this package) helps here.
- So pinning protects the **app's traffic**. The server rules (file 2) protect the **API**.

## 3.4 How to pin safely

- Pin the **public key** (SPKI hash), not the full certificate. A renewed certificate with the same key keeps working.
- Always pin **at least two keys**: the current key and a backup key that is not in use yet.
  Keep the backup key offline.
- Or pin the key of the issuing certificate authority (intermediate). This is less strict, but a
  certificate change is easier. Then also keep a backup pin for a move to **another** authority.
- At least one backup key must be a key that **you fully control**.
- Pin only your own API hosts. Do not pin third-party hosts that you do not control.
- Plan the key change **before** you release: the new key must be in the app before the
  server uses it. An app with only an old pin cannot connect at all.
- Have a way out: a forced update, or a remote setting that can add pins (it must be
  delivered over a channel that is also protected).

**Pinning is optional, and highly recommended** when tokens or sensitive actions travel
(sign-in, payments, attendance). Apple's guidance says that pinning is not required and that you
use it with caution. The risk is this: a key or authority change on the server stops every pinned
app until it gets an update. These measures remove that risk:

1. **Pin keys, not certificates.** Keep the same key when you renew the certificate.
2. **Three pins:** the current key, a backup key kept offline, and a key from a second authority.
3. **A remote switch** for each host: enforce / report / off. Deliver it through a channel that
   does **not** depend on your own server certificate, so it still works when that certificate changes.
4. **Report mode first** for one release, then enforce.
5. Optional: an expiration date for the pins (see below).

**Some app frameworks do not use the platform pinning.** Their own HTTP client does not read the
platform's pinning settings, and often not the phone's proxy setting either. Then pin inside that
HTTP client, and use the platform pinning for native screens. Ignoring the proxy setting is not
protection: proxy tools in VPN mode and patching tools get around it.

**Use the platform's own pinning when you can:**
- **Android:** the network security config takes public-key hashes and an optional **expiration
  date**. After that date the pins stop; this avoids a dead app, but an old app is then not pinned.
- **iOS:** pinned domains in the app's settings file. The system checks them, no code is needed,
  but only for the standard URL loading system. There is no expiration. Add at least one backup pin.
- Neither platform has a **report-only** mode (see 3.6).

## 3.5 When a pin fails

- Refuse the connection. Do not fall back to normal trust.
- Show the user a simple message ("Secure connection failed. Check your network.").
- Send a report when possible (on a later good connection): it can show a proxy attack or a
  wrong pin.

## 3.6 Rollout

1. Report mode first: check the pin, log a failure, do not block. The platforms' own pinning has
   no report mode, so this needs your own check-and-log step or a library that supports it.
2. Read the reports. Fix wrong pins (for example company networks with TLS inspection).
3. Then block.
