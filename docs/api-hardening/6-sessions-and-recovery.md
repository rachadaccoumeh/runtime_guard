# 6. User sessions and account recovery

The user token (file 2.2) is what an attacker wants. There are two ways to get one:
take it from a phone or a backup, or get a new one through a weak path (a password reset,
a code by SMS, a call to the help desk). This file covers the two ways.

## 6.1 Where the app keeps the tokens

After sign-in, the app usually holds two tokens: a short access token and a longer refresh token.
The refresh token is the more valuable one: it gives new access tokens.

| Platform | Use | Do not use |
|---|---|---|
| iOS | The Keychain, with an accessibility class whose name ends with `ThisDeviceOnly`, and not synchronised. | User defaults, plain files, the default Keychain class. |
| Android | A file that is encrypted with a key from the Android Keystore. Keep the file out of the cloud backup and out of the device-to-device transfer. | Shared preferences in clear text, plain files, external storage. |

- A Keystore key cannot be exported. On many devices it stays in secure hardware.
- For new Android code, do not start with the Jetpack `security-crypto` library. Google deprecated
  its interfaces in favour of the platform's own interfaces and the Android Keystore.
- The app never writes a token to a log (file 7).

## 6.2 Backup and a new phone

- **iOS:** an item with a `ThisDeviceOnly` class does not move to another device. It comes back
  only when a backup is restored to the same device.
- **iOS:** Keychain items can stay on the phone after the user deletes the app. Apple says that
  this is not part of the interface contract. So the app deletes old tokens on its first start
  after an install. It deletes only the tokens: it keeps the device id item (file 9.5).
- **Android:** the automatic backup copies shared preferences, files and databases by default.
- **Android 12 and higher:** on some devices, "backup off" in the app's settings does not stop a
  device-to-device transfer. Write data extraction rules that exclude the token file from the
  cloud backup **and** from the device-to-device transfer.
- **Android:** a Keystore key does not leave the device. A token file that comes to a new phone
  cannot be decrypted there. The app treats this case as "signed out".
- **Result:** a new phone needs a new sign-in. This is the wanted behaviour: the server then sees
  the device change (file 2.8).
- Android has a system store that can bring credentials back on a new phone. If you decide to
  use it, the device change rule of file 2.8 must still run on the server.

## 6.3 Token rules on the server

- **Access token:** a short lifetime, and a fixed audience (this API only).
- **Refresh token:** an absolute lifetime and an idle lifetime. The numbers are your decision.
  For orientation, NIST SP 800-63B-4 gives these limits for the time until a new full sign-in:
  - assurance level 1: at most 30 days;
  - assurance level 2: at most 24 hours, and at most 1 hour without activity.
- **Rotation:** each refresh gives a new refresh token. The server marks the old one as used and
  keeps the link between the two.
- **Reuse detection:** when a used refresh token comes again, one of the two callers is an
  attacker. The server cannot tell which one. So it revokes all refresh tokens of that sign-in,
  logs the event and sends an alert. The user signs in again.
- The app runs only one refresh at a time. Two refreshes at the same time look like a reuse.
- **Revoke on the server** in these cases:
  - sign-out (to delete the token on the phone is not enough);
  - password change;
  - password reset and account recovery (6.8);
  - device change (file 2.8);
  - a disabled account.
- **Self-contained tokens** (signed tokens that the server does not look up) cannot be called
  back. Keep a list of revoked tokens, or a time for each user before which no token is valid.

## 6.4 The stronger option: tokens bound to a key

A standard for this is DPoP (RFC 9449).

- The app makes a key pair. When it can, it keeps the private key in secure hardware, not exportable.
- The server binds the access token and the refresh token to the public key.
- Each request carries a new signed proof with a unique id. The server uses the id to refuse a replay.
- A copied token alone is useless. This is also true for a token from a backup, a log or a proxy.
- Limit: an attacker who runs code on the user's phone can still make proofs while the phone is online.
- For clients that cannot keep a secret, such as mobile apps, the OAuth security practice (RFC 9700)
  requires one of the two: refresh tokens bound to the sender, or rotation.

## 6.5 Sign-in through OAuth

- A native app uses the system browser for the sign-in, not a web view inside the app.
- The app uses PKCE.
- A secret that ships inside the app is not a secret (file 2.2). The server does not accept it
  as proof of the client.

## 6.6 Account recovery: the weak paths

Strong sign-in has no value when a weaker path changes the account. Attackers use these paths:
a password reset, codes by SMS or email, a change of phone number or email, a change of device,
and a call to the help desk.

**Treat each of these paths as a sign-in.** Give it the same limits and the same logs.

- **Do not show if an account exists.** The answer is the same for a known and an unknown
  account: text, status code and time.
- **Rate limits** by account, device and IP address, on the request for a code and on the check
  of a code (file 2.5). This also protects the user from a flood of messages.
- **Codes:** random (from a secure generator), at least 6 digits, single use, only for the
  request that made them, stored as a hash when possible.
- **Code lifetime.** NIST SP 800-63B-4 gives these maximum values for a recovery code that the
  server sends: 10 minutes by SMS or voice, 24 hours by email. Shorter is better.
- **Failed attempts.** NIST sets 100 failed attempts in a row as the upper limit for one account.
  Use a much lower limit. A new code does not reset the count.
- **A reset never skips the second factor.** When the user has two factors, recovery needs strong
  proof. Two examples from NIST: two recovery codes from different methods, or one recovery code
  plus a factor that the user still has.
- **No security questions** and no password hints.
- **Recovery codes that the user saves:** random, stored as a hash, single use. The server gives
  a new one after each use.

## 6.7 Change of email, phone number or second factor

- The server asks for a full sign-in again before the change. The current session alone is not
  enough: it can be a stolen session.
- The server sends a notice to the **old** address or number, with a way to report the change.
- The new address or number is confirmed with a code before it is active.
- For sensitive accounts, add a wait time or a second approval before the change is active.
- Codes by SMS are weak: a phone number can move to another SIM card. Offer a stronger factor too.

## 6.8 After a reset or a recovery

- The server revokes all sessions, all refresh tokens and all open reset links and codes.
- The user signs in through the normal path. The reset itself does not sign the user in.
- The server sends a notice to the user on a registered address. The notice says what to do
  when the user did not start the recovery.

## 6.9 Change of device

- A new device for a user is like a recovery (file 2.8).
- Use the same rules: the full sign-in, a notice to the user (on the old device or on a
  registered address), a log line and a limit for each period.

## 6.10 Help desk

- Write the procedure down. The help desk checks the identity of the person at the same level
  as at sign-up.
- An administrator can start a reset, but cannot choose or see the new password.
- Each help-desk reset is logged, and the user gets a notice.
- Train the staff to follow the procedure and to recognise a person who pretends to be the user.
