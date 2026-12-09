# API hardening for mobile apps

General rules to protect a server API that a mobile app uses.
The rules apply to every programming language, every framework and every server.
They contain no code.

## The main rule

**The server is the only control that an attacker cannot remove.**

An attacker does not have to use your app. A script can call your API directly.
Protection on the phone (root checks, hook checks, certificate pinning) makes the
app harder to attack. It does not stop a direct call. Only the server can refuse it.

## The layers

```
 ┌──────────────────────────── Phone ────────────────────────────┐
 │  1. App self-protection   root, hooks, emulator, fake GPS     │
 │  2. Device and app proof  App Check / Play Integrity /        │
 │                           App Attest  → a signed token        │
 │  3. Transport             TLS + certificate pinning           │
 └───────────────────────────────┬───────────────────────────────┘
                                 │ request + user token + proof token
 ┌───────────────────────────────▼──── Server ───────────────────┐
 │  4. Verify the proof      signature, app id, expiry, one use  │
 │  5. Verify the user       per-user token, owns the data       │
 │  6. Verify the request    server time, server rules,          │
 │                           never trust client fields           │
 │  7. Limit and log         rate limits, logs, alerts           │
 └───────────────────────────────────────────────────────────────┘
 Around all of it: 8. accounts and keys (who can change the rules)
```

Each layer stops a different attack. No single layer is enough.

| Attack | Stopped by |
|---|---|
| A script calls the API directly | 4, 5, 6, 7 |
| A copy of the app with changes (repackaged) | 2 → 4 |
| An emulator or a rooted phone | 1, 2 → 4 |
| A person reads the app's traffic with a proxy | 3 |
| A stolen token is sent again (replay) | 4 (single use), 6 (short window) |
| A real user sends data for another user | 5, 6 |
| Many calls to guess or to test | 7 |
| A stolen refresh token, or a token from a backup | 5 (file 6) |
| A password reset or a help-desk call that takes over an account | 5 (file 6) |
| A weaker client is used and not the app (web, partner server, old version) | 4, 5 (file 8) |
| A person with console access turns a check off | 8 |

## Files

| File | Subject |
|---|---|
| [1-device-and-app-proof.md](1-device-and-app-proof.md) | App Check, Play Integrity, App Attest |
| [2-server-rules.md](2-server-rules.md) | What the server must check on every request |
| [3-transport.md](3-transport.md) | TLS and certificate pinning |
| [4-accounts-and-keys.md](4-accounts-and-keys.md) | Console access, keys, signing |
| [5-rollout-and-monitoring.md](5-rollout-and-monitoring.md) | Release without downtime, signs of an attack |
| [6-sessions-and-recovery.md](6-sessions-and-recovery.md) | Token storage on the phone, refresh tokens, account recovery and its weak paths |
| [7-logs.md](7-logs.md) | Log inventory, retention, privacy and protection |
| [8-other-clients.md](8-other-clients.md) | Web clients, partner servers, old app versions |
| [9-device-id.md](9-device-id.md) | What a device id can be, and the store rules |
| [checklist.md](checklist.md) | The list to tick for each app and each server, with a proof for each line |
| [sources.md](sources.md) | The vendor pages behind each vendor fact, with the check date |

## Order of work

1. **Server rules first** (file 2). They work at once, also against scripts.
2. **Limits and logs** (files 2.5, 2.6 and 7). You must see the traffic before you block it.
   The signs to look for are in file 5.4.
3. **Device and app proof** (file 1): log only → warn → enforce.
4. **Certificate pinning** (file 3).
5. **Accounts and keys** (file 4): do this at any time. It costs little.
6. **Sessions, recovery and other clients** (files 6 and 8): do them with the server rules.
   One weak path removes the value of the other layers.
7. **Log inventory and device id rule** (files 7 and 9): write them down before you enforce.

App self-protection (layer 1) is in this package. It helps layer 2, but it never
replaces the server checks.
