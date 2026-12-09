# 4. Accounts and keys

Strong checks have no value if a person with console access can turn them off,
make a debug token, or sign a changed app. Protect the people and the keys.

## 4.1 Console access

Consoles: cloud project (for example Firebase / Google Cloud), Google Play Console,
Apple developer account, server hosting, code repositories, CI.

- Each person has their **own named account**. No shared accounts.
- Remove shared or old accounts. Remove people who left the team, on the same day.
- Give the smallest role that does the job. Few owners (two named people is a good number).
- Two-factor authentication for everyone, with an app or a hardware key, not SMS when possible.
- Read the member list of each console regularly (for example each month).

## 4.2 Keys and secrets

| Key | Rule |
|---|---|
| Server keys for the proof services | only on the server, in a secret store. Never in the app or in a repository. |
| Third-party API keys | only on the server (see file 2.2) |
| Android upload key | few people, stored safely, with a backup |
| Android app signing key | let Google Play hold it |
| Apple signing certificates | few people, in the developer account |
| TLS private keys | on the server only; backup pin key offline (file 3) |

- Rotate a key at once when a person with access leaves, or when you think it leaked.
- Scan repositories for secrets. A secret in the git history is leaked, also after you delete it.
- Keep a list: each key, where it is, who has access, when it was last rotated.

## 4.3 Debug and test bypasses

- App Check debug tokens skip all checks: only named developers, never shared, delete old ones.
- Test accounts and test switches on the server: never on production, or with a clear limit
  and a log entry.
- A release build contains no debug switch that turns off a check.

## 4.4 Audit logs

- Keep the audit logs of the consoles turned on.
- Watch for: a new member, a new debug token, a changed enforcement setting, a new key.
