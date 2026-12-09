# 8. Other clients of the same API

The device and app proof (file 1) is made for mobile apps. Other clients often call the same
API: a browser app, a partner server, an old app version. An attacker uses the weakest path.
So the weakest client must not set the level for all.

## 8.1 What a web client can prove

- For a browser, App Check uses reCAPTCHA Enterprise. The user does not see it.
- It gives a risk score for the visit, from 0.0 (high risk) to 1.0 (low risk). App Check
  refuses scores below your threshold. The recommended default is 0.5.
- A risk score is not a proof of the app and the device. A browser has no proof like
  Play Integrity or App Attest.
- The vendor says that App Check prevents some, but not all, abuse.
- Treat a web proof as a weaker signal than a mobile proof.

## 8.2 Rules on the server

- **List every client type:** Android app, iOS app, web app, each partner server, old app
  versions. For each type, write down:
  - its proof;
  - the form of its user token;
  - its limits;
  - the actions that it may do.
- **The server takes the client type from a verified credential**, never from a field that
  the caller sends.
  - With App Check: the subject of the verified token is the id of the registered app.
  - A partner: its own credential.
  - A header that says "web" or "partner" is a claim. A script can send it.
  - No value lets a caller skip the mobile proof.
- **Rules for each client type.** A sensitive action that needs a strong device proof is allowed
  only from client types that give that proof. Or the weaker client needs an extra step for
  that action.
- **The same sign-in strength on every path.** Do not leave an old sign-in path, a test host or
  an old API version without the new checks (file 2.11, inventory).
- **Partner servers** get their own credentials, their own limits and the smallest set of actions.
  - Prefer a credential with a private key (mutual TLS, or a signed assertion) to a shared secret.
  - An API key alone does not protect a sensitive action.
- **Old app versions** without the proof are a weak path. Use the minimum version (file 5.2),
  then turn the path off.

## 8.3 Cross-origin rules (CORS) are not access control

- CORS tells a browser which other sites can read your answers.
- A script outside a browser can send any `Origin` header.
- The server checks the user and the client on every request, as if CORS did not exist.
- Allow only a fixed list of exact origins. Never copy the origin of the request into the
  answer without a check.

## 8.4 Cookies or bearer tokens in the browser

- A browser sends cookies with each request automatically, also when another site starts the
  request. So a session in a cookie needs protection against cross-site request forgery (CSRF):
  a CSRF token or a custom request header.
- The `SameSite` cookie attribute is an added layer. It does not replace that protection.
- Set the cookie attributes `Secure` and `HttpOnly`, and use the `__Host-` name prefix.
- A token that a script puts into the `Authorization` header is not sent automatically. But a
  script that an attacker injects into the page (XSS) can read it from the browser storage.
  Do not keep session tokens in local storage or IndexedDB.
- XSS defeats every CSRF protection. Prevent XSS first.
