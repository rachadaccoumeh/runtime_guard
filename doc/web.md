# Web

**The visitor owns the browser and can change each check in it.** What protects a web app is on your server: its
headers, its sign-in and its own rules for each request. The checks here find a simple copy of your site, a foreign
frame and a mistake in your release. [Status](status.md#web) tells which browsers ran this code.

## Before you publish

1. Build with `flutter build web --release --no-web-resources-cdn`. Then the files of the engine come from your own
   server, and the policy below needs no other address for them.
2. Run `dart run runtime_guard:check_build build/web`. It finds public source maps, a debug build and files with keys.
   Never upload a source map: it shows your code. See [Check a finished build](build-check.md).
3. Send the [headers](#headers-for-your-server), first only as a report.
4. Keep the session in a cookie with `HttpOnly`, `Secure` and `SameSite`, which your server sets. A value in
   `localStorage` or in Dart code can be read by each script of the page. Ask the server for the session each time the
   visitor comes back, see [The session](desktop-and-web.md#the-session).
5. Offer passkeys for the sign-in. A passkey works only on your real address, so a copy of your site cannot use it.
6. Do not use `RuntimeGuardSecrets` on web. Each visitor downloads the hidden values and their key, see
   [Hidden values](hidden-values.md).

## The checks

```dart
await RuntimeGuard.instance.start(
  const RuntimeGuardConfig(
    enforce: false,
    checks: {
      Threat.appIntegrity: ThreatAction.report,
      Threat.automation: ThreatAction.report,
      Threat.debug: ThreatAction.report,
      Threat.obfuscationIssues: ThreatAction.report,
    },
    web: WebGuardConfig(
      checks: {Threat.appIntegrity, Threat.automation, Threat.debug, Threat.obfuscationIssues},
      allowedOrigins: ['https://app.example.com', 'https://www.app.example.com'],
      allowedFrameOrigins: [],
    ),
  ),
);
```

Each reason starts with `web_` and is weak: it reports, and it blocks nobody before you raise its key, see
[Limits](limits.md#checks-for-desktop-and-web).

| Check | What it finds | What it cannot do |
|---|---|---|
| `appIntegrity` with `allowedOrigins` | The page runs under an address that is not in your list, for example on a simple copy of your site | An attacker who looks at the code can remove it from the copy. Google Translate and Microsoft Defender for Cloud Apps have their own reason, because their users are honest. Each other proxy that changes the address, for example of a university, gives `web_other_address` for an honest user: look at your reports before you raise this key |
| `appIntegrity` with `allowedFrameOrigins` | Another site shows your app in a frame. The empty list permits only your own site, and `null` turns the check off | The header `frame-ancestors` is stronger: the browser then does not show the app at all |
| `automation` | The browser says that software controls it, or that it has no window, or the page has the names of ChromeDriver | It is never `clean`: a tool can hide all three. Your own tests, a monitor of your site and a search engine also give it. See [Bots](#bots-and-headless-browsers) |
| `debug` | You published a debug or profile build | It cannot see the developer tools of a browser. No page can do that in an honest way |
| `obfuscationIssues` | You published a build with the real names of your classes | Short names are not obfuscation, so a good build gives `notSupported` and never `clean` |

- **Name each address** in `allowedOrigins`: with and without `www`, the test hosts, and `http://localhost:5000` for
  your own computer. The scheme, the host and the port must be equal.
- **A permitted parent page** must not have `referrerpolicy="no-referrer"` or `"same-origin"` on its frame: some
  browsers, for example Firefox, then hide its address and the result is `web_framed:null`.
- **A frame with the `sandbox` attribute** hides the address, so the result is `unknown` (`web_address_hidden`). In
  Chromium 159, an app with the normal `flutter_bootstrap.js` of Flutter 3.50.3 did not start in such a frame at all:
  the loader of Flutter asks for the service worker, and the browser refuses that.
- **WebAssembly:** with Flutter 3.50.3, `--no-minify-wasm` and `--profile` have no effect on the names, so
  `obfuscationIssues` finds nothing there. With `--optimization-level=1` also, it does.

## Bots and headless browsers

**Your server stops bots, not the page.** A program can call your server and never open the page, so no check in the page
sees it. Do these steps in this order:

1. **Count on your server.** Limit the tries for each account and for each network address, as two separate limits. Do
   it for the sign-in, the new password, the codes, the search and the orders.
2. **Ask for more at the risky step:** a passkey or a second factor for a payment or a new address.
3. **Add a proof service** such as Turnstile, hCaptcha or Friendly Captcha only where the limits are not sufficient. It
   helps only when your server checks its token. A visible puzzle is the last step: it stops people with a disability
   too. The header template below stops such a service until you add its address to `script-src` and `frame-src`.
4. **Use `automation` as one small sign** in your report to the server. Do not block for it alone.

- **What `automation` sees:** a browser that a test tool started (Selenium, Playwright, Puppeteer, Cypress), Chrome with
  no window, and ChromeDriver also when it uses a browser that a person started.
- **What it does not see:** a tool that hides these signs, headless Firefox or Safari with no test tool, a program with
  no browser, and most AI agents. An AI agent in the browser of a person looks like that person, and often works for a
  real customer.
- **Good bots** can prove their name to your server: search engines with their published addresses, and some AI agents
  with a signature (Web Bot Auth, a draft in 2026). A page cannot read either of them. A name in `User-Agent` proves
  nothing.
- **Leave the semantics of Flutter on.** The canvas does not hide your content from a bot, and a person with a screen
  reader needs them.

## Leave the page

A page cannot end itself. For `ThreatAction.close` you give an address, and the page goes there after `beforeClose`:

```dart
web: WebGuardConfig(
  checks: {Threat.appIntegrity},
  allowedOrigins: ['https://app.example.com'],
  closeAddress: 'https://www.example.com/closed',
),
```

- The address must have `https` and must be outside the app, or the app would start again without end. An app in the
  root folder of its host needs another host. An address inside the app is ignored, and the block screen stays.
- The visitor can open the app again, also with the back button, because Flutter keeps more than one entry in the
  history. The checks then run again.
- Without `closeAddress`, `close` shows the block screen as before.

## Idle time and printed pages

- **`RuntimeGuardIdleTimeout(acrossTabs: true)`** also counts the actions in the other tabs of the app. Each tab calls
  `onTimeout` itself. When nobody used any tab for that time, each tab ends, also when somebody then uses one of them.
  The tabs share the time in `localStorage`, and any script of the site can change it. So your server must end the
  session too.
- **Actions inside a frame** of the page (iframe) do not count: the browser gives them only to the frame. When your page
  shows a payment form, a map or a video of another site, call `RuntimeGuardIdleTimeout.reset(context)` when the frame
  sends a message to your page, or use a longer `timeout` while it is open.
- **`setPrintHidden(true)`** hides the page when the visitor prints it or saves it as a PDF. It stops no screenshot,
  and a visitor can remove it with the developer tools. It returns `false` in a browser with no
  `adoptedStyleSheets`, for example Safari before 16.4.

## A key that signs for this browser

`deviceKey(name)` gives a signing key that the browser keeps. No script can copy it. Your server then sees that the same
browser signs again, so a copied token alone does not work. It does not show that the page is genuine:

```dart
final key = await RuntimeGuard.instance.deviceKey('session-$accountNumber');
if (key == null) {
  // No https, or the storage of the browser is off. Your server asks for one more step.
}
```

- [Server report](server.md#sign-a-request-in-a-browser) has the steps, the bytes to sign and a tested sample for your
  server. The key alone does nothing: your server must verify the signature.
- It needs `https`. A browser also accepts `http://localhost`.
- It throws a `PlatformException` when the browser cannot tell if there is a key. It never makes a new key over an old
  one. `deleteDeviceKey(name)` repairs a damaged one.
- A key goes away for honest users too, see [Limits](limits.md#protections). Then the user signs in again.
- Keep the session in an `HttpOnly` cookie where you can. That protects more than this key.

## Facts about the page

`systemFacts` reads only the facts that you name. A fact is information and never a threat, and null means that the
browser did not answer:

```dart
final facts = await RuntimeGuard.instance.systemFacts({SystemFact.passkeyDevice, SystemFact.secureContext});
if (facts[SystemFact.passkeyDevice] == true) {
  // Offer a passkey.
}
```

- **Three facts test your policy:** `inlineScriptBlocked`, `evalBlocked` and `trustedTypesRequired`. When the policy
  works, each one writes a line in the console and sends one report to your report address. So ask for them in a test
  after a release, and not for each visitor. With Trusted Types, `inlineScriptBlocked` is null: they stop the test
  itself, and that does not show if the policy stops a script in the HTML. `trustedTypesRequired` is null when your
  page has a default policy that accepts each text.
- `contactedHosts` has the addresses of the servers and never the path. A server that you do not know can be a script
  that somebody added. A browser extension can also cause it.
- Do not send many facts together. Together they can recognise a visitor, see [Privacy](privacy.md).

## Headers for your server

Change `https://api.example.com` to the addresses that your app calls, or remove it:

<!-- tested by tool/start_web -->
```
Content-Security-Policy: default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' https://fonts.gstatic.com; connect-src 'self' https://fonts.gstatic.com https://api.example.com; worker-src 'self' blob:; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'
X-Content-Type-Options: nosniff
Referrer-Policy: strict-origin-when-cross-origin
Permissions-Policy: camera=(), microphone=(), geolocation=()
Cross-Origin-Opener-Policy: same-origin-allow-popups
Cross-Origin-Resource-Policy: same-origin
Strict-Transport-Security: max-age=300
```

This template ran without a violation, as JavaScript and as WebAssembly, with a small app that was built with
`--no-web-resources-cdn`. [Status](status.md#web) names the browser. Your app can need more:

- **First send the policy as `Content-Security-Policy-Report-Only`.** The browser then stops nothing and only tells what
  it would stop. Use each part of the app: sign-in, payment, maps, video. Then change the name of the header. You get the
  reports of other visitors only with a `report-to` address.
- **`frame-ancestors` does not work in a `<meta>` tag**, it must be a header. When another site of yours shows the app in
  a frame, name it there in place of `'none'`, and in `allowedFrameOrigins`. The header permits a wildcard (`*`),
  and the package does not: name each address there.
- **`'wasm-unsafe-eval'`** is necessary for both builds, because the drawing engine is WebAssembly. It does not permit
  `eval` of JavaScript.
- **`fonts.gstatic.com`** is for the fonts that Flutter loads for letters that your fonts do not have. Without
  `--no-web-resources-cdn` you also need `https://www.gstatic.com` in `script-src` and `connect-src`.
- **`Permissions-Policy`:** remove a word when your app uses the camera, the microphone or the location.
- **`Strict-Transport-Security`:** 300 seconds is for the first test. When all works with `https`, use `31536000`. A
  browser keeps it for that time, also when you remove the header.
- **Trusted Types** (`require-trusted-types-for 'script'`) are not in the template: they stopped a WebAssembly build with
  threads.
- **Do not copy the isolation headers into a shop.** `Cross-Origin-Embedder-Policy` together with
  `Cross-Origin-Opener-Policy: same-origin` makes WebAssembly threads possible, but it stops payment frames, sign-in
  windows and pictures of other sites that do not permit it.
- **An old version in the cache:** send `Cache-Control: no-cache` for all files of `build/web`. Their names stay the
  same in each release, also the ones in `canvaskit/` and `assets/`. The browser then only asks if a file changed.

Put each header in the settings of your server. The examples show two of the lines, `<policy>` is the long value:

nginx. A `location` with an `add_header` of its own loses the lines from outside, so repeat them there:

```nginx
add_header Content-Security-Policy "<policy>" always;
add_header X-Content-Type-Options "nosniff" always;
```

Caddy:

```
header {
  Content-Security-Policy "<policy>"
  X-Content-Type-Options "nosniff"
}
```

Firebase Hosting, in `firebase.json`:

```json
{
  "hosting": {
    "public": "build/web",
    "headers": [
      {
        "source": "**",
        "headers": [
          { "key": "Content-Security-Policy", "value": "<policy>" },
          { "key": "X-Content-Type-Options", "value": "nosniff" }
        ]
      }
    ]
  }
}
```

Cloudflare Pages, in the file `web/_headers` of your app:

```
/*
  Content-Security-Policy: <policy>
  X-Content-Type-Options: nosniff
```

We did not run these four servers. Look at the headers that really arrive:

```sh
curl -sI https://app.example.com/ | grep -i -E 'content-security|strict-transport|x-content|referrer|permissions|cross-origin'
```

## Compare the live files with your build

A page cannot check its own files: a server can send a changed file to the page and the original to the check. So this
package has no such check on web. Compare from outside, in CI after each release and on a timer. Make the list after the
build and keep it away from the web server:

```sh
(cd build/web && find . -type f ! -name '.*' ! -path ./_headers ! -path ./_redirects -exec shasum -a 256 {} +) > release.sha256
```

```sh
#!/bin/sh
# live.sh <list> <address>: 0 = equal, 1 = different, 2 = could not read
[ -f "$1" ] && [ -r "$1" ] && [ -s "$1" ] || { echo "no list"; exit 2; }
d=$(mktemp "${TMPDIR:-/tmp}/live.XXXXXX") || exit 2
bad=0; no=0
while read -r want path || [ -n "$want" ]; do
  url="$2/$(printf %s "${path#./}" | sed 's/%/%25/g; s/ /%20/g; s/#/%23/g; s/?/%3F/g')"
  if curl -gfsSL --compressed --max-time 60 -o "$d" "$url"; then
    [ "$(shasum -a 256 < "$d" | cut -d' ' -f1)" = "$want" ] || { echo "different: $path"; bad=1; }
  else echo "not read: $path"; no=1; fi
done < "$1"
rm -f "$d"; [ $bad = 1 ] && exit 1; [ $no = 1 ] && exit 2; exit 0
```

The list leaves out files that a host reads but does not send, as `_headers` on Cloudflare Pages. Add yours.

This script is a sample for your CI and not a part of the package. It needs `curl` and `shasum`. Stop your CI job for 1
and for 2: 2 is not a pass.

It finds a changed server or a changed copy in a content network. It does not find a server that sends other files only
to some visitors, or a change in the browser of a visitor. A content network that makes the files smaller also gives a
difference.

## What a page cannot do

- **See the developer tools, a changed function or an extension.** Such tests give false alarms, and a visitor removes
  them in minutes. This package has none.
- **Stop a screenshot or a copy of the text.**
- **Prove to your server that it is the real app.** A script with no browser can send the same report, see
  [Server report](server.md).
