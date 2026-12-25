/// One fact about the system or the page, for `RuntimeGuard.systemFacts()`.
///
/// A fact is information and never a threat. **A later version adds values, so do
/// not write a `switch` over this type without a default case.** Many facts together
/// can identify a person: ask only for what you need, and do not send all of them.
enum SystemFact {
  /// Web, `bool`: the page came over HTTPS or from this computer. A false site with
  /// HTTPS has it too.
  secureContext,

  /// Web, `bool`: the page is isolated from other sites by its headers, so
  /// WebAssembly can use more than one thread. A shop with a payment frame normally
  /// has false here.
  crossOriginIsolated,

  /// Web, `bool`: the page runs in its own window, as an installed app does.
  installedAsApp,

  /// Web, `bool`: the browser keeps the storage of the page when it needs space. The
  /// user can still clear it. The package only reads this and never asks for it. Null
  /// on a page with no HTTPS.
  storagePersistent,

  /// Web, `bool`: the device can make a passkey with its own screen lock. **False does
  /// not say that the device has no screen lock.** Null on a page with no HTTPS, and
  /// when the browser needs more than 2 seconds.
  passkeyDevice,

  /// Web, `String`: the name of the time zone, for example `Asia/Beirut`. A browser
  /// with strict privacy can give a general name.
  timeZone,

  /// Web, `String`: the address of the service worker that controls the page. Empty
  /// when there is none, for example after a forced reload. Null on a page with no
  /// HTTPS.
  serviceWorker,

  /// Web, `List<String>`: the servers that this page loaded something from, for example
  /// `https://fonts.gstatic.com`, with no path. Use it to write a
  /// `Content-Security-Policy`. A web socket is not in it, and a browser keeps only the
  /// first 250 loads.
  contactedHosts,

  /// Web, `bool`: the `Content-Security-Policy` of the page stops a script inside the
  /// page. The package tries one harmless script. **When the policy works, the browser
  /// writes one line in its console and sends one report to your report address.** So
  /// ask for it one time after a release, not at each start. Null when the policy
  /// requires Trusted Types, because they stop this test itself.
  inlineScriptBlocked,

  /// Web, `bool`: the policy stops code that is made from a text (`eval`). It costs one
  /// report, as [inlineScriptBlocked].
  evalBlocked,

  /// Web, `bool`: the policy requires Trusted Types. It costs one report, as
  /// [inlineScriptBlocked].
  trustedTypesRequired,
}
