# Desktop and web apps

What an app on Windows, macOS, Linux or web must do itself. Most of it is more important than a check of this package:
the largest damage in real apps is lost data and a bad release, not an attack. Each Dart sample here is also a test of
this package. [Status](status.md#guide-for-desktop-and-web) tells what ran.

1. [Do not lose the keys of the user](#do-not-lose-the-keys-of-the-user)
2. [Sign the app and protect its folder](#sign-the-app-and-protect-its-folder)
3. [Run one copy of the app](#run-one-copy-of-the-app)
4. [Clear the clipboard when the app closes](#clear-the-clipboard-when-the-app-closes)
5. [Web: headers, session and sign-out](#web-headers-session-and-sign-out)
6. [What a check inside the app cannot do](#what-a-check-inside-the-app-cannot-do)

## Do not lose the keys of the user

This package does not store your secrets. Use a package for it, for example
[flutter_secure_storage](https://pub.dev/packages/flutter_secure_storage), and expect that a read can fail.

**A failed or empty read is not "no data".** Real apps read an empty store as a new installation, saved a new key and
lost the data of the user:

- **Windows:** after a failed decryption, `flutter_secure_storage_windows` 4.2.2
  [deletes its file](https://pub.dev/packages/flutter_secure_storage_windows/versions/4.2.2) and gives an error. The next
  start finds nothing. A read that is blocked by another program can also
  [erase all other values](https://github.com/juliansteenbakker/flutter_secure_storage/issues/1315) at the next write.
- **Linux:** a keyring gave an empty text, and the next write
  [replaced all saved keys](https://github.com/matthiasn/lotti/issues/4789).

**The rule: keep a small marker outside the store that says "a key was saved". When the marker is there and the key is
not, stop, tell the user and write nothing.**

```dart
/// The app saved a key before, and the store does not have it now.
class MissingKeyException implements Exception {}

/// Gives the key of the local data. It makes a key only when there never was one.
///
/// An error of a read goes to the caller: it means "I do not know", not "there is no key".
Future<String> openDataKey({
  required Future<String?> Function() readKey,
  required Future<void> Function(String key) writeKey,
  required Future<bool> Function() hasMarker,
  required Future<void> Function() setMarker,
}) async {
  final saved = await readKey();
  if (saved != null && saved.isNotEmpty) {
    await setMarker();
    return saved;
  }
  if (await hasMarker()) throw MissingKeyException();
  final random = Random.secure();
  final key = base64Encode([for (var i = 0; i < 32; i++) random.nextInt(256)]);
  await writeKey(key);
  if (await readKey() != key) throw MissingKeyException();
  await setMarker();
  return key;
}
```

- `readKey` and `writeKey` use the secure store. The marker is an empty file beside your encrypted data.
- **An app that already has users has no marker yet.** So let `hasMarker` also give `true` when the encrypted data is
  there.
- Call it one time at the start, before each other write to the store. Two calls at the same time can make two keys.
- **After an error, write nothing to the store.** Show a text and a button "Try again". Remove the old data and the marker
  only when the user selects "Start again" and reads that the data is lost.
- When the data is nowhere else, give the user a second way to open it, for example a recovery code. This rule stops a
  second mistake. It does not bring back a key that the store lost.
- A sign-in token is different: when it is lost, ask for a new sign-in.

### Linux

The store is a service of the desktop, the keyring, and it is not on each computer. Tell the three cases apart. The codes
are from `flutter_secure_storage_linux` 3.0.3:

| Case | What the app gets | Text for the user |
|---|---|---|
| Locked | `PlatformException`, code `KeyringLocked` | "Unlock the password store of your computer. Then try again." |
| No service, or another error | `PlatformException`, another code | "The password store of your computer does not answer." |
| Not found | null | With the marker: "The key of your data is missing." With no marker: a new installation |

- **Save base64 and not free text or JSON.** One keyring
  [lost each value with a backslash](https://github.com/matthiasn/lotti/issues/4789).
- **Flatpak** needs `--talk-name=org.freedesktop.secrets` for the keyring of the desktop. **Snap** needs
  `password-manager-service`, and [Snap does not connect it by itself](https://snapcraft.io/docs/reference/interfaces/password-manager-service-interface/):
  the user must do it.
- In a Flatpak or a Snap the library
  [can also select an own encrypted file](https://github.com/GNOME/libsecret/blob/main/libsecret/secret-backend.c) in
  place of the keyring. When this changes, for example after an update of the system, the old key is not found. The marker
  finds this case too.

### Web

Do not keep a key or a token in the browser. When bad code runs in the page, no browser storage can
[fully protect a token](https://www.rfc-editor.org/rfc/rfc10017.txt). Use a cookie of your server, see
[below](#web-headers-session-and-sign-out).

## Sign the app and protect its folder

A check inside the app cannot protect the files of the app, because who can change them can also change the check. The
signature and the install folder can.

| System | Do this | Limit |
|---|---|---|
| macOS | Developer ID, Hardened Runtime and notarization. The Flutter template does not turn on the Hardened Runtime | macOS compares all files at the first start of a download, and not at each later one |
| Windows, installer | Sign the `.exe`, each `.dll` and the installer. Install in `C:\Program Files` | In a folder that the user can write, another program of the user can replace a file |
| Windows, MSIX | Sign the package and add the lines for `PackageIntegrity` | Windows 10 2004 or later |
| Linux, Snap | Nothing. The files are [mounted read-only](https://snapcraft.io/docs/reference/development/yaml-schemas/the-snap-format/) | The administrator can change the system |
| Linux, Flatpak | Tell users to install it for the system | An install with `--user` is in the [home folder](https://docs.flatpak.org/en/latest/flatpak-command-reference.html), where another program of the user can change it |
| Linux, AppImage or an archive | Publish the hash of the file on your site | The user owns the file, and nothing protects it later |

- The steps to sign are in [Check a finished build](build-check.md#sign-a-macos-app). Then run
  `dart run runtime_guard:check_build <path>` on the build: it finds a missing signature and a Hardened Runtime that is
  off, before your users do.
- **Never ask users to trust a certificate that you made yourself.** The
  [Flutter page](https://docs.flutter.dev/platform-integration/windows/building) installs one as a Trusted Root for a
  local test. On the computer of a user, a person who has its key could then sign other programs and web sites that this
  computer trusts. Buy a certificate, or publish in the Microsoft Store, which signs the package for you.
- **Put fixed values in Dart code and not in an asset file,** for example a server address, a price or a rule. A text
  editor can change an asset, and the app starts with the new value. Compiled code is only harder to change, so let your
  server decide what must hold.

### The lines for MSIX

The Flutter tool [`msix`](https://pub.dev/packages/msix) 3.18.0 writes a manifest without `PackageIntegrity`. Add it
between its two steps:

1. `dart run msix:build` makes `AppxManifest.xml` in `build\windows\x64\runner\Release`.
2. In this file, put these lines as the last ones inside `<Properties>`, and add `uap10` to `IgnorableNamespaces`:

   ```xml
   <uap10:PackageIntegrity>
     <uap10:Content Enforcement="on" />
   </uap10:PackageIntegrity>
   ```

3. `dart run runtime_guard:check_build build\windows\x64\runner\Release`: no line about `AppxManifest.xml` may come.
4. `dart run msix:pack` makes the package and signs it. `msix:create` writes the manifest again without your lines.

**Set `certificate_path` or `signtool_options` in `msix_config` first, or `store: true` for the Microsoft Store.** Without
them, the tool signs with its own test certificate. The private key of it is public, so never publish such a package, and
never ask a user to trust it.

Without the inner element, Windows
[enforces nothing](https://learn.microsoft.com/en-us/uwp/schemas/appxpackage/uapmanifestschema/element-uap10-packageintegrity).
For a changed file, Windows [stops the start and offers a repair](https://learn.microsoft.com/en-us/windows/msix/package/signing-package-overview).
This is from the documents of Microsoft and the code of the tool. We did not run it.

## Run one copy of the app

Two copies of an app can overwrite the data of each other. This is a data problem and not an attack, so this package has
no call for it. Look first if your app needs it.

- **Windows and macOS:** a package such as [flutter_alone](https://pub.dev/packages/flutter_alone) (also for Linux) or
  [windows_single_instance](https://pub.dev/packages/windows_single_instance). We did not test them. On macOS, the Finder
  and the Dock already open only one copy.
- **Linux:** GTK can do it, and the Flutter template turns it off. In `linux/runner/my_application.cc`, remove
  `"flags", G_APPLICATION_NON_UNIQUE,` from `my_application_new`, and add this at the start of
  `my_application_activate`. Without it, the second start opens a second window in the first copy:

  ```c
  GList* windows = gtk_application_get_windows(GTK_APPLICATION(application));
  if (windows != nullptr) {
    gtk_window_present(GTK_WINDOW(windows->data));
    return;
  }
  ```

  The arguments of the second start, for example a file to open, do not come to the first copy. **A Snap needs the
  [`dbus` slot](https://docs.flutter.dev/deployment/linux) with the application id of your app**, or the app can refuse to
  start. We read this in the code of Flutter and GTK and did not run it, so test it in each package format.

## Clear the clipboard when the app closes

`copySensitive` removes the text after its time, but this timer ends with the app. So clear it at the exit too (Windows
and macOS). `AppExitResponse` is in `dart:ui`:

```dart
/// Removes a copied secret before the app closes. Call it one time at the start.
AppLifecycleListener clearCopyAtExit(RuntimeGuard guard) => AppLifecycleListener(
      onExitRequested: () async {
        await guard.clearSensitiveCopy();
        return AppExitResponse.exit;
      },
    );
```

This runs when the user closes the last window or quits the app. It does not run after a crash, a stop in the task
manager, a power cut or `exit()`.

**Do not wait for `AppLifecycleState.paused`.** On desktop and web this state never comes, so code from a phone that locks
the app there does nothing. Use [`RuntimeGuardIdleTimeout`](../README.md#idle-timeout). Do not ask for a password at
`inactive`: it comes each time the user goes to another window.

## Web: headers, session and sign-out

[Web](web.md) has the checks of the page and a [header template](web.md#headers-for-your-server) for your server. What
protects the user is there and not in the app.

### Test your server

Run this after each release, with your address and your sign-in address:

```sh
# Each header that you configured must be here.
curl -sI https://app.example.com/ | grep -i -E 'content-security-policy|strict-transport|x-content-type'
# Four times "no-cache", so that a visitor gets the new version. With WebAssembly, add main.dart.mjs and main.dart.wasm.
for file in '' flutter_bootstrap.js main.dart.js canvaskit/canvaskit.wasm; do
  curl -sI "https://app.example.com/$file" | grep -i '^cache-control'
done
# 404. With 200, the server sends the start page for a missing file, and a broken release looks complete.
curl -s -o /dev/null -w '%{http_code}\n' https://app.example.com/no_such_file.js
# The cookie of the session must have HttpOnly, Secure and SameSite. No line is not a pass: use a test user that can sign in.
curl -s -o /dev/null -D - https://app.example.com/login -d 'user=test' | grep -i '^set-cookie'
```

### The session

Keep the session in a cookie with `HttpOnly`, `Secure` and `SameSite`, which your server sets. A script in the page then
cannot read it, but a bad script can still send requests while the page is open. So the
[policy](web.md#headers-for-your-server) is important too.

**The back button can bring back the page of the last user.** The browser can keep a page with its complete memory, also
after a sign-out. Such a page gets `resumed`. Ask your server each time:

```dart
/// Asks the server at each return to the page. Call it one time after the sign-in.
///
/// [hasSession] gives false when the server knows no session, or one of another user.
AppLifecycleListener checkSessionAtReturn({
  required Future<bool> Function() hasSession,
  required VoidCallback signOut,
}) =>
    AppLifecycleListener(
      onResume: () async {
        try {
          if (!await hasSession()) signOut();
        } on Object {
          // No answer is not a "no". The server refuses each request with no session.
        }
      },
    );
```

The old picture can be there for a moment before the answer. On a computer that many persons use, cover the page until the
server answers. In `signOut`, remove all data of the user from the memory.

### Sign out in all tabs

First end the session on the server. Then tell the other tabs. This code needs `dart:js_interop`, which only a browser
has, so [import its file with a condition](https://dart.dev/tools/pub/create-packages#conditionally-importing-and-exporting-library-files):

```dart
@JS('BroadcastChannel')
extension type _Channel._(JSObject _) implements JSObject {
  external _Channel(String name);
  external void postMessage(JSAny? message);
  external set onmessage(JSFunction? listener);
}

final _channel = _Channel('session');

/// Calls [onSignOut] when another tab signs out. Call it one time at the start.
void listenForSignOut(void Function() onSignOut) => _channel.onmessage = ((JSAny _) => onSignOut()).toJS;

/// Tells the other tabs. Call it after the server ended the session.
void tellSignOut() => _channel.postMessage('sign-out'.toJS);
```

The message is a help and not the protection: a tab that the browser stopped can lose it. The question to the server at
each return finds that tab.

## What a check inside the app cannot do

- **Stop the owner of the computer.** This person can change the app, the check and its answer. A check finds a simple
  change and tells you about it.
- **Prove to your server that the app is real.** Desktop and web have no proof as phones have. See
  [Server report](server.md).
- **Decide about money or rights.** Your server must do it.

So start each check with `report`. **You need a way to turn off a check without an update of the app:** a new check meets
many different computers, and an honest user cannot repair it. [Rollout](rollout.md#5-keep-a-way-back) has the code for
one switch for each check, and why it is read before `start()`. An alarm of an antivirus product is in
[False alarms](false-alarms.md#when-an-alarm-comes), and what each check does not see in
[Limits](limits.md#checks-for-desktop-and-web).
