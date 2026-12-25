# Check a finished build

This command reads a finished build on your computer or in CI and prints release mistakes before a user sees
them. It is not a part of your app, so it cannot block a user.

```sh
dart run runtime_guard:check_build build/web
dart run runtime_guard:check_build "build/macos/Build/Products/Release/My App.app"
dart run runtime_guard:check_build build/windows/x64/runner/Release
dart run runtime_guard:check_build build/linux/x64/release/bundle
```

It changes nothing and has no network code. For a macOS app it starts `codesign`, the tool of Apple, and macOS can use
the network when it examines the certificate. It never prints the content of a file, only its place.

Each line has a level, the file and what to do:

| Level | Meaning |
|---|---|
| `FAIL` | A mistake. Correct it before you publish. |
| `WARN` | Often a mistake. Read it and decide. |
| `INFO` | A fact for your server or your configuration. |
| `NOT CHECKED` | A file or a tool gave no answer. This is not a pass. |

| Exit code | Meaning |
|---|---|
| 0 | No `FAIL`, and all parts were checked |
| 1 | One `FAIL` or more |
| 2 | Wrong use, or no `FAIL` but a part was not checked |

## What it finds

| Build | Level | Point |
|---|---|---|
| All | `FAIL` | A file with values: `.env`, `.env.*` or `*.env`, but not `.env.example`, `.env.sample` or `.env.template`. A file that `RuntimeGuardSecrets` encrypted does not count. |
| All | `FAIL` | A file type for keys: `*.p12`, `*.pfx`, `*.jks`, `*.keystore` |
| All | `FAIL` | A private key as text in a `*.pem`, `*.key`, `*.p8`, `*.crt`, `*.cer`, `id_rsa`, `id_dsa`, `id_ecdsa`, `id_ed25519` or JSON file. A public certificate gives no line. |
| All | `WARN` | A `*.symbols` file, for example from `--split-debug-info`. It can have the names that `--obfuscate` hides. The files of Flutter in `canvaskit/` do not count. |
| All | `NOT CHECKED` | A file or folder that is not readable, a link that leaves the folder, or a broken program file |
| Web | `FAIL` | A source map of your app (`main.dart.*.map`), or `main.dart.js.info.json` from `--dump-info` |
| Web | `FAIL` | `flutter_bootstrap.js` is missing or has no build settings |
| Web | `WARN` | Another source map, for example of a JavaScript library. The `flutter.js.map` of Flutter itself does not count. |
| Web | `WARN` | `main.dart.js` has all names of your code: a debug or profile build, or `--no-minify-js` |
| Web | `WARN` | [Hidden values](hidden-values.md) of this package: each visitor gets the file and its key |
| Web | `WARN` | `flutter_service_worker.js` is missing: a visitor of an old version can keep the old app |
| Web | `INFO` | The engine files can come from `www.gstatic.com`. The build has WebAssembly. |
| macOS | `FAIL` | A debug or profile build |
| macOS | `FAIL` | No signature, an ad hoc signature, a signature that `codesign` does not accept, a development certificate, or the entitlement `com.apple.security.get-task-allow` |
| macOS | `FAIL` | `App.framework`, which has your Dart code, does not have the Apple team of the app. `checkFiles` would then report the app of each user |
| macOS | `FAIL` | Another program or library in the app has the entitlement `com.apple.security.get-task-allow`, or an ad hoc signature in an app with an Apple team |
| macOS | `WARN` | The Hardened Runtime is off, `com.apple.security.cs.disable-library-validation` is on, the certificate has no Apple team, or a Developer ID signature has no secure time stamp |
| macOS | `WARN` | The entitlement `com.apple.security.cs.allow-dyld-environment-variables`, which permits a library in the app by an environment variable, or `com.apple.security.cs.allow-unsigned-executable-memory`, which permits code with no signature |
| macOS | `INFO` | The entitlement `com.apple.security.cs.allow-jit`. An app that makes code while it runs needs it, and then `hooks` needs `ignoredReasons: {'mac_unnamed_executable_memory'}` |
| macOS | `INFO` | The `teamIds` and `bundleIds` for `appIntegrity` in `MacosGuardConfig`, and for a Developer ID certificate the command for the notarization test |
| Windows | `FAIL` | A debug build (`data/app.so` is missing) or a profile build |
| Windows | `WARN` | An `.exe` or `.dll` with no signature, or a `*.pdb` file |
| Windows | `INFO` | `AppxManifest.xml` does not ask Windows to compare the files of the MSIX package at the start. The lines to add are in [Protect the files of the app](platform-setup.md#protect-the-files-of-the-app) |
| Linux | `FAIL` | A debug build (`lib/libapp.so` is missing, or `kernel_blob.bin` is there) or a profile build |

## Limits

- **Names, not proofs.** The command looks only at files with the names in the table. A key inside your code or in
  a file with another name is not found.
- **Windows:** it tests only if a signature is there. It does not verify the signature. For this, use
  `signtool verify /pa <file>` on Windows.
- **macOS:** the signature part needs a Mac, because it uses the tool `codesign`. On another system it is
  `NOT CHECKED`, and the exit code is 2 or 1. It is also `NOT CHECKED` in a sandbox that blocks the certificate
  service of macOS, or when `codesign` gives no answer in two minutes.
- **Other programs in a macOS app:** the kind of the certificate, the time stamp and the Hardened Runtime are read
  only from the main program. A helper with no signature or with another team gives no line of its own. For each of
  them, use `codesign -dvv <file>`. The Dart code of another app inside the app is not compared with the team: check
  that app alone. All answers are for the processor type of this Mac.
- **MSIX:** the command reads `AppxManifest.xml` in the folder of the build. It does not open an `.msix` file, and it
  does not test if Windows accepts the manifest. A correct manifest in UTF-16, or with another prefix than `uap10`, also
  gives the `INFO` line.
- **Notarization:** the command prints the test for you and does not run it. It is useful only after
  the notarization.
- **Linux:** it reads the folder of `flutter build linux`, and not a Flatpak, Snap, AppImage or deb file. Linux has no
  signature of the program that it could test.
- **Phones:** there is no part for these builds.
- A build with no `FAIL` is not a proof that the app is secure.

## Sign a macOS app

The Flutter template does not turn on the Hardened Runtime. With it, macOS itself refuses a debugger and
libraries of other teams. This is stronger than a check inside the app.

1. In Xcode, open the target `Runner`, then **Signing & Capabilities**, and add **Hardened Runtime**.
2. Do not permit an exception that your app does not need.
3. Outside the Mac App Store, sign with a Developer ID certificate and
   [notarize the app](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution).
   Apple requires the Hardened Runtime for this.
4. Run this command on the signed app, and then the `spctl` command that it prints.

## Sign a Windows app

`flutter build windows` signs nothing.

1. Sign the `.exe` and each `.dll` with [SignTool](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool)
   and a time stamp, before you make the installer. Then sign the installer. For an MSIX package, sign the package:
   its signature covers all its files. The Microsoft Store
   [signs the package for you](https://learn.microsoft.com/en-us/windows/msix/package/signing-package-overview).
2. Install the app in a folder that a normal user cannot write, for example `Program Files`. Else another program
   of the user can replace a file of your app.
3. Never ask real users to trust a certificate that you made yourself.

## Tested

On 2026-12-25 with Flutter 3.50.3, on a Mac:

- **Web:** real builds of a small app: release, profile, debug, and release with `--source-maps --dump-info`. A
  release build of the example app with WebAssembly.
- **macOS:** a small app with no signature, an ad hoc signature, a debug entitlement, a helper with a debug
  entitlement and a changed file, a signed app of Apple, and an installed Flutter app with a Developer ID and 25
  frameworks, which gave no `FAIL` and no `WARN`. The development certificate, and an app with a team that has
  another signer or an ad hoc signature inside, have a test with a text in the form of `codesign`, not with a real app.
- **Windows:** one real signed program. The other files, and the manifests, are made in the test. No tool of Microsoft
  read these manifests.
- **Linux:** files that are made in the test. On a GitHub runner also a real build, which gave no line, and a
  changed copy of it, which gave 2 `FAIL` and 1 `WARN`.
- **Profile and release:** real compiled Dart code of the two modes, made on a Mac.
