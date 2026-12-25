/// One fact about the system or the page, for `RuntimeGuard.systemFacts()`.
///
/// A fact is information and never a threat. Another program with the rights of the user,
/// or the user, can change most of them, so do not decide about money or access with one.
/// Each one names the systems that have it: another system gives no answer for it. **A later version adds values, so do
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
  /// [inlineScriptBlocked]. Null when the page has a default policy that accepts the text
  /// of the test.
  trustedTypesRequired,

  /// Windows and Linux, `bool`: the firmware starts only signed systems. Many honest
  /// computers have false, for example with an own Linux kernel. Null on Windows when the
  /// computer has an old BIOS. Not in the answer on Linux with an old BIOS or in a sandbox.
  secureBoot,

  /// Windows, `bool`: memory integrity is on. It keeps drivers with no good signature out
  /// of Windows. An old driver of an honest user can turn it off.
  memoryIntegrity,

  /// Windows and Linux, `bool`: the computer has a TPM 2.0. macOS, `bool`: the Mac has a
  /// Secure Enclave. **True does not say that a key of your app is there.** False also for a
  /// TPM that is off in the firmware. A Linux with no driver for the chip gives false or null.
  secureHardware,

  /// Windows, `bool`: the Developer Mode is on in the settings of the computer. A policy of
  /// a company that turns it on or off is not seen.
  developerMode,

  /// Windows, `bool`: Windows says that an antivirus product is on and up to date. Null
  /// when the security service does not run or does not look at the antivirus. A Windows
  /// Server can have no such answer.
  antivirusActive,

  /// macOS, `int`: the certificates that the user or an administrator added as trusted.
  /// Windows, `int`: the root certificates that this user added, and not the ones of the
  /// whole computer, because Windows keeps them with its own. Null on Windows when the
  /// user has no such list. **A company, a school, a developer tool or an antivirus
  /// product adds one on honest computers.**
  addedRootCertificates,

  /// Windows, `bool`: the app runs over a remote desktop of Windows. macOS, `bool`: the
  /// session of this user is not on the screen of the Mac, because of a remote login or
  /// because another user has the screen. **False is no proof:** a program that shows the
  /// real screen to another person, for example for support, is not seen. The same is true
  /// for a remote desktop with the old RemoteFX vGPU, which Microsoft removed in 2021.
  remoteSession,

  /// Windows, `bool`: the user locked the computer. To act on it, use
  /// `RuntimeGuardIdleTimeout(lockWithSystem: true)`.
  screenLocked,

  /// macOS, `bool`: an app uses the main microphone now. **It does not say that there is a
  /// call.** macOS tells it for the device, so with a headset that is one device with a
  /// speaker, an app that only plays sound can also give true. It needs no permission and
  /// shows no prompt. Not in the answer on a Mac with no microphone.
  microphoneInUse,

  /// Windows and macOS, `bool`: the app is for an Intel processor and the system
  /// translates it for an Arm one. Null on an old Mac with an Intel processor.
  emulatedProcessor,

  /// Windows, macOS and Linux, `String`: the sandbox that the app runs in: `appcontainer`,
  /// `app_sandbox`, `flatpak`, `snap`, `podman` or `docker`. Empty when the package found
  /// none of them, and there are more.
  sandbox,

  /// Windows, macOS and Linux, `List<String>`: the file names of libraries in the app that
  /// are not from its folder, not from the system and not from a package of the store. A
  /// program with the rights of the user can hide a library from this list. At most 10, and never a path. An
  /// overlay of a game program, an antivirus product, an input method or a driver is
  /// normal. **The names show which programs a person has.**
  foreignLibraries,

  /// Windows and Linux, `bool`: this user can change the folder of the app, so each other
  /// program of the user can too. Null when the app runs as an administrator or as root.
  /// False for a mounted AppImage: the user can still replace the image file.
  appFolderWritable,

  /// Linux, `bool`: an update replaced the program while it runs. Ask the user to start
  /// the app again. False when the update wrote into the same file. Not in the answer for a
  /// Snap or an AppImage: they keep the old files for the running app.
  programReplaced,

  /// Linux, `String`: `wayland` or `x11`. With X11, each program of the user can see the
  /// window of the app. A desktop with Wayland can also give `x11`.
  displayServer,

  /// Linux, `List<String>`: the names of the settings that put a library into the app:
  /// `LD_PRELOAD`, `LD_AUDIT`, `LD_LIBRARY_PATH`, and `ld.so.preload` for the file with
  /// this name. Never a value. Steam, MangoHud and some AppImages use them.
  loaderVariables,

  /// Linux, `bool`: true when the disk of the app data is encrypted. **Never false:** null
  /// when the package cannot see it, for example with encryption in the disk itself or of
  /// one folder, and in a Flatpak on a Btrfs disk.
  storageEncrypted,

  /// Windows, `List<String>`: the program and `flutter_windows.dll`, when code of them in
  /// the memory is no longer the code of the file. Empty when nothing was changed. It does
  /// not see the Dart code. **It is not tested on many computers:** a security product can
  /// change this code too.
  changedAppCode,
}
