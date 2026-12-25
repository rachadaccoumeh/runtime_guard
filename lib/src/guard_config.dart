import 'package:flutter/foundation.dart';

import 'messages.g.dart';
import 'reason_strength.dart';
import 'system_checks.dart';
import 'system_checks_io.dart' if (dart.library.js_interop) 'system_checks_web.dart';
import 'threat_result.dart';

/// What the package does when a selected check finds its threat.
enum ThreatAction {
  /// Sends the result to the app. The app decides what to do.
  report,

  /// Sends the result and covers the app with a block screen while the
  /// threat is present. An `unknown` result after it does not remove the block
  /// screen, a `clean` one does.
  blockScreen,

  /// Sends the result, covers the app with the block screen, calls
  /// [RuntimeGuardConfig.beforeClose] and ends the app process.
  close,
}

/// An other app that is permitted on the device, for
/// [AndroidGuardConfig.acceptedApps].
@immutable
class AcceptedApp {
  /// Accepts the app [packageName], with [certificateHash] only when it has
  /// that certificate.
  const AcceptedApp(this.packageName, {this.certificateHash});

  /// The package name of the app.
  final String packageName;

  /// The SHA-256 hash of a certificate that signs the app, in the form of
  /// [AndroidGuardConfig.signingCertificateHashes].
  ///
  /// Null accepts the package name alone. An app from outside a store can
  /// copy a name, but not a certificate, so give the hash.
  final String? certificateHash;
}

/// Expected values for the Android checks.
@immutable
class AndroidGuardConfig {
  /// Creates the expected values for the Android checks.
  const AndroidGuardConfig({
    this.signingCertificateHashes = const [],
    this.packageNames = const [],
    this.allowedInstallers = const [],
    this.blockedPackageNames = const [],
    this.watchedPackageNames = const [],
    this.blockedSigningCertificateHashes = const [],
    this.riskyPermissionSets = const [],
    this.trustedAppSources = const [],
    this.acceptedApps = const [],
    this.trustedBootKeys = const [],
  });

  /// SHA-256 hashes of the certificates that can sign the app, as 64 hex
  /// characters (colons and spaces are permitted). With Play App Signing,
  /// use the app signing certificate of Google Play, not the upload key
  /// and not the SHA-1 value. Used by [Threat.appIntegrity].
  ///
  /// A value that is not a SHA-256 hash makes the check report
  /// [CheckState.unknown].
  final List<String> signingCertificateHashes;

  /// The package names that the app can have. Used by
  /// [Threat.appIntegrity].
  final List<String> packageNames;

  /// Installer package names that are permitted in addition to Google
  /// Play. Used by [Threat.unofficialStore].
  final List<String> allowedInstallers;

  /// Package names of other apps that must not be on the device, for
  /// example known screen-sharing or cloning tools. A name that is not in the
  /// `<queries>` block of your manifest looks like an app that is not
  /// installed. Used by [Threat.malware].
  final List<String> blockedPackageNames;

  /// Package names of other apps that the check reports but that are not a
  /// threat by default: the weak reason is `watched_app:<package>`. A name
  /// that is also in [blockedPackageNames] is blocked. Used by
  /// [Threat.malware].
  final List<String> watchedPackageNames;

  /// Package names of common apps that show or change the network traffic
  /// of this phone (PCAPdroid and its add-on, HTTP Toolkit, HttpCanary, Reqable,
  /// ProxyPin, NetCapture, NetKeeper, ProxyDroid). Developers and testers also use them, so an
  /// installed app does not prove an attack.
  ///
  /// The list is a start, not a full list. Use it in [watchedPackageNames]
  /// to report them, or in [blockedPackageNames] to block, and add each
  /// name to the `<queries>` block of your manifest, see
  /// `doc/platform-setup.md`.
  static const List<String> networkCaptureApps = [
    'com.emanuelef.remote_capture',
    'com.pcapdroid.mitm',
    'tech.httptoolkit.android.v1',
    'com.guoshi.httpcanary',
    'com.reqable.android',
    'com.network.proxy',
    'com.minhui.networkcapture',
    'com.minhui.networkcapture.pro',
    'org.proxydroid',
  ];

  /// Package names of common apps that let an other person see or control
  /// this phone (AnyDesk, TeamViewer QuickSupport and Host, RustDesk,
  /// AirDroid, Splashtop SOS, Zoho Assist, LogMeIn Rescue). A "support
  /// call" scam asks the victim to install one of them.
  ///
  /// The list is a start, not a full list. Use it in [blockedPackageNames]
  /// and add each name to the `<queries>` block of your manifest, see
  /// `doc/platform-setup.md`.
  static const List<String> remoteAccessApps = [
    'com.anydesk.anydeskandroid',
    'com.anydesk.adcontrol.ad1',
    'com.teamviewer.quicksupport.market',
    'com.teamviewer.host.market',
    'com.teamviewer.quicksupport.addon.universal',
    'com.rustdesk.rustdesk',
    'com.carriez.flutter_hbb',
    'com.sand.airdroid',
    'com.sand.airdroidbiz',
    'com.splashtop.sos',
    'com.splashtop.streamer.addon.knox',
    'com.zoho.assist.agent',
    'com.logmein.rescuemobile',
  ];

  /// SHA-256 hashes of signing certificates, in the form of
  /// [signingCertificateHashes]. An other app that one of them signs must
  /// not be on the device, whatever its package name is. The reason is
  /// `blocked_signer:<package>`. Used by [Threat.malware].
  final List<String> blockedSigningCertificateHashes;

  /// Sets of permission names. An other app that has all permissions of
  /// one set is reported with the reason
  /// `risky_permissions_granted:<package>`. An app that requests all of
  /// them and does not have all of them gets the weak reason
  /// `risky_permissions:<package>`. System apps and apps from
  /// [trustedAppSources] are not reported. Used by [Threat.malware].
  final List<List<String>> riskyPermissionSets;

  /// Installer package names, for example `com.android.vending`. Apps
  /// that came from them are exempt from [riskyPermissionSets].
  final List<String> trustedAppSources;

  /// Other apps that are permitted, for example the screen reader or the
  /// password manager of your users. Each reason about such an app is
  /// removed from [Threat.riskyAccessibilityService] and [Threat.malware],
  /// also when an other list names the app. For more than one certificate,
  /// add the app one time for each.
  ///
  /// When the certificate of an accepted app cannot be compared, that app
  /// gives [CheckState.unknown], not a threat: the reason is
  /// `bad_hash_configuration` for a value that is not a SHA-256 hash, and
  /// `accepted_app_certificate_unreadable` when the system does not show
  /// the app to your app (see the `<queries>` block in
  /// `doc/platform-setup.md`).
  final List<AcceptedApp> acceptedApps;

  /// Boot keys of other systems that you permit, for example GrapheneOS:
  /// the value `verifiedBootKey` of a hardware key attestation. It is a
  /// SHA-256 hash, as 64 hex characters (colons and spaces are permitted).
  /// The project of the system publishes its values. Used by
  /// [Threat.bootloader].
  ///
  /// A locked device whose attestation shows one of these keys gives no
  /// reason. An unlocked device is always reported. The value is read on
  /// the device, so a rooted device can change it: only a server can prove
  /// it.
  ///
  /// When the key cannot be compared, a locked device with another system
  /// gives [CheckState.unknown], not a threat: the reason is
  /// `bad_hash_configuration` for a value that is not a SHA-256 hash, and
  /// `boot_key_unreadable` when the device gives no attestation.
  final List<String> trustedBootKeys;
}

/// Expected values for the iOS checks.
@immutable
class IosGuardConfig {
  /// Creates the expected values for the iOS checks.
  const IosGuardConfig({
    this.bundleIds = const [],
    this.teamIds = const [],
    this.allowedMarketplaces = const [],
    this.accessoryLocationIsThreat = false,
    this.denyDebugger = false,
  });

  /// The bundle identifiers that the app can have. Used by
  /// [Threat.appIntegrity].
  final List<String> bundleIds;

  /// The Apple Team IDs that can sign the app, 10 characters each. Used
  /// by [Threat.appIntegrity]. A copy of the app that a different team
  /// signed again has a different Team ID.
  ///
  /// When one of the values does not have the correct form (capital
  /// letters and digits, no spaces), no Team ID is compared. With no other
  /// sign the state is then [CheckState.unknown], not a threat, with the
  /// reason `bad_team_id_configuration`.
  final List<String> teamIds;

  /// Identifiers of alternative marketplaces that are permitted in
  /// addition to the App Store and TestFlight. Used by
  /// [Threat.unofficialStore].
  final List<String> allowedMarketplaces;

  /// When true, [Threat.locationSpoofing] also reports a location that an
  /// external accessory gave to the iPhone, with the reason
  /// `accessory_location` (iOS 15+).
  ///
  /// The system sets this mark for CarPlay and for a satellite receiver
  /// that connects to the iPhone, so most such locations are honest. A
  /// tool that sends false positions as an accessory gets the same mark,
  /// and no other mark. The default is false: decide in the app what an
  /// accessory location means for your users.
  final bool accessoryLocationIsThreat;

  /// When true, the package tells iOS to refuse a debugger for this run
  /// of the app (`ptrace` with `PT_DENY_ATTACH`). This is a protection,
  /// not a check: [Threat.debug] stays as it is.
  ///
  /// The package makes the call at the first scan, and only in a release
  /// build, on a real device, while no debugger is attached. A debugger
  /// that is attached before the first scan is not blocked, only reported
  /// by [Threat.debug].
  ///
  /// `ptrace` is not a public iOS API, so App Store review can ask about
  /// it. The default is false.
  final bool denyDebugger;
}

/// Checks and expected values for Windows.
///
/// It has [Threat.appIntegrity] (the signer of the app), [Threat.unofficialStore],
/// [Threat.debug], [Threat.hooks], [Threat.privilegedAccess] (the app itself runs with
/// administrator rights), [Threat.simulator] (the hardware has the name of a virtual
/// machine), [Threat.bootloader] (test signatures), [Threat.malware] (your
/// [watchedPrograms]), [Threat.systemVPN], [Threat.proxy] and [Threat.deviceBinding]. Each other
/// threat in [checks] gives [CheckState.notSupported].
///
/// **Honest users have a virtual machine, a VPN, a proxy or administrator rights.** Report
/// them, and never block for one of them alone.
///
/// [Threat.deviceBinding] finds app data from another computer. **Its first scan stores a small
/// file in the app data**, the same one as [RuntimeGuard.deviceId]. Who deletes this file gets a
/// clean answer. So does an app with no MSIX package whose program is in another folder on the new
/// computer. An honest user who moves to a new computer gets the sign: ask for a new
/// sign-in, then call [RuntimeGuard.resetDeviceBinding].
///
/// [Threat.debug] asks Windows if a debugger is attached now. A debugger can change this
/// answer. [Threat.hooks] looks for the file names of Frida, and for a library in the memory
/// of the app that Windows did not load. A security program or a copy protection can be the
/// honest cause of the second sign. Clean means only that no known sign was found.
///
/// A person who changes the app can also remove the checks. An MSIX package or a folder
/// that the user cannot write protects the files more, see `doc/platform-setup.md`.
///
/// Each reason of a system check starts with `win_` and is weak: it is reported,
/// and nothing blocks. [RuntimeGuardConfig.strictThreats] and
/// [RuntimeGuardConfig.unknownIsThreat] do not change that. To block, raise one
/// key with [RuntimeGuardConfig.reasonStrengths].
@immutable
class WindowsGuardConfig {
  /// Creates the configuration for Windows. It selects no check.
  const WindowsGuardConfig({
    this.checks = const {},
    this.closeApp = false,
    this.allowedSources = const {},
    this.signers = const [],
    this.watchedPrograms = const [],
  });

  /// The checks that run on this system. A check runs only when its threat is
  /// here **and** in [RuntimeGuardConfig.checks]: a check that you select for
  /// phones never starts here by itself. [Threat.timeSpoofing] and
  /// [Threat.obfuscationIssues] need no entry here.
  final Set<Threat> checks;

  /// When true, [ThreatAction.close] ends the app. When false, the block screen
  /// covers the app and the app stays open. **Data that is not saved is lost.**
  ///
  /// The package asks each window to close, as its close button does. An app that
  /// refuses this, for example to ask about a file, ends 3 seconds later.
  final bool closeApp;

  /// The sources that are permitted. Used by [Threat.unofficialStore]. Windows has
  /// [InstallSourceKind.microsoftStore], [InstallSourceKind.packageFile],
  /// [InstallSourceKind.enterprise] and [InstallSourceKind.development]. Empty means no
  /// check, and [InstallSourceKind.unknown] has no effect here.
  ///
  /// **An app that is not an MSIX package is then always detected**, so leave it empty
  /// in a build that you give as a ZIP file or with a setup program.
  final Set<InstallSourceKind> allowedSources;

  /// Who can sign the app: the owner of the certificate as `CN=<name>; O=<organization>`,
  /// or the package family name of an MSIX app. Used by [Threat.appIntegrity]. Empty
  /// means no check.
  ///
  /// The value is in [RuntimeGuard.appSigners] of a signed build, on a computer that
  /// trusts the certificate. When the company gets a new name, give the old and the new
  /// one. Another certificate with the same name is also permitted.
  ///
  /// For an app that is not an MSIX package, only the `.exe` is checked. **The signature
  /// does not cover the Dart code (`app.so`), the libraries and the assets**, and a clean
  /// result tells it with `win_only_exe_checked`. For an MSIX package, only the family
  /// name is compared. A changed copy that somebody starts in the developer mode of
  /// Windows can keep it: [allowedSources] finds that one. A changed package that
  /// somebody signs again with a certificate of the same subject also keeps it, on a
  /// computer that trusts this certificate. [allowedSources] finds it only when
  /// [InstallSourceKind.packageFile] is not permitted.
  final List<String> signers;

  /// File names of programs that the app wants to know about, for example remote
  /// control tools (`example.exe`, with no path). Used by [Threat.malware]. Empty means no
  /// check. The package has no list of its own and never names a program that is not in
  /// this list.
  ///
  /// It finds only a program that runs at the moment of the scan, and not one that the
  /// user renamed. A service counts too, and a program of another person who uses the
  /// computer at the same time does not. In an AppContainer, as some MSIX apps have it, Windows does not show the
  /// other programs and the answer is [CheckState.notSupported].
  ///
  /// A list of program names inside an app can raise the score of an antivirus
  /// product. Give a short list, or none.
  final List<String> watchedPrograms;

  /// Makes the checks of this system. Null on each other system.
  @internal
  SystemChecks? systemChecks() => windowsChecks(this);
}

/// Checks and expected values for macOS.
///
/// It has [Threat.appIntegrity] (the signer of the app, and its files with
/// [checkFiles]), [Threat.unofficialStore], [Threat.debug], [Threat.hooks],
/// [Threat.privilegedAccess] (the app itself runs as root, or macOS started with less
/// protection), [Threat.simulator], [Threat.passcode] (the account has no password),
/// [Threat.malware] (your [watchedPrograms]), [Threat.systemVPN], [Threat.proxy],
/// [Threat.unsecureWifi] and [Threat.deviceBinding]. Each other threat in [checks] gives [CheckState.notSupported].
///
/// **Honest users have a virtual machine, a VPN or a proxy.** Report them, and never block
/// for one of them alone.
///
/// [Threat.deviceBinding] finds app data from another computer. **Its first scan stores a small
/// file in the app data**, the same one as [RuntimeGuard.deviceId]. Who deletes this file gets a
/// clean answer, and an honest user who moves to a new computer gets the sign: ask for a new
/// sign-in, then call [RuntimeGuard.resetDeviceBinding].
///
/// [Threat.debug] also finds a debugger that was attached before the scan, since the start
/// of the app. [Threat.hooks] looks for libraries from outside the app, for the file names
/// of Frida and for code that belongs to no file. An audio plug-in or an input method can
/// also be such a library: see [allowedLibraries]. Clean means only that nothing of this
/// was found.
///
/// A person who changes the app can also remove the checks. The Hardened Runtime and
/// the notarization of Apple protect more, see `doc/platform-setup.md`.
///
/// Each reason of a system check starts with `mac_` and is weak: it is reported,
/// and nothing blocks. [RuntimeGuardConfig.strictThreats] and
/// [RuntimeGuardConfig.unknownIsThreat] do not change that. To block, raise one
/// key with [RuntimeGuardConfig.reasonStrengths].
@immutable
class MacosGuardConfig {
  /// Creates the configuration for macOS. It selects no check.
  const MacosGuardConfig({
    this.checks = const {},
    this.closeApp = false,
    this.allowedSources = const {},
    this.teamIds = const [],
    this.bundleIds = const [],
    this.watchedPrograms = const [],
    this.allowedLibraries = const [],
    this.checkFiles = false,
  });

  /// The checks that run on this system. A check runs only when its threat is
  /// here **and** in [RuntimeGuardConfig.checks]: a check that you select for
  /// phones never starts here by itself. [Threat.timeSpoofing] and
  /// [Threat.obfuscationIssues] need no entry here.
  final Set<Threat> checks;

  /// When true, [ThreatAction.close] ends the app. When false, the block screen
  /// covers the app and the app stays open. **Data that is not saved is lost.**
  ///
  /// Flutter ends the app and does not ask it. When the app still runs after 2
  /// seconds, its process ends.
  final bool closeApp;

  /// The sources that are permitted. Used by [Threat.unofficialStore]. macOS has
  /// [InstallSourceKind.appStore], [InstallSourceKind.testFlight],
  /// [InstallSourceKind.developerId], [InstallSourceKind.development] and
  /// [InstallSourceKind.localBuild]. Empty means no check, and
  /// [InstallSourceKind.unknown] has no effect here.
  final Set<InstallSourceKind> allowedSources;

  /// The Apple Team IDs that can sign the app, 10 characters each. Used by
  /// [Threat.appIntegrity]. Empty means no check of the signer, also when
  /// [bundleIds] has values: each person can use your identifier.
  ///
  /// The values are in [RuntimeGuard.appSigners] of a signed build. A copy from the App
  /// Store or TestFlight was not tested.
  final List<String> teamIds;

  /// The bundle identifiers that the app can have. Used by
  /// [Threat.appIntegrity]. Empty permits each app of [teamIds].
  final List<String> bundleIds;

  /// Bundle identifiers of programs that the app wants to know about, for
  /// example remote control tools (`com.example.tool`). Used by [Threat.malware]. Empty
  /// means no check. The package has no list of its own and never names a program that is
  /// not in this list.
  ///
  /// It finds only an app that runs at the moment of the scan. A program with no window,
  /// for example a service, can be missing, and so is one with another identifier.
  ///
  /// A list of program names inside an app can raise the score of an antivirus
  /// product. Give a short list, or none.
  final List<String> watchedPrograms;

  /// File names of libraries from outside the app that are permitted, for example
  /// `Driver.dylib`, with no path. Used by [Threat.hooks]. A library of macOS needs no
  /// entry, and a file name of Frida is reported also when it is here.
  ///
  /// The value is the part after `mac_library_outside_app:` in your reports. A tool with a
  /// name of this list passes.
  final List<String> allowedLibraries;

  /// When true, [Threat.appIntegrity] also compares the Dart code and the assets of
  /// the app (`App.framework`) with their signature. The signer must be the team of the
  /// app itself, so an app with no Apple team has no such check.
  ///
  /// One difference is only [CheckState.unknown], because an update can run. **A scan
  /// one minute later or more decides**, so also use
  /// [RuntimeGuardConfig.rescanInterval] or `scan()`. The check reads the files until it
  /// has an answer, and then never again before the app ends.
  ///
  /// It finds damaged and changed files, and does not see the plugins, the Flutter
  /// engine, a file that somebody only added, or older files of your own team. A copy
  /// from the App Store or TestFlight stays [CheckState.unknown]: leave it false in a
  /// build for the store.
  final bool checkFiles;

  /// Makes the checks of this system. Null on each other system.
  @internal
  SystemChecks? systemChecks() => macosChecks(this);
}

/// Checks and expected values for Linux.
///
/// It has [Threat.appIntegrity] (the name of the Flatpak or of the Snap),
/// [Threat.unofficialStore], [Threat.debug], [Threat.hooks], [Threat.privilegedAccess] (the
/// app itself runs as root), [Threat.simulator], [Threat.systemVPN], [Threat.proxy] (only
/// in the environment of the app) and [Threat.deviceBinding]. Each other threat in [checks]
/// gives [CheckState.notSupported].
///
/// **Honest users have a virtual machine, a VPN or a proxy.** Report them, and never block
/// for one of them alone.
///
/// [Threat.deviceBinding] finds app data from another computer. **Its first scan stores a small
/// file in the app data**, the same one as [RuntimeGuard.deviceId]. Who deletes this file gets a
/// clean answer, and an honest user who moves to a new computer gets the sign: ask for a new
/// sign-in, then call [RuntimeGuard.resetDeviceBinding].
///
/// [Threat.debug] finds a process that traces the app now, for example a debugger. A
/// Flatpak or a container hides it, and the answer there is [CheckState.notSupported].
/// [Threat.hooks] looks for the names of Frida in the libraries and the threads of the app:
/// clean means only that no known name was found.
///
/// **Linux has no proof of who made the running app**: the user can change the values
/// that these checks read. They find a wrong package, and not an attacker.
///
/// Each reason of a system check starts with `linux_` and is weak: it is reported,
/// and nothing blocks. [RuntimeGuardConfig.strictThreats] and
/// [RuntimeGuardConfig.unknownIsThreat] do not change that. To block, raise one
/// key with [RuntimeGuardConfig.reasonStrengths].
@immutable
class LinuxGuardConfig {
  /// Creates the configuration for Linux. It selects no check.
  const LinuxGuardConfig({
    this.checks = const {},
    this.closeApp = false,
    this.allowedSources = const {},
    this.packageNames = const [],
  });

  /// The checks that run on this system. A check runs only when its threat is
  /// here **and** in [RuntimeGuardConfig.checks]: a check that you select for
  /// phones never starts here by itself. [Threat.timeSpoofing] and
  /// [Threat.obfuscationIssues] need no entry here.
  final Set<Threat> checks;

  /// When true, [ThreatAction.close] ends the app. When false, the block screen
  /// covers the app and the app stays open. **Data that is not saved is lost.**
  ///
  /// Flutter ends the app and does not ask it. When the app still runs after 2
  /// seconds, its process ends.
  final bool closeApp;

  /// The sources that are permitted. Used by [Threat.unofficialStore]. Linux has
  /// [InstallSourceKind.flatpak], [InstallSourceKind.snap],
  /// [InstallSourceKind.appImage], [InstallSourceKind.systemPackage] and
  /// [InstallSourceKind.development] for a Snap from a local file. Empty means no check,
  /// and [InstallSourceKind.unknown] has no effect here: an app in another folder is
  /// always [CheckState.unknown].
  final Set<InstallSourceKind> allowedSources;

  /// The Flatpak identifier or the Snap name that the app can have. Used by
  /// [Threat.appIntegrity]. **A copy that keeps the name is not found.** Empty means no
  /// check, and an app in another format has none.
  final List<String> packageNames;

  /// Makes the checks of this system. Null on each other system.
  @internal
  SystemChecks? systemChecks() => linuxChecks(this);
}

/// Checks and expected values for a browser page.
///
/// It has [Threat.appIntegrity] (the address and the frame of the page),
/// [Threat.automation], [Threat.debug] and [Threat.obfuscationIssues] (mistakes of the
/// release). Each other threat in [checks] gives [CheckState.notSupported].
///
/// Each reason of a system check starts with `web_` and is weak: it is reported,
/// and nothing blocks. [RuntimeGuardConfig.strictThreats] and
/// [RuntimeGuardConfig.unknownIsThreat] do not change that. To block, raise one
/// key with [RuntimeGuardConfig.reasonStrengths].
///
/// The visitor owns the page and can change each check. One case is different: a
/// foreign site that shows the app in a frame cannot change its code. See
/// `doc/web.md`.
@immutable
class WebGuardConfig {
  /// Creates the configuration for a browser page. It selects no check.
  const WebGuardConfig({
    this.checks = const {},
    this.allowedOrigins = const [],
    this.allowedFrameOrigins,
    this.closeAddress,
  });

  /// The checks that run on this system. A check runs only when its threat is
  /// here **and** in [RuntimeGuardConfig.checks]: a check that you select for
  /// phones never starts here by itself. [Threat.timeSpoofing] needs no entry
  /// here.
  final Set<Threat> checks;

  /// The addresses that the app can have, for example
  /// `https://app.example.com`, with no path. Used by [Threat.appIntegrity], which
  /// compares the scheme, the host and the port. Empty means no check of the address.
  ///
  /// Name each host: with and without `www`, the test hosts, and `http://localhost:5000`
  /// for your own computer. It finds a simple copy of your site. A prepared attacker
  /// can remove it from the copy.
  final List<String> allowedOrigins;

  /// The addresses of other sites that can show the app in a frame. An empty
  /// list permits only the site of the app. Null means no check of the frame.
  /// Used by [Threat.appIntegrity]. The header `frame-ancestors` of your server is
  /// stronger, because the browser then does not show the app at all.
  final List<String>? allowedFrameOrigins;

  /// The full `https` address that the page opens for [ThreatAction.close]. Null
  /// means that the block screen covers the app and the page stays open.
  ///
  /// **It must be outside the app**, or the app would start again without end: on
  /// another host, or outside the folder of `<base href>`. The page does not open an
  /// address on the same host that is in this folder, or one with no `https`. An
  /// app in the root folder of its host needs another host.
  final String? closeAddress;

  /// Makes the checks of this system. Null on each other system.
  @internal
  SystemChecks? systemChecks() => webChecks(this);
}

/// Selects the checks and their actions.
@immutable
class RuntimeGuardConfig {
  /// Creates a configuration.
  ///
  /// A threat that is not a key of [checks] is not checked.
  const RuntimeGuardConfig({
    required this.checks,
    required this.enforce,
    this.unknownIsThreat = const {},
    this.reasonStrengths = const {},
    this.ignoredReasons = const {},
    this.strictThreats = const {},
    this.android = const AndroidGuardConfig(),
    this.ios = const IosGuardConfig(),
    this.windows,
    this.macos,
    this.linux,
    this.web,
    this.rescanOnResume = true,
    this.rescanInterval,
    this.scanTimeout = const Duration(seconds: 15),
    this.timeTolerance = const Duration(minutes: 5),
    this.beforeClose,
  });

  /// The selected checks, each with its action.
  final Map<Threat, ThreatAction> checks;

  /// When false, each action behaves as [ThreatAction.report]: the checks
  /// run and report, but nothing blocks or closes the app. Set it to
  /// false for the first release and for development builds, for example
  /// `enforce: kReleaseMode` after your reports are clean.
  final bool enforce;

  /// Threats for which a [CheckState.unknown] result counts as a threat.
  /// For all other threats an unknown result is reported but never
  /// blocks.
  ///
  /// On desktop and web only [Threat.timeSpoofing] counts here. A slow computer
  /// or a read that the system refuses must not block an honest user.
  final Set<Threat> unknownIsThreat;

  /// Changes the strength of reasons, by reason key: the part of a reason
  /// before the first `:`. For example, `{'url_scheme': ReasonStrength.strong}`.
  /// `doc/reasons.md` lists each key with its default strength. In a debug
  /// build, a key that no check gives prints a message.
  final Map<String, ReasonStrength> reasonStrengths;

  /// Reason keys that are removed from each detected result. A detected
  /// result that has no other reason gets the state that the check has with no
  /// such reason: often [CheckState.clean], [CheckState.unknown] when a part of
  /// it could not be read, and [CheckState.notSupported] for a check that is
  /// never clean. In a debug build, a key that no check gives prints a message.
  final Set<String> ignoredReasons;

  /// Threats for which a weak reason also counts as a threat. For all
  /// other threats, a result that has only weak reasons is reported as
  /// [CheckState.detected] and is not a threat.
  ///
  /// It does not count for a result whose reasons all come from a system check
  /// for desktop or web (their keys start with `win_`, `mac_`, `linux_` or
  /// `web_`). Raise one of these keys with [reasonStrengths].
  final Set<Threat> strictThreats;

  /// Expected values for the Android checks.
  final AndroidGuardConfig android;

  /// Expected values for the iOS checks.
  final IosGuardConfig ios;

  /// The checks for Windows. Null means that no system check runs there, also
  /// not one that is in [checks].
  final WindowsGuardConfig? windows;

  /// The checks for macOS. Null means as for [windows].
  final MacosGuardConfig? macos;

  /// The checks for Linux. Null means as for [windows].
  final LinuxGuardConfig? linux;

  /// The checks for a browser page. Null means as for [windows].
  final WebGuardConfig? web;

  /// Runs the checks again each time the app returns to the foreground. When
  /// the app only lost the focus, for example during a permission question or
  /// a fingerprint prompt, they run when the app is blocked or when the last
  /// scan started 30 seconds ago or earlier.
  final bool rescanOnResume;

  /// Runs the checks again on this interval while the app is in the
  /// foreground. Null means no timer.
  final Duration? rescanInterval;

  /// The longest time that one check of a scan can take. The checks run
  /// at the same time, so this is also the longest time of a scan. A
  /// check that is not ready after it reports [CheckState.unknown]; the
  /// other checks keep their results.
  final Duration scanTimeout;

  /// The largest permitted difference between the device clock and the
  /// trusted time: one second or more, in full seconds. A smaller value is
  /// an error in a debug build and counts as one second in a release build.
  /// Used by [Threat.timeSpoofing]. The check adds one minute for the time that
  /// the answer of the server needs (after [RuntimeGuard.updateTrustedTime] on
  /// desktop and web only half of the request time and 2 seconds), and 100
  /// parts in a million for the error of the device timer.
  final Duration timeTolerance;

  /// Called once before [ThreatAction.close] ends the app, with the result
  /// that caused it. Use it to keep a record of the result, for example in
  /// local storage, and to send it to your server.
  ///
  /// The app closes when the returned future completes, fails, or after 3
  /// seconds, whichever is first. The block screen covers the app while
  /// it waits. Store the result first: a slow network can use all 3
  /// seconds.
  ///
  /// [RuntimeGuard.stop] or a new [RuntimeGuard.start] while this runs
  /// cancels the close. So do not call them in here, for example through the
  /// sign-out of your app.
  ///
  /// When the app cannot end, it stays covered and the next scans do not
  /// call this again for the same threat. It runs again when that threat
  /// went away and came back, after [RuntimeGuard.dismiss], and after a new
  /// start.
  ///
  /// When another threat with the close action comes while this runs and the
  /// app cannot end, this runs for that threat too, after the first call or
  /// its 3 seconds.
  final Future<void> Function(ThreatResult result)? beforeClose;
}
