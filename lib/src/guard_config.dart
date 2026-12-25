import 'package:flutter/foundation.dart';

import 'messages.g.dart';
import 'reason_strength.dart';
import 'threat_result.dart';

/// What the package does when a selected check finds its threat.
enum ThreatAction {
  /// Sends the result to the app. The app decides what to do.
  report,

  /// Sends the result and covers the app with a block screen while the
  /// threat is present.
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
  final Set<Threat> unknownIsThreat;

  /// Changes the strength of reasons, by reason key: the part of a reason
  /// before the first `:`. For example, `{'url_scheme': ReasonStrength.strong}`.
  /// `doc/reasons.md` lists each key with its default strength. In a debug
  /// build, a key that no check gives prints a message.
  final Map<String, ReasonStrength> reasonStrengths;

  /// Reason keys that are removed from each detected result. A detected
  /// result that has no other reason becomes [CheckState.clean], or
  /// [CheckState.unknown] when the check could not read each source. In a
  /// debug build, a key that no check gives prints a message.
  final Set<String> ignoredReasons;

  /// Threats for which a weak reason also counts as a threat. For all
  /// other threats, a result that has only weak reasons is reported as
  /// [CheckState.detected] and is not a threat.
  final Set<Threat> strictThreats;

  /// Expected values for the Android checks.
  final AndroidGuardConfig android;

  /// Expected values for the iOS checks.
  final IosGuardConfig ios;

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
  /// the answer of the server needs, and 100 parts in a million for the error
  /// of the device timer.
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
