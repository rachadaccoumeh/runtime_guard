import 'package:pigeon/pigeon.dart';

// The interface between Dart and the host platforms.
// After a change, run:
//   dart run pigeon --input pigeon/messages.dart

/// A condition of the device, the app or the session that a check can find.
enum Threat {
  /// Root (Android) or jailbreak (iOS). Desktop: the app itself runs with
  /// administrator rights or as root, on macOS also a start with less protection.
  privilegedAccess,

  /// A hooking framework, for example Frida. A clean result means only that no
  /// known sign was found: a tool with another name passes.
  hooks,

  /// A debugger is attached, or the app is debuggable. On desktop only the first
  /// one, and a clean result means only that no debugger is seen now.
  debug,

  /// The app runs on an emulator or a simulator. Desktop: in a virtual machine,
  /// as many honest users do.
  simulator,

  /// The signing certificate or the app identifier is not the expected one.
  appIntegrity,

  /// The app was not installed from an allowed store.
  unofficialStore,

  /// The build is not obfuscated.
  obfuscationIssues,

  /// The app data was moved to a different device.
  deviceBinding,

  /// The device has no hardware-backed key storage.
  secureHardwareNotAvailable,

  /// A system VPN is active. Desktop: only when the traffic to the internet goes
  /// through it.
  systemVPN,

  /// A system HTTP proxy is set. Linux: only in the environment of the app.
  proxy,

  /// The current Wi-Fi network has no encryption or uses WEP. Not on Windows and
  /// Linux.
  unsecureWifi,

  /// Developer options are on.
  devMode,

  /// USB or wireless debugging is on.
  adbEnabled,

  /// The user took a screenshot.
  screenshot,

  /// The screen is recorded or mirrored.
  screenRecording,

  /// A phone or VoIP call is active.
  ongoingCall,

  /// The device clock is not the trusted time.
  timeSpoofing,

  /// The last known location is a mock location.
  locationSpoofing,

  /// A UI automation tool controls the device.
  automation,

  /// An accessibility service that is not an assistive tool can read or
  /// control the screen.
  riskyAccessibilityService,

  /// The bootloader is unlocked. Only a server can verify this. Windows: the start
  /// options permit test signatures or a kernel debugger.
  bootloader,

  /// The device has no screen lock. macOS: the account has no password.
  passcode,

  /// The device identifier changed.
  appReinstalled,

  /// The app runs in a clone or a second instance.
  multiInstance,

  /// A known harmful app is installed. Windows and macOS: a program of the own list
  /// `watchedPrograms` runs, which can be an honest one.
  malware,
}

/// The result state of one check.
enum CheckState {
  /// The check ran and found nothing.
  clean,

  /// The check found the threat.
  detected,

  /// The check could not get an answer. This is not a "clean" result.
  unknown,

  /// The platform, the system version or this package version has no
  /// such check.
  notSupported,
}

class CheckResultMessage {
  CheckResultMessage({
    required this.threat,
    required this.state,
    required this.reasons,
  });

  Threat threat;
  CheckState state;

  /// Short machine-readable codes that explain the state.
  List<String> reasons;
}

/// How the app came to the device.
enum InstallSourceKind {
  /// iOS, macOS: the App Store.
  appStore,

  /// iOS, macOS: TestFlight. App Review can give the same answer.
  testFlight,

  /// iOS: an alternative app marketplace.
  marketplace,

  /// iOS: the web site of the developer.
  web,

  /// Android: Google Play.
  googlePlay,

  /// Android: a store app that is not Google Play.
  otherStore,

  /// Android: the user opened a package file. Windows: an MSIX file that is
  /// not from the store.
  packageFile,

  /// Android: an app that is not a known store installed the app.
  otherInstaller,

  /// A developer tool installed the app: `adb`, Xcode, or the app runs
  /// on a simulator. Android: also when the app that installed it was
  /// removed later. macOS: a build with a certificate for development.
  /// Windows: an MSIX package with no signature. Linux: a Snap from a
  /// local file.
  development,

  /// iOS: a build for a list of registered devices.
  adHoc,

  /// iOS: an in-house build of an enterprise account. Windows: an MSIX
  /// package that a company installed.
  enterprise,

  /// The platform gives no answer. Desktop: also an app that no store and no
  /// package system installed.
  unknown,

  /// Windows: the Microsoft Store.
  microsoftStore,

  /// Linux: a Flatpak.
  flatpak,

  /// Linux: a Snap.
  snap,

  /// Linux: an AppImage file.
  appImage,

  /// Linux: a package of the system, for example a deb or rpm file.
  systemPackage,

  /// macOS: from outside the App Store, signed with a Developer ID of Apple.
  developerId,

  /// macOS: a build with no certificate of Apple, as `flutter build` makes it.
  localBuild,
}

class InstallSourceMessage {
  InstallSourceMessage({
    required this.kind,
    required this.signals,
    this.installer,
  });

  InstallSourceKind kind;

  /// Android: the package name of the installer. iOS: the identifier of
  /// the marketplace.
  String? installer;

  /// Short machine-readable codes that explain the kind.
  List<String> signals;
}

/// Where the device identifier comes from.
enum DeviceIdKind {
  /// Android: the identifier that the system gives to this app.
  androidId,

  /// iOS: an identifier that the package keeps in the Keychain of this
  /// device.
  keychain,

  /// No identifier. The signals give the reason.
  unknown,

  /// Desktop: a random identifier that the package keeps in a file of the
  /// user.
  localFile,
}

class DeviceIdMessage {
  DeviceIdMessage({
    required this.kind,
    required this.signals,
    this.value,
  });

  DeviceIdKind kind;

  /// The identifier. Null when the kind is unknown.
  String? value;

  /// Short machine-readable codes that explain the answer.
  List<String> signals;
}

/// What the system shows the end user for one installed app.
class InstalledAppMessage {
  InstalledAppMessage({required this.packageName, required this.label, this.icon});

  String packageName;

  /// The name of the app below its icon.
  String label;

  /// The icon as a PNG image.
  Uint8List? icon;
}

/// An other app that the configuration accepts.
class AcceptedAppMessage {
  AcceptedAppMessage({required this.packageName, this.certificateHash});

  String packageName;

  /// The SHA-256 hash of a certificate that signs the app. Null accepts
  /// the package name alone.
  String? certificateHash;
}

class NativeConfigMessage {
  NativeConfigMessage({
    required this.androidSigningCertificateHashes,
    required this.androidPackageNames,
    required this.androidAllowedInstallers,
    required this.androidBlockedPackageNames,
    required this.androidWatchedPackageNames,
    required this.androidBlockedSigningCertificateHashes,
    required this.androidRiskyPermissionSets,
    required this.androidTrustedAppSources,
    required this.androidAcceptedApps,
    required this.androidTrustedBootKeys,
    required this.iosBundleIds,
    required this.iosTeamIds,
    required this.iosAllowedMarketplaces,
    required this.iosAccessoryLocationIsThreat,
    required this.iosDenyDebugger,
    required this.timeToleranceSeconds,
  });

  List<String> androidSigningCertificateHashes;
  List<String> androidPackageNames;
  List<String> androidAllowedInstallers;
  List<String> androidBlockedPackageNames;
  List<String> androidWatchedPackageNames;
  List<String> androidBlockedSigningCertificateHashes;
  List<List<String>> androidRiskyPermissionSets;
  List<String> androidTrustedAppSources;
  List<AcceptedAppMessage> androidAcceptedApps;
  List<String> androidTrustedBootKeys;
  List<String> iosBundleIds;
  List<String> iosTeamIds;
  List<String> iosAllowedMarketplaces;
  bool iosAccessoryLocationIsThreat;
  bool iosDenyDebugger;
  int timeToleranceSeconds;
}

@ConfigurePigeon(
  PigeonOptions(
    dartPackageName: 'runtime_guard',
    dartOut: 'lib/src/messages.g.dart',
    kotlinOut:
        'android/src/main/kotlin/dev/runtimeguard/runtime_guard/Messages.g.kt',
    kotlinOptions: KotlinOptions(package: 'dev.runtimeguard.runtime_guard'),
    swiftOut: ['ios/runtime_guard/Sources/runtime_guard/Messages.g.swift'],
  ),
)
@HostApi()
abstract class RuntimeGuardHostApi {
  /// Runs the given checks one time and returns one result for each.
  @async
  List<CheckResultMessage> runChecks(
    List<Threat> threats,
    NativeConfigMessage config,
  );

  /// Starts the live listeners for the given threats.
  void startMonitoring(List<Threat> threats);

  /// Stops all live listeners.
  void stopMonitoring();

  /// Stores a trusted time anchor for the time check.
  void setTrustedTime(int serverEpochMilliseconds);

  /// Returns true when the protection is applied.
  bool setScreenCaptureBlocked(bool blocked);

  /// Returns true when the protection is applied.
  bool setOverlayWindowsBlocked(bool blocked);

  /// Returns true when the protection is applied.
  bool setScreenControlBlocked(bool blocked);

  /// iOS: covers the app while it is not active, so that the app switcher
  /// picture shows the cover. Returns true when the protection is applied.
  bool setAppSwitcherCovered(bool covered);

  /// Copies [text] with the protection of the system. Android has no expiry.
  /// Returns true when the text is copied with the protection.
  bool copySensitive(String text, int expiryMilliseconds);

  /// Removes the device binding and device identifier records. The next
  /// check records this device.
  @async
  void resetDeviceBinding();

  /// Ends the app process.
  void closeApp();

  /// Reads how the app came to the device.
  @async
  InstallSourceMessage installSource();

  /// Gives one identifier for this app on this device. iOS stores
  /// [existingId] when the package has no identifier yet.
  @async
  DeviceIdMessage deviceId(String? existingId);

  /// Android: the name and the icon of an installed app. Null when the
  /// app is not installed or the system does not show it to this app.
  @async
  InstalledAppMessage? installedApp(String packageName);

  /// Android: the SHA-256 hashes of the certificates of this installed
  /// app. iOS: its App ID prefix (the Team ID). Empty when the system
  /// gives none.
  @async
  List<String> appSigners();
}

@FlutterApi()
abstract class RuntimeGuardFlutterApi {
  /// A live listener found a change.
  void onResult(CheckResultMessage result);
}
