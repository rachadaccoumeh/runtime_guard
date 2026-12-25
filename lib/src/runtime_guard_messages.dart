import 'package:flutter/foundation.dart';

import 'messages.g.dart';
import 'threat_result.dart';

/// The texts of the default block screen, in plain words for the end
/// user. Extend this class to translate or change them.
@immutable
class RuntimeGuardMessages {
  /// Creates the default English texts.
  const RuntimeGuardMessages();

  /// The headline of the block screen.
  String get title => 'This app cannot continue';

  /// The label of the button that runs the checks again.
  String get checkAgain => 'Check again';

  /// The sentence for a check that gave no answer. It shows only for a
  /// threat of `RuntimeGuardConfig.unknownIsThreat`.
  String get couldNotCheck => 'The app could not check that this device is safe. Please try again.';

  /// The sentence for one result on the block screen. The default is
  /// [couldNotCheck] for an unknown result and [describe] for each other one.
  /// Override it to use the reasons, for example the name of an app.
  String describeResult(ThreatResult result) =>
      result.state == CheckState.unknown ? couldNotCheck : describe(result.threat);

  /// One sentence that tells the end user what is wrong and, when the
  /// user can fix it, what to do. A desktop app and a web page have other texts
  /// than a phone where the phone text does not fit.
  String describe(Threat threat) => (_isPhone ? null : _describeOnComputer(threat)) ?? _describe(threat);

  /// A browser on a phone gives the name of the phone system, so web comes first.
  static bool get _isPhone =>
      !kIsWeb &&
      (defaultTargetPlatform == TargetPlatform.android || defaultTargetPlatform == TargetPlatform.iOS);

  static String? _describeOnComputer(Threat threat) => switch (threat) {
        Threat.privilegedAccess =>
          'The app runs with administrator rights, or a protection of this computer is off. '
              'Please close the app and start it normally.',
        Threat.simulator => 'This computer is a virtual machine. The app cannot run in it.',
        Threat.appIntegrity => kIsWeb
            ? 'This page is not the original app, for example because it was translated. '
                'Please open the app from its original address.'
            : 'This copy of the app was changed. Please install the app from its publisher.',
        // On web these two checks look at the build and at the browser.
        Threat.debug when kIsWeb => 'This build of the app is not ready for use.',
        Threat.automation when kIsWeb => 'Software controls this browser. Please open the page in a normal browser.',
        // A new install on a computer does not remove the data.
        Threat.deviceBinding => 'The app data came from a different device. Please sign in again.',
        Threat.unsecureWifi => 'This Wi-Fi network is not secure. Please connect to a protected Wi-Fi network.',
        Threat.passcode => 'Your account on this computer has no password. Please set one to continue.',
        Threat.bootloader => 'The system software of this computer has less protection than normal.',
        // The list of the app names tools that are not harmful, for example for remote control.
        Threat.malware => 'A program that must not run together with this app is open. Please close it to continue.',
        Threat.timeSpoofing =>
          'The date and time of this device are not correct. Please set them to automatic in the system settings.',
        _ => null,
      };

  static String _describe(Threat threat) => switch (threat) {
        Threat.privilegedAccess =>
          'This device is rooted or jailbroken. To keep your data safe, the app cannot run on it.',
        Threat.hooks => 'A tool that changes how apps work is active on this device.',
        Threat.debug => 'A developer tool is connected to this app.',
        Threat.simulator => 'The app cannot run on an emulator or a simulator. Please use a real device.',
        Threat.appIntegrity =>
          'This copy of the app was changed. Please install the original app.',
        Threat.unofficialStore =>
          'This app did not come from a permitted source. Please install it from the source that its publisher names.',
        Threat.obfuscationIssues => 'This build of the app is not ready for use.',
        Threat.deviceBinding => 'The app data came from a different device. Please install the app again.',
        Threat.secureHardwareNotAvailable => 'This device cannot keep your data safe.',
        Threat.systemVPN => 'Please turn off your VPN to continue.',
        Threat.proxy => 'Please turn off the network proxy to continue.',
        Threat.unsecureWifi =>
          'This Wi-Fi network is not secure. Please use a different network or mobile data.',
        // iOS: the check finds a developer file that a computer added. It goes away with a restart.
        Threat.devMode when defaultTargetPlatform == TargetPlatform.iOS =>
          'A developer tool of a computer is active on this device. Please restart the device to continue.',
        Threat.devMode => 'Please turn off Developer options in Settings to continue.',
        Threat.adbEnabled => 'Please turn off USB debugging and wireless debugging in Settings to continue.',
        Threat.screenshot => 'Screenshots are not permitted in this app.',
        Threat.screenRecording => 'Please stop the screen recording or screen sharing to continue.',
        Threat.ongoingCall => 'A call is active, or another app uses the call mode of this device. Please end the call to continue.',
        Threat.timeSpoofing =>
          'The date and time of this device are not correct. Please set them to automatic in Settings.',
        Threat.locationSpoofing => 
          'This device uses a fake location, or an app for it is selected. Please turn it off to continue.',
        Threat.automation => 'An automation tool controls this device.',
        Threat.riskyAccessibilityService =>
          'An app with accessibility access may be able to see or control what you do on this device. This app cannot continue while that access is on.',
        Threat.passcode =>
          'This device has no screen lock. Please set a PIN, password or fingerprint in Settings to continue.',
        Threat.multiInstance => 'This is a copy of the app. Please open the original app to continue.',
        Threat.bootloader =>
          'The system software of this device is unlocked or changed. To keep your data safe, the app cannot run on it.',
        Threat.malware => 'An app on this device is not safe. Please remove it to continue.',
        Threat.appReinstalled => 
          'This app was installed again, or this device was restored. Please contact the support of the app to continue.',
      };
}
