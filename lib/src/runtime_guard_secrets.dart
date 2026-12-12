import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import 'guard_config.dart';
import 'messages.g.dart';
import 'runtime_guard.dart';
import 'secrets_file.dart';

/// Whether [RuntimeGuardSecrets] checks that your certificate (Android)
/// or your Team ID (iOS) signed the app before the values open.
///
/// The check runs only in a release build. It uses
/// [Threat.appIntegrity] with the lists that you give to
/// [RuntimeGuardSecrets.load].
enum SecretsBinding {
  /// No check. The default.
  off,

  /// Checks and shows the result in [SecretsStatus], but the values open
  /// also when the signer is not in the lists. Use it for the first
  /// release with the binding.
  report,

  /// Checks. When the signer is not in the lists, the values do not open.
  enforce,
}

/// The result of [RuntimeGuardSecrets.load].
@immutable
class SecretsStatus {
  /// Creates a status.
  const SecretsStatus({
    required this.isOpen,
    required this.binding,
    required this.reasons,
    required this.appSigners,
  });

  /// True when [RuntimeGuardSecrets.read] gives the values.
  final bool isOpen;

  /// [CheckState.clean]: a permitted certificate or Team ID signed the
  /// app. [CheckState.detected]: an other one signed it.
  /// [CheckState.unknown]: the binding is off, the build is not a release
  /// build, or the signer could not be read. An unknown result never
  /// closes the values.
  final CheckState binding;

  /// Why: `binding_off`, `not_release`, `asset_missing`,
  /// `asset_unreadable`, or a reason of [Threat.appIntegrity], for
  /// example `signing_certificate`.
  final List<String> reasons;

  /// The certificate hashes (Android) or the Team ID (iOS) that the app
  /// has now, from [RuntimeGuard.appSigners]. Empty when the binding is
  /// off. Compare them with your lists when [binding] is
  /// [CheckState.detected].
  final List<String> appSigners;
}

/// Values from a `KEY=value` file that the package encrypts at each
/// build, so that they are not readable text in the app file.
///
/// This hides values; it does not make them secret. A person who can run
/// code on the phone can read a value after it opens. Keep a real secret
/// on your server. See the README for the setup and the limits.
///
/// ```dart
/// final secrets = await RuntimeGuardSecrets.load();
/// final mapsKey = secrets.read('MAPS_KEY');
/// ```
class RuntimeGuardSecrets {
  RuntimeGuardSecrets._(this._values, this.status);

  final Map<String, String> _values;

  /// Whether the values opened, and why.
  final SecretsStatus status;

  /// True in a release build. A test replaces it.
  @visibleForTesting
  static bool debugReleaseMode = kReleaseMode;

  /// Reads and opens the encrypted [asset]. It never throws: when the
  /// values do not open, [status] tells why and [read] gives null.
  ///
  /// With [binding], give the same lists that you give to
  /// [RuntimeGuardConfig]: [AndroidGuardConfig.signingCertificateHashes]
  /// and [IosGuardConfig.teamIds].
  static Future<RuntimeGuardSecrets> load({
    String asset = 'secrets.env',
    SecretsBinding binding = SecretsBinding.off,
    AndroidGuardConfig android = const AndroidGuardConfig(),
    IosGuardConfig ios = const IosGuardConfig(),
    AssetBundle? bundle,
    @visibleForTesting RuntimeGuard? guard,
  }) async {
    assert(
      binding == SecretsBinding.off ||
          switch (defaultTargetPlatform) {
            TargetPlatform.android => android.signingCertificateHashes.isNotEmpty,
            TargetPlatform.iOS => ios.teamIds.isNotEmpty,
            _ => true,
          },
      'runtime_guard: the secrets binding is on, but the list of signers for this platform is empty.',
    );
    final checker = guard ?? RuntimeGuard.instance;
    var state = CheckState.unknown;
    var reasons = const ['binding_off'];
    var signers = const <String>[];
    if (binding != SecretsBinding.off) {
      signers = await checker.appSigners();
      reasons = const ['not_release'];
      // A debug build has the debug key, so the binding would close your own tests.
      if (debugReleaseMode) {
        final result = await checker.checkOnce(
          Threat.appIntegrity,
          RuntimeGuardConfig(
            checks: const {Threat.appIntegrity: ThreatAction.report},
            enforce: false,
            android: android,
            ios: ios,
          ),
        );
        state = result.state;
        reasons = result.reasons;
      }
    }
    SecretsStatus statusWith(bool isOpen, [List<String> extra = const []]) => SecretsStatus(
          isOpen: isOpen,
          binding: state,
          reasons: [...reasons, ...extra],
          appSigners: signers,
        );

    if (binding == SecretsBinding.enforce && state == CheckState.detected) {
      return RuntimeGuardSecrets._(const {}, statusWith(false));
    }
    try {
      final data = await (bundle ?? rootBundle).load(asset);
      final values = openSecrets(data.buffer.asUint8List(data.offsetInBytes, data.lengthInBytes));
      return RuntimeGuardSecrets._(values, statusWith(true));
    } on FormatException {
      return RuntimeGuardSecrets._(const {}, statusWith(false, const ['asset_unreadable']));
    } catch (_) {
      // A missing asset is a FlutterError, which is not an Exception.
      return RuntimeGuardSecrets._(const {}, statusWith(false, const ['asset_missing']));
    }
  }

  /// The value of [key], or null when the values did not open.
  ///
  /// In a debug build, a key that is not in the file is an error, so that
  /// you see it at once.
  String? read(String key) {
    assert(
      !status.isOpen || _values.containsKey(key),
      'runtime_guard: $key is not in the secrets file. Add it to the file, then restart the app.',
    );
    return _values[key];
  }
}
