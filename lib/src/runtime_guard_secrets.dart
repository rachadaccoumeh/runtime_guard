import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart' show WidgetsFlutterBinding;

import 'guard_config.dart';
import 'messages.g.dart';
import 'reason_strength.dart';
import 'reason_table.dart';
import 'runtime_guard.dart';
import 'secrets_file.dart';
import 'unsupported_host.dart';

/// How a check of [RuntimeGuardSecrets.load] acts before the values open.
///
/// The checks run only in a release build. An unknown result never
/// closes the values.
enum SecretsCheck {
  /// No check. The default.
  off,

  /// Checks and shows the result in [SecretsStatus], but the values open
  /// also when the check finds a threat. Use it for the first release
  /// with the check.
  report,

  /// Checks. When the check finds a threat, the values do not open.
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
    this.tools = CheckState.unknown,
    this.toolReasons = const ['tool_check_off'],
  });

  /// True when [RuntimeGuardSecrets.read] gives the values.
  final bool isOpen;

  /// [CheckState.clean]: a permitted certificate or Team ID signed the
  /// app, or on Linux the name of its package is permitted. [CheckState.detected]: an other one signed it, or the check
  /// found an other sign, see [reasons]. Only a strong sign closes the values.
  /// [CheckState.unknown]: the binding is off, the build is not a release
  /// build, or the signer could not be read. An unknown result never
  /// closes the values.
  final CheckState binding;

  /// Why: `binding_off`, `not_release`, `asset_missing`,
  /// `asset_unreadable`, or a reason of [Threat.appIntegrity], for
  /// example `signing_certificate`.
  final List<String> reasons;

  /// The certificate hashes (Android), the Team ID (iOS, macOS) or the signer
  /// (Windows) that the app has now, from [RuntimeGuard.appSigners]. Empty when the binding is
  /// off. Compare them with your lists when [binding] is
  /// [CheckState.detected].
  final List<String> appSigners;

  /// The result of the tool check ([Threat.hooks] and [Threat.debug]):
  /// [CheckState.detected] when one of them found a sign,
  /// [CheckState.clean] when both are clean, [CheckState.unknown] when the
  /// check is off, the build is not a release build, or a check could not
  /// run, [CheckState.notSupported] when the platform has no such check.
  /// Only a strong sign closes the values.
  final CheckState tools;

  /// Why: `tool_check_off`, `not_release`, or the reasons of
  /// [Threat.hooks] and [Threat.debug], for example `frida_thread`.
  final List<String> toolReasons;
}

/// Values from a `KEY=value` file that the package encrypts at each
/// build, so that they are not readable text in the app file.
///
/// This hides values; it does not make them secret. The key is in the same
/// file, so a person who takes the file out of the app can open it. Keep a
/// real secret on your server. See `doc/hidden-values.md` for the setup and
/// the limits.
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

  /// Reads and opens the encrypted [asset]. It does not throw when the platform
  /// side fails: when the values do not open, [status] tells why and [read]
  /// gives null.
  ///
  /// With [binding] on Android and iOS, this call opens the values only in an app
  /// that your certificate (Android) or your Team ID (iOS) signed. It does not protect
  /// the file itself. Give the same
  /// lists that you give to [RuntimeGuardConfig]:
  /// [AndroidGuardConfig.signingCertificateHashes] and
  /// [IosGuardConfig.teamIds]. The values stay closed only for a strong
  /// reason of [Threat.appIntegrity]. A weak reason alone, for example
  /// `app_file_in_data_folder`, is shown in [status] and the values open.
  ///
  /// With [toolCheck], the values open only when [Threat.hooks] and
  /// [Threat.debug] find no strong sign at this moment. A tool that
  /// attaches later is not stopped.
  ///
  /// [reasonStrengths] makes a reason of the two checks weak or strong, as
  /// in [RuntimeGuardConfig.reasonStrengths].
  ///
  /// For a desktop system, give the same [windows], [macos] and [linux] as in
  /// [RuntimeGuardConfig]. With null, or when `checks` of that configuration
  /// does not have the threat, the check is [CheckState.notSupported] and the
  /// values open. **Each reason is weak on desktop, so
  /// [SecretsCheck.enforce] closes the values there only for a key that you
  /// raise with [reasonStrengths]**, for example `win_other_signer`,
  /// `mac_signature_mismatch` or `linux_other_package`, and for [toolCheck] for
  /// example `win_debugger`, `mac_hook_tool` or `linux_tracer`.
  static Future<RuntimeGuardSecrets> load({
    String asset = 'secrets.env',
    SecretsCheck binding = SecretsCheck.off,
    SecretsCheck toolCheck = SecretsCheck.off,
    Map<String, ReasonStrength> reasonStrengths = const {},
    AndroidGuardConfig android = const AndroidGuardConfig(),
    IosGuardConfig ios = const IosGuardConfig(),
    WindowsGuardConfig? windows,
    MacosGuardConfig? macos,
    LinuxGuardConfig? linux,
    AssetBundle? bundle,
    @visibleForTesting RuntimeGuard? guard,
  }) async {
    assert(
      binding == SecretsCheck.off || !isSignerListMissing(android, ios),
      'runtime_guard: the secrets binding is on, but the list of signers for this platform is empty.',
    );
    assert(debugCheckReasonKeys(reasonStrengths.keys));
    // Before runApp there is no binding, and the asset would look absent. A
    // background isolate cannot have this binding.
    if (bundle == null && (kIsWeb || RootIsolateToken.instance != null)) {
      WidgetsFlutterBinding.ensureInitialized();
    }
    final checker = guard ?? RuntimeGuard.instance;
    var state = CheckState.unknown;
    var reasons = const ['binding_off'];
    var signers = const <String>[];
    var hasBindingThreat = false;
    if (binding != SecretsCheck.off) {
      signers = await checker.appSigners();
      reasons = const ['not_release'];
      // A debug build has the debug key, so the binding would close your own tests.
      if (debugReleaseMode) {
        final result = await checker.checkOnce(
          Threat.appIntegrity,
          RuntimeGuardConfig(
            checks: const {Threat.appIntegrity: ThreatAction.report},
            enforce: false,
            reasonStrengths: reasonStrengths,
            android: android,
            ios: ios,
            windows: windows,
            macos: macos,
            linux: linux,
          ),
        );
        state = result.state;
        reasons = result.reasons;
        hasBindingThreat = result.isThreat;
      }
    }
    var tools = CheckState.unknown;
    var toolReasons = const ['tool_check_off'];
    var hasToolThreat = false;
    if (toolCheck != SecretsCheck.off) {
      toolReasons = const ['not_release'];
      // A debug build has a debugger attached, so the check would close your own tests.
      if (debugReleaseMode) {
        final config = RuntimeGuardConfig(
          checks: const {Threat.hooks: ThreatAction.report, Threat.debug: ThreatAction.report},
          enforce: false,
          reasonStrengths: reasonStrengths,
          windows: windows,
          macos: macos,
          linux: linux,
        );
        final results = [
          for (final threat in const [Threat.hooks, Threat.debug]) await checker.checkOnce(threat, config),
        ];
        final states = results.map((r) => r.state);
        tools = states.contains(CheckState.detected)
            ? CheckState.detected
            : states.contains(CheckState.unknown)
                ? CheckState.unknown
                : states.contains(CheckState.notSupported)
                    ? CheckState.notSupported
                    : CheckState.clean;
        toolReasons = [for (final r in results) ...r.reasons];
        hasToolThreat = results.any((r) => r.state == CheckState.detected && r.isThreat);
      }
    }
    SecretsStatus statusWith(bool isOpen, [List<String> extra = const []]) => SecretsStatus(
          isOpen: isOpen,
          binding: state,
          reasons: [...reasons, ...extra],
          appSigners: signers,
          tools: tools,
          toolReasons: toolReasons,
        );

    if ((binding == SecretsCheck.enforce && hasBindingThreat) ||
        (toolCheck == SecretsCheck.enforce && hasToolThreat)) {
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
