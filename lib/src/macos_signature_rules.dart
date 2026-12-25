import 'macos_signature.dart';
import 'messages.g.dart';
import 'system_checks.dart';

/// The decisions about the signature of a macOS app. Each function gets the values that
/// `macos_signature.dart` read, so a test has all cases on each computer.

SystemAnswer _unknown(String reason) => (state: CheckState.unknown, reasons: [reason]);

SystemAnswer _detected(List<String> reasons) => (state: CheckState.detected, reasons: reasons);

const String _apple = 'anchor apple generic';

// The marks of the certificates are from Apple:
// https://developer.apple.com/documentation/devicemanagement/allowing-and-denying-apps-and-binaries
const String _appStore = 'certificate leaf[field.1.2.840.113635.100.6.1.9]';
const String _testFlight = 'certificate leaf[field.1.2.840.113635.100.6.1.25.1]';
const String _developerId = 'certificate 1[field.1.2.840.113635.100.6.2.6]'
    ' and certificate leaf[field.1.2.840.113635.100.6.1.13]';

/// The questions of `installSource()`.
const Map<MacRequirement, String> macSourceRequirements = {
  MacRequirement.appStore: '$_apple and $_appStore',
  MacRequirement.testFlight: '$_apple and $_testFlight',
  MacRequirement.developerId: '$_apple and $_developerId',
  MacRequirement.development: '$_apple and certificate leaf[field.1.2.840.113635.100.6.1.12]',
  MacRequirement.notarized: 'notarized',
};

/// The question of `appSigners()`.
const Map<MacRequirement, String> macTeamRequirements = {MacRequirement.apple: _apple};

/// The questions of [checkMacSigner]. Null for a wrong value: it would go into the text
/// of a requirement, where a quote mark can change the question.
Map<MacRequirement, String>? macSignerRequirements(List<String> teamIds, List<String> bundleIds) {
  if (!teamIds.every(_isTeam) || !bundleIds.every(RegExp(r'^[A-Za-z0-9.-]+$').hasMatch)) return null;
  final teams = _anyOf('certificate leaf[subject.OU] =', teamIds);
  final app = bundleIds.isEmpty ? _apple : '$_apple and ${_anyOf('identifier', bundleIds)}';
  return {
    // Apple signs a copy from the store, so its certificate has no team.
    MacRequirement.permitted: '$app and ($_appStore or $_testFlight or ($_developerId and $teams))',
    MacRequirement.permittedDevelopment: '$app and $teams',
    MacRequirement.developerId: '$_apple and $_developerId',
  };
}

/// The signer that [checkMacFiles] expects: Apple gave the certificate to this team.
String macTeamRequirement(String team) => '$_apple and ${_anyOf('certificate leaf[subject.OU] =', [team])}';

bool _isTeam(String team) => RegExp(r'^[A-Z0-9]{10}$').hasMatch(team);

String _anyOf(String question, List<String> values) => '(${[for (final value in values) '$question "$value"'].join(' or ')})';

/// Compares the signer of the app with the permitted [teamIds]. The answers belong to the
/// questions of [macSignerRequirements].
SystemAnswer checkMacSigner(MacSignature signature, List<String> teamIds) {
  final validity = signature.validity;
  if (validity == null) return _unknown('mac_code_not_found');
  if (validity != 0) return _statusAnswer(validity);
  final permitted = signature.answers[MacRequirement.permitted]!;
  if (permitted == _notMet) {
    final development = signature.answers[MacRequirement.permittedDevelopment]!;
    return development == 0 ? _detected(const ['mac_development_build']) : _statusAnswer(development);
  }
  if (permitted != 0) return _statusAnswer(permitted);
  final info = signature.info;
  if (info == null) return _unknown('mac_signing_info_unreadable');
  final isDeveloperId = signature.answers[MacRequirement.developerId] == 0;
  if (!isDeveloperId) {
    // The certificate of a store copy did not prove the team.
    if (info.team == null) return _unknown('mac_team_unavailable');
    if (!teamIds.contains(info.team)) return _detected(const ['mac_signature_mismatch']);
  }
  final mistakes = [
    if (info.allowsDebugger) 'mac_debug_entitlement',
    if (info.allowsLibraries) 'mac_library_validation_off',
    // The App Store does not ask for it.
    if (isDeveloperId && info.flags & _hardenedRuntime == 0) 'mac_hardened_runtime_off',
  ];
  return mistakes.isEmpty ? (state: CheckState.clean, reasons: const []) : _detected(mistakes);
}

SystemAnswer _statusAnswer(int status) => switch (status) {
      _notMet || _notSigned => _detected(const ['mac_signature_mismatch']),
      _invalidated => _detected(const ['mac_code_invalid']),
      // An update replaced the files of the running app.
      -67034 || -67068 || -67065 || 100002 => _unknown('mac_changed_while_running'),
      _ => _unknown('mac_signature_status:$status'),
    };

const int _notMet = -67050; // errSecCSReqFailed
const int _notSigned = -67062; // errSecCSUnsigned
const int _invalidated = -67063; // errSecCSGuestInvalid
const int _changedResource = -67054; // errSecCSBadResource
const int _changedCode = -67061; // errSecCSSignatureFailed
const int _hardenedRuntime = 0x10000; // kSecCodeSignatureRuntime
const int _adHoc = 0x2; // kSecCodeSignatureAdhoc

/// The team of the signer, or an empty list when Apple did not give the certificate. The
/// answers belong to [macTeamRequirements].
List<String> macSigners(MacSignature signature) => [
      if (signature.answers[MacRequirement.apple] == 0) ?signature.info?.team,
    ];

/// The source of the app in the folder [bundle]. The answers belong to
/// [macSourceRequirements].
InstallSourceMessage macInstallSource(MacOrigin origin, String bundle) {
  final (:validity, :answers, :info) = origin.signature;
  const kinds = {
    MacRequirement.appStore: InstallSourceKind.appStore,
    MacRequirement.testFlight: InstallSourceKind.testFlight,
    MacRequirement.developerId: InstallSourceKind.developerId,
    MacRequirement.development: InstallSourceKind.development,
  };
  final kind = [
    for (final MapEntry(:key, :value) in kinds.entries)
      if (answers[key] == 0) value,
    if (validity == _notSigned || (info?.flags ?? 0) & _adHoc != 0) InstallSourceKind.localBuild,
  ].firstOrNull;
  return InstallSourceMessage(
    kind: kind ?? InstallSourceKind.unknown,
    signals: [
      if (kind == null)
        validity == null
            ? 'mac_code_not_found'
            : 'mac_signature_status:${validity == 0 ? answers[MacRequirement.developerId] : validity}',
      if (answers[MacRequirement.notarized] == 0) 'mac_notarized',
      if (origin.isQuarantined) 'mac_quarantined',
      if (bundle.contains('/AppTranslocation/')) 'mac_translocated',
      // In the App Sandbox, `HOME` is not the folder of the user.
      if (!RegExp('^(/Users/[^/]+)?/Applications/').hasMatch(bundle)) 'mac_outside_applications',
      if (origin.isTranslated) 'mac_rosetta',
    ],
  );
}

/// The signature of the running app and the seal of its files. [seal] is null when the
/// signature has no team to compare with, or for a copy from the store.
typedef MacFiles = ({MacSignature signature, MacSeal? seal});

/// Reads what [MacFileCheck] needs, each time from new objects.
MacFiles readMacFiles(String bundle) {
  final signature = readMacSignature(macSourceRequirements);
  final team = signature.info?.team;
  return (
    signature: signature,
    seal: team == null || !_isTeam(team) || _isStoreCopy(signature)
        ? null
        : readMacSeal(bundle, macTeamRequirement(team)),
  );
}

bool _isStoreCopy(MacSignature signature) =>
    signature.answers[MacRequirement.appStore] == 0 || signature.answers[MacRequirement.testFlight] == 0;

/// The option `checkFiles`: compares the Dart code and the assets of the app with the
/// seal of the signature.
///
/// Honest causes for a difference are an update that runs and a broken disk. So one
/// difference is only unknown, and it needs a second look one minute later or more. The
/// check ends with an equal seal or with the second look.
class MacFileCheck {
  /// Creates the check. [_read] gives the values, and [_now] a time that only goes on.
  MacFileCheck(this._read, this._now);

  /// The shortest time between the two looks. A judgement: nobody measured how long an
  /// update takes.
  static const Duration secondLook = Duration(minutes: 1);

  final Future<MacFiles> Function(Duration limit) _read;
  final Duration Function() _now;
  ({int status, Duration time})? _first;
  SystemAnswer? _answer;
  bool _isDone = false;

  /// Null when the check has nothing to say: the files are equal, or the app has no team.
  Future<SystemAnswer?> check(Duration limit) async {
    final first = _first;
    if (_isDone || first != null && _now() - first.time < secondLook) return _answer;
    return _answer = _judge(await _read(limit));
  }

  /// Equal files alone prove nothing, so an app that ignores the sign of [files] gets [signer].
  static SystemAnswer join(SystemAnswer signer, SystemAnswer? files) =>
      files?.state == CheckState.detected && signer.state != CheckState.detected
          ? withSigns(files!.reasons, signer)
          : joinAnswers([signer, ?files]);

  SystemAnswer? _judge(MacFiles files) {
    final (:signature, :seal) = files;
    if (signature.validity == null) return _unknown('mac_code_not_found');
    if (signature.validity != 0) return _unknown('mac_changed_while_running');
    // Apple signed it and not the team. No such copy was tested.
    if (_isStoreCopy(signature)) return _unknown('mac_files_store_copy');
    if (seal == null) {
      if (signature.info == null) return _unknown('mac_signing_info_unreadable');
      _isDone = true;
      return null;
    }
    // A blocked service of macOS gives the same status as changed code.
    if (seal.control != 0) return _unknown('mac_trust_unavailable');
    if (seal.framework == 0) {
      _isDone = true;
      return null;
    }
    // A file that only came new is what a bad unzip makes.
    final isDifferent = switch (seal.framework) {
      _changedResource => seal.isAltered,
      _changedCode || _notMet => true,
      _ => false,
    };
    if (!isDifferent) return _unknown('mac_files_unreadable:${seal.framework}');
    final first = _first;
    if (first == null || first.status != seal.framework) {
      _first = (status: seal.framework, time: _now());
      // Two scans can share one read, so the time counts and not the number of looks.
    } else if (_now() - first.time >= secondLook) {
      _isDone = true;
      return _detected(const ['mac_files_changed']);
    }
    return _unknown('mac_file_check_again');
  }
}
