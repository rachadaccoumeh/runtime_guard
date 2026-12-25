import 'messages.g.dart';
import 'system_checks.dart';
import 'windows_signature.dart';

/// The decisions about the signature of a Windows app. Each function gets the values
/// that `windows_signature.dart` read, so a test has all cases on each computer.

SystemAnswer _unknown(String reason) => (state: CheckState.unknown, reasons: [reason]);

SystemAnswer _detected(String reason) => (state: CheckState.detected, reasons: [reason]);

/// Who made the running program. [signature] is null when it is a file of [package]:
/// Windows checked the signature of the package at the installation. It did not for a
/// folder that somebody registered in the developer mode, see [windowsInstallSource].
typedef WindowsCopy = ({WindowsPackage? package, WindowsSignature? signature});

/// Reads the copy with the main program [program].
WindowsCopy readWindowsCopy(String program) {
  final package = readWindowsPackage();
  final isInside = package != null && isInWindowsFolder(program, package.folder);
  return (package: package, signature: isInside ? null : readWindowsSignature(program));
}

/// True when [path] is below [folder]. Windows does not look at the case of letters.
bool isInWindowsFolder(String path, String folder) {
  final start = folder.endsWith(r'\') ? folder : '$folder\\';
  return path.toLowerCase().startsWith(start.toLowerCase());
}

/// Compares the copy with the permitted [signers].
SystemAnswer checkWindowsSigner(WindowsCopy copy, List<String> signers) {
  final (:package, :signature) = copy;
  if (signature == null) {
    return signers.contains(package?.family)
        ? (state: CheckState.clean, reasons: const [])
        : _detected('win_other_package');
  }
  final (:status, :signer) = signature;
  final isPermitted = signers.contains(signer);
  return switch (status) {
    0 when isPermitted => (state: CheckState.clean, reasons: const ['win_only_exe_checked']),
    // Perhaps Windows gave the folder of the package in another form. Then the package
    // names the owner, and not the program.
    null || 0 || _noRoot || _noChain when package != null && !isPermitted => _unknown('win_signer_unreadable'),
    null => _detected('win_not_signed'),
    0 when signer != null => _detected('win_other_signer'),
    _badHash => _detected('win_signature_broken'),
    // A computer that does not trust the certificate cannot prove the permitted name.
    _noRoot || _noChain => isPermitted || signer == null ? _unknown('win_root_missing') : _detected('win_other_signer'),
    _ => _unknown('win_signer_unreadable'),
  };
}

const int _badHash = 0x80096010; // TRUST_E_BAD_DIGEST
const int _noRoot = 0x800B0109; // CERT_E_UNTRUSTEDROOT
const int _noChain = 0x800B010A; // CERT_E_CHAINING

/// The value for `signers`, or an empty list when Windows does not trust the signature.
List<String> windowsSigners(WindowsCopy copy) => [
      if (copy.signature case final signature?) ...[
        if (signature.status == 0) ?signature.signer,
      ] else
        ?copy.package?.family,
    ];

/// The source for a number of `PackageOrigin`, or for an app with no package.
InstallSourceMessage windowsInstallSource(int? origin) {
  final kind = switch (origin) {
    1 || 4 => InstallSourceKind.development,
    3 => InstallSourceKind.microsoftStore,
    5 => InstallSourceKind.packageFile,
    6 => InstallSourceKind.enterprise,
    _ => InstallSourceKind.unknown,
  };
  return InstallSourceMessage(
    kind: kind,
    signals: [
      if (origin == null) _noPackage else if (kind == InstallSourceKind.unknown) 'win_origin:$origin',
    ],
  );
}

const String _noPackage = 'win_no_package';

/// Compares the source with the permitted ones in [allowed], which is not empty.
SystemAnswer checkWindowsSource(InstallSourceMessage source, Set<InstallSourceKind> allowed) =>
    source.signals.contains(_noPackage)
        ? _detected('win_source_not_allowed:no_package')
        : sourceAnswer(
            source.kind,
            allowed,
            notAllowed: 'win_source_not_allowed',
            unreadable: 'win_source_unreadable',
          );
