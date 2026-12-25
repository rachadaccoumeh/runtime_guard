import 'messages.g.dart';

/// How much one reason of a detected result proves.
enum ReasonStrength {
  /// The reason can also show on a safe device. It counts as a threat only
  /// for the checks in `RuntimeGuardConfig.strictThreats`.
  weak,

  /// The reason counts as a threat.
  strong,
}

/// The key of a reason: the part before the first `:`. The key of
/// `path:/var/jb` is `path`.
String reasonKey(String reason) => reason.split(':').first;

/// True for a reason of a check for one system other than Android and iOS. Its key
/// starts with the name of the system.
bool isSystemReason(String reason) =>
    RegExp('^(win|mac|linux|web)_').hasMatch(reason) && reasonKey(reason) != _webSourceOnIos;

/// A strong iOS reason of [Threat.unofficialStore]. It is older than the names
/// of the system checks and is not one of them.
const String _webSourceOnIos = 'web_or_new_distribution';

/// The reason keys that are weak by default. A key of a system check
/// ([isSystemReason]) is always weak by default and has no line here. Each other
/// reason is strong.
const Map<Threat, Set<String>> weakReasonKeys = {
  // Android: a custom system build has test keys, and no public data shows
  // that no phone maker mounts the certificate folder. iOS: an app can
  // register a URL scheme, and the link stays after a jailbreak is removed.
  Threat.privilegedAccess: {
    'test_keys',
    'system_certificates_replaced',
    'url_scheme',
    'rootless_link',
  },
  // An app that only requests permissions does not have all of them. A
  // watched app is one that the app wants to know about, not to block.
  Threat.malware: {'risky_permissions', 'watched_app'},
  // The system setting can keep the name of a service that was removed. An
  // honest app that gives keys a new function also gets the pressed keys.
  Threat.riskyAccessibilityService: {'service_not_listed', 'input_service'},
  // A company device and some filter apps also add a certificate or set a
  // private DNS server.
  Threat.proxy: {'user_certificate', 'private_dns_server'},
  // Android: the app runs from a file in its own folder. A host app that
  // makes a copy of an app (see multiInstance) also gives such a path. The
  // app in a key attestation is not compared on many phone models yet.
  Threat.appIntegrity: {
    'app_file_in_data_folder',
    'attested_package_name',
    'attested_certificate',
  },
  // Android: an app that loads its own code from memory (some app packers
  // do) also has these signs of the library list.
  Threat.hooks: {
    'library_count_mismatch',
    'library_from_memory_file',
    'library_outside_loader',
    // An app with its own hook engine, for example to measure its
    // performance, also changes this code.
    'system_code_changed',
    // iOS: an app that is not from the store can have such a library.
    'loose_library',
    // iOS: a tool that a company uses to manage its apps also replaces them.
    'security_function_replaced',
  },
  // An empty battery also sets the clock back. A clock that is ahead after a
  // restart of the iOS app is not tested with a night of sleep. The setting
  // "automatic time" only adds information.
  Threat.timeSpoofing: {
    'clock_behind',
    'clock_ahead',
    'clock_before_build',
    'automatic_time_off',
  },
  // Android: not compared on many phone models yet.
  Threat.bootloader: {'boot_hash_mismatch', 'boot_hash_of_nothing'},
  // iOS: not tested yet with a host app and with an install from the store.
  Threat.multiInstance: {
    'data_folder_inside_other_app',
    'main_program_is_library',
  },
};

/// The strength of [reason] for [threat]. A value in [overrides], by
/// reason key, replaces the default.
ReasonStrength reasonStrength(
  Threat threat,
  String reason,
  Map<String, ReasonStrength> overrides,
) {
  final key = reasonKey(reason);
  return overrides[key] ??
      ((isSystemReason(key) || (weakReasonKeys[threat]?.contains(key) ?? false))
          ? ReasonStrength.weak
          : ReasonStrength.strong);
}
