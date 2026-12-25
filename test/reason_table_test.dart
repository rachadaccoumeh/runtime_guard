@TestOn('vm')
library;

import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/runtime_guard.dart';
import 'package:runtime_guard/src/reason_strength.dart';
import 'package:runtime_guard/src/reason_table.dart';

/// The words in the code that look like a reason and are not one. A new
/// word must go into the reason table or, when no result has it, in here.
const _notReasons = {
  ReasonSource.android: {
    // Names and values that the checks look for.
    'su', 'magisk', 'tmpfs', 'user', 'green', 'unlocked', 'comm', 'linjector', 'adb_wifi_enabled', //
    'libzygisk', 'zygisk', 'libriru', 'liblspd', 'libxposed', //
    'ranchu', 'goldfish', 'cutf_cvm', 'vbox86', 'vbox86p', 'emulation', 'emulator', 'sdk_gphone', 'google_sdk', //
    'nox', 'droid4x', 'tiantianvm', 'andy', 'generic', 'genymotion', //
    // Names for the system or for the package itself.
    'get', 'r', 'rw', 'secp256r1', 'runtime_guard', 'runtime_guard_probe', 'runtime_guard_boot_probe', //
    'runtime_guard_device_key', 'runtime_guard_hardware_key', //
    // The ends of attested_boot_.
    'self_signed', 'unverified', 'failed', 'unknown_state', //
    // Signals of installSource() and deviceId().
    'no_installer', 'installer_of_record', 'package_source', 'update_owner', 'unspecified', 'other', 'store', //
    'local_file', 'downloaded_file', 'shared_by_all_apps', 'existing_id_differs', 'android_id_unavailable',
  },
  ReasonSource.ios: {
    // Names and values that the checks look for.
    'fridaagent', 'fridagadget', 'frida_', 'libfrida', 'cynject', 'cycript', 'cydiasubstrate', //
    'mobilesubstrate', 'libsubstrate', 'libsubstitute', 'libhooker', 'sslkillswitch', 'tweakinject', //
    'roothideinit', 'libblackjack', 'flyjb', 'vnodebypass', 'ellekit', 'libellekit', 'substrateloader', //
    'substrateinserter', 'substratebootstrap', 'abypass', 'hidejb', 'procursus', //
    'libswift', 'libxctest', 'lib_testing', 'sysctl', 'access', 'getenv', 'dlsym', 'dladdr', //
    'cydia', 'undecimus', 'sileo', 'zbra', 'filza', 'dopamine', 'palera1n', //
    'utun', 'ipsec', 'ppp', 'tap', 'tun', 'usr', 'embedded', 'mobileprovision', //
    // Names for the system or for the package itself.
    'ptrace', 'probe', 'marker', 'runtime_guard', 'device_marker', 'vendor_identifier', 'install_identifier', //
    // Signals of installSource() and deviceId().
    'profile_not_read', 'receipt_name', 'receipt_file_missing', 'new_distribution', 'keychain_unavailable', //
    'existing_id_rejected', 'existing_id_differs', 'existing_id_stored', 'new_identifier',
  },
  ReasonSource.dart: {
    // JSON names and system names.
    'threat', 'state', 'reasons', 'action', 'kind', 'value', 'signals', 'installer', 'android', 'ios', 'web', //
    'format', 'challenge', 'platform', 'time', 'results', //
    // The names of two parameters and of a saved value.
    'expiry', 'name', 'active', //
    // The names of the virtual machines, behind the key.
    'kvm', 'openstack', 'kubevirt', 'qemu', 'vmware', 'virtualbox', 'xen', 'bochs', 'parallels', 'bhyve', 'hyper_v', //
    'apple', 'cloud', //
    // Environment names.
    'http_proxy', 'https_proxy', 'all_proxy', //
    // The start of the name of a folder.
    'runtime_guard_', //
    // A native check that threw. The key is in the table for the native sides.
    'error', //
    // Reasons of the Android side that end a block, see _hiddenOffReasons.
    'developer_options_unreadable', 'usb_debugging_unreadable', 'wireless_debugging_unreadable', //
    // SecretsStatus.
    'runtime_guard', 'binding_off', 'not_release', 'tool_check_off', 'asset_missing', 'asset_unreadable', //
    // Signals of installSource() and deviceId().
    'ios_app_on_mac', 'keychain_unavailable', 'new_identifier', //
    'existing_id_rejected', 'existing_id_stored', 'existing_id_differs',
  },
  ReasonSource.desktopAndWeb: {
    // System functions and our own values.
    'clock_gettime', 'clock_gettime_nsec_np', 'sysctlbyname', 'session', 'sealed', 'runtime_guard_', 'clock',
  },
  ReasonSource.windows: {
    // Signals of installSource().
    'win_no_package', 'win_origin', //
    // Signals of deviceId().
    'win_identifier_from_other_device', 'win_identifier_unreadable', 'win_id_from_path', //
    // The name of a virtual machine, behind the key.
    'cloud',
    // The value of a fact.
    'appcontainer',
  },
  ReasonSource.macos: {
    // A system function.
    'statfs', //
    // System functions.
    'calloc', 'free', 'chmod', 'pthread_main_np', 'new', 'getxattr', 'sysctl', 'sysctlbyname', 'proc_pidinfo', 'notarized', //
    'acl_get_file', 'acl_init', 'acl_set_file', 'acl_free', //
    'link', 'gethostuuid', 'geteuid', 'csr_get_active_config', 'interface', 'security', 'code', 'runtime_guard', //
    // The start arguments behind the key.
    'amfi', 'amfi_get_out_of_my_way', 'amfi_allow_any_signature', 'amfi_unrestrict_task_for_pid', 'cs_enforcement_disable', //
    // Signals of installSource().
    'mac_notarized', 'mac_quarantined', 'mac_translocated', 'mac_outside_applications', 'mac_rosetta', //
    // Signals of deviceId().
    'mac_identifier_from_other_device', 'mac_identifier_unreadable', 'mac_id_from_path', //
    // The value of a fact, and two codes of the sound system.
    'app_sandbox', 'gone', 'glob',
  },
  ReasonSource.linux: {
    'btrfs', // the kind of a disk
    // System functions.
    'getrlimit', 'setrlimit', 'access', 'socket', 'connect', 'getsockname', 'close', //
    'g_application_get_default', 'g_application_get_application_id', //
    // Names of files, and a word in the version of Linux.
    'product_name', 'sys_vendor', 'board_vendor', 'bios_vendor', 'product_version', 'microsoft', //
    // Signals of installSource().
    'linux_snap_local', 'linux_no_package', //
    // Signals of deviceId().
    'linux_identifier_from_other_device', 'linux_identifier_unreadable', 'linux_id_from_path', //
    // The start of the revision of a local Snap, and of a namespace.
    'x', 'pid', //
    // System functions and values of the facts.
    'gdk_display_get_default', 'g_type_name_from_instance', //
    'flatpak', 'snap', 'podman', 'docker', 'wayland', 'x11',
  },
  ReasonSource.web: {
    // The name of the system and of our values in the storage.
    'web', 'runtime_guard_', //
    // Values of the browser.
    'https', 'http', 'null', 'minified', 'resource', 'script', 'ran', 'div', 'x', //
    // Words of deviceKey().
    'sign', 'verify', 'readonly', 'readwrite', 'keys', 'aborted', 'device_key', 'jwk', 'kty', 'crv', 'y',
  },
};

/// The source of a file in `lib/src`, from its name. The clock check is one check
/// for all systems other than Android and iOS.
ReasonSource _sourceOf(File file) => switch (file.uri.pathSegments.last) {
      final name when name.startsWith('clock_') => ReasonSource.desktopAndWeb,
      final name when name.contains('windows') => ReasonSource.windows,
      final name when name.contains('macos') => ReasonSource.macos,
      final name when name.contains('linux') => ReasonSource.linux,
      final name when name.contains('_web') => ReasonSource.web,
      _ => ReasonSource.dart,
    };

/// A string of one source file that has the form of a reason key.
typedef _Word = ({ReasonSource source, String file, Set<Threat> threats, String key});

List<_Word> _words() => [
      for (final source in ReasonSource.values)
        ..._wordsOf(
          source,
          switch (source) {
            ReasonSource.android => _codeIn('android/src/main/kotlin', (_) => true),
            ReasonSource.ios => _codeIn('ios/runtime_guard/Sources', (_) => true),
            _ => _codeIn('lib/src', (file) => _sourceOf(file) == source),
          },
        ),
    ];

/// The code of each file, by path, with no comments and no imports.
Map<String, String> _codeIn(String folder, bool Function(File) isUsed) => {
      for (final file in Directory(folder).listSync(recursive: true).whereType<File>())
        if (isUsed(file) &&
            RegExp(r'\.(kt|swift|dart)$').hasMatch(file.path) &&
            !RegExp(r'\.g\.\w+$|(fake_host|reason_table|reason_strength)\.dart$').hasMatch(file.path))
          file.path: file
              .readAsLinesSync()
              .where((line) => !RegExp(r'^\s*(//|/?\*|import |export )').hasMatch(line))
              .join('\n'),
    };

Iterable<_Word> _wordsOf(ReasonSource source, Map<String, String> files) {
  // A check can use the constant of another file, so a name counts as its text.
  final constants = {
    for (final code in files.values)
      for (final match in RegExp(r"""(?:let|val|String) (\w+) = (["'][a-z][a-z0-9_]*["'])""").allMatches(code))
        '.${match[1]}': match[2]!,
  };
  return files.entries.expand(
    (file) => _wordsOfFile(
      source,
      file.key,
      file.value.replaceAllMapped(RegExp(r'\.\w+\b'), (name) => constants[name[0]] ?? name[0]!),
    ),
  );
}

Iterable<_Word> _wordsOfFile(ReasonSource source, String path, String code) {
  // The file of one check names only its own threat, so the threat of a reason is compared too.
  final names = RegExp(r'\.(\w+)').allMatches(code).map((m) => m[1]!.replaceAll('_', '').toLowerCase()).toSet();
  final threats = Threat.values.where((threat) => names.contains(threat.name.toLowerCase())).toSet();
  final strings = RegExp(path.endsWith('.dart') ? r"'([^'\n]*)'" : r'"([^"\n]*)"');
  return strings
      .allMatches(code)
      .map((match) => match[1]!.split(RegExp(r':|\$|\\\(')).first)
      .where(RegExp(r'^[a-z][a-z0-9_]*$').hasMatch)
      .map((key) => (source: source, file: path, threats: threats, key: key));
}

/// True when [word] can be the reason [info]. A file with no threat has
/// code that several checks use.
bool _isReason(_Word word, ReasonInfo info) =>
    info.sources.contains(word.source) &&
    (info.threat == null || word.threats.isEmpty || word.threats.contains(info.threat)) &&
    // The code adds the end of the key: "verified_boot_$state".
    (info.matches(word.key) || word.key.endsWith('_') && info.key.startsWith(word.key));

String _doc() {
  final lines = StringBuffer('''
# Reasons

Each reason that a check can give. The key is the part of a reason before the first `:`. Use it in
`reasonStrengths` and `ignoredReasons`, and for your log: `ThreatResult.reasonKeys` has only the keys, with
no name of another app.

The strength is the default one. It counts only for a `detected` result, so the other reasons have none.
A reason with the state "each" only adds information to a result.

This page is made from `lib/src/reason_table.dart`. To make it again:
`flutter test --update-goldens test/reason_table_test.dart`.
''');
  for (final threat in [null, ...Threat.values]) {
    lines
      ..writeln('\n## ${threat == null ? 'Each check' : '`${threat.name}`'}\n')
      ..writeln('| Key | Platform | State | Strength | Meaning |')
      ..writeln('|---|---|---|---|---|');
    for (final info in reasonTable.where((info) => info.threat == threat)) {
      final platforms = info.sources.map((source) => source.label).join(', ');
      lines.writeln('| `${info.key}` | $platforms | ${info.state?.name ?? 'each'} | ${info.strength?.name ?? ''} '
          '| ${info.meaning} |');
    }
  }
  return lines.toString();
}

void main() {
  final words = _words();

  test('each reason in the code is in the table', () {
    final missing = {
      for (final word in words)
        if (!_notReasons[word.source]!.contains(word.key) && !reasonTable.any((info) => _isReason(word, info)))
          '${word.key} (${word.file})',
    };
    expect(missing, isEmpty, reason: missing.join('\n'));
  });

  test('each reason of the table is in the code of its platforms', () {
    final old = {
      for (final info in reasonTable)
        for (final source in info.sources)
          if (!words.any((word) => word.source == source && _isReason(word, info)))
            '${info.key} (${info.threat?.name}, ${source.name})',
    };
    expect(old, isEmpty, reason: old.join('\n'));
  });

  test('the table has each reason one time', () {
    final rows = [
      for (final info in reasonTable)
        for (final source in info.sources) (info.threat, info.key, source),
    ];
    expect(rows.toSet(), hasLength(rows.length));
  });

  test('each weak reason is a detected reason of the table', () {
    final weak = {
      for (final MapEntry(key: threat, value: keys) in weakReasonKeys.entries)
        for (final key in keys) (threat, key),
    };
    final weakInTable = {
      for (final info in reasonTable)
        // A key of a system is weak with no line in weakReasonKeys.
        if (info.strength == ReasonStrength.weak && !isSystemReason(info.key)) (info.threat, info.key),
    };
    expect(weakInTable, weak);
  });

  test('each reason of a system check, and no other one, starts with the name of its system', () {
    const starts = {
      ReasonSource.windows: 'win_',
      ReasonSource.macos: 'mac_',
      ReasonSource.linux: 'linux_',
      ReasonSource.web: 'web_',
    };
    for (final info in reasonTable) {
      for (final source in info.sources) {
        final start = starts[source];
        expect(start == null ? !isSystemReason(info.key) : info.key.startsWith(start), isTrue, reason: info.key);
      }
    }
    for (final start in starts.values) {
      expect(isSystemReason('${start}a:value'), isTrue);
      expect(reasonStrength(Threat.hooks, '${start}a:value', const {}), ReasonStrength.weak);
      expect(reasonStrength(Threat.hooks, '${start}a', {'${start}a': ReasonStrength.strong}), ReasonStrength.strong);
    }
    expect(isSystemReason('windows'), isFalse);
    expect(reasonStrength(Threat.unofficialStore, 'web_or_new_distribution', const {}), ReasonStrength.strong);
  });

  test('doc/reasons.md is the table', () {
    final file = File('doc/reasons.md');
    if (autoUpdateGoldenFiles) file.writeAsStringSync(_doc());
    expect(file.readAsStringSync(), _doc());
  });
}
