import 'package:flutter/foundation.dart';

import 'messages.g.dart';
import 'reason_strength.dart';

/// The code that gives a reason.
enum ReasonSource {
  /// The Kotlin code.
  android('Android'),

  /// The Swift code.
  ios('iOS'),

  /// The Dart code, so the reason can come on each platform.
  dart('all'),

  /// The clock check in Dart, only for the systems other than Android and iOS.
  desktopAndWeb('desktop, web'),

  /// The checks in Dart for Windows.
  windows('Windows'),

  /// The checks in Dart for macOS.
  macos('macOS'),

  /// The checks in Dart for Linux.
  linux('Linux'),

  /// The checks in Dart for a browser.
  web('web');

  const ReasonSource(this.label);

  /// The name in `doc/reasons.md`.
  final String label;
}

/// One reason that a check can give.
@immutable
class ReasonInfo {
  /// Creates the description of a reason.
  const ReasonInfo(this.threat, this.key, this.sources, this.state, this.meaning);

  /// The threat, or null for a reason that each check can give.
  final Threat? threat;

  /// The part of the reason before the first `:`. A `*` at the end stands
  /// for a value of the device.
  final String key;

  /// Where the reason comes from.
  final Set<ReasonSource> sources;

  /// The state of a result with this reason. Null for a reason that only
  /// adds information to a result.
  final CheckState? state;

  /// What the reason says, in plain words.
  final String meaning;

  /// The default strength. Null when the strength has no effect, because the
  /// result is not [CheckState.detected].
  ReasonStrength? get strength => switch ((threat, state)) {
        (final threat?, CheckState.detected || null) => reasonStrength(threat, key, const {}),
        _ => null,
      };

  /// True when [otherKey] is the key of this reason. A key with a `*` is
  /// only a name in the table, so no result has it.
  bool matches(String otherKey) => key.endsWith('*')
      ? otherKey.startsWith(key.substring(0, key.length - 1)) && !otherKey.endsWith('*')
      : otherKey == key;
}

/// Prints one message when [keys] has a key that no check gives. Such a key
/// has no effect, and nothing else tells the developer about a typing error.
///
/// Call it only in an `assert`, so that the table is not in a release app.
bool debugCheckReasonKeys(Iterable<String> keys) {
  final unknown = keys.where((key) => !reasonTable.any((reason) => reason.matches(key))).toSet();
  if (unknown.isNotEmpty) {
    debugPrint(
      'runtime_guard: no check gives the reason ${unknown.join(', ')}. Look for a typing error in '
      'reasonStrengths and ignoredReasons, and give only the part of a reason before the first ":". '
      'All reasons are in doc/reasons.md.',
    );
  }
  return true;
}

/// The checks that this version has on [system], for example `windows`: each threat
/// that a reason of that system can detect. A new reason in [reasonTable] is enough.
///
/// Use it only in a test or an `assert`, as [debugCheckReasonKeys].
Set<Threat> checksOn(String system) {
  final sources = {
    ReasonSource.dart,
    ?ReasonSource.values.asNameMap()[system],
    if (const {'windows', 'macos', 'linux', 'web'}.contains(system)) ReasonSource.desktopAndWeb,
  };
  return {
    for (final info in reasonTable)
      if (info.state == CheckState.detected &&
          info.sources.any(sources.contains) &&
          // Each web release build has short names, so the Dart part does not run there.
          !(system == 'web' && info.key == 'dart_not_obfuscated'))
        ?info.threat,
  };
}

/// Prints one line with the [selected] checks that this version has on [system],
/// and the other ones: they give [CheckState.notSupported], which is easy to miss. The same
/// is true for a check that is not in [turnedOn], the checks in the configuration of a
/// desktop system or of a browser page. Null for a phone, which has no second switch.
///
/// Call it only in an `assert`, as [debugCheckReasonKeys].
bool debugPrintChecks(Iterable<Threat> selected, String system, {Set<Threat>? turnedOn}) {
  final here = checksOn(system);
  final needsSwitch = {
    if (turnedOn != null) ...here.difference({Threat.timeSpoofing, if (system != 'web') Threat.obfuscationIssues, ...turnedOn}),
  };
  String names(bool Function(Threat threat) test) => selected.where(test).map((threat) => threat.name).join(', ');
  final available = names((threat) => here.contains(threat) && !needsSwitch.contains(threat));
  final off = names(needsSwitch.contains);
  final missing = names((threat) => !here.contains(threat));
  final notSelected = [
    for (final threat in turnedOn ?? const <Threat>{})
      if (!selected.contains(threat)) threat.name,
  ].join(', ');
  debugPrint(
    'runtime_guard: your checks on $system: ${available.isEmpty ? 'none' : available}. '
    '${off.isEmpty ? '' : 'Not turned on in the `checks` of the configuration for $system: $off. '}'
    '${notSelected.isEmpty ? '' : 'Only in the configuration for $system and not in `RuntimeGuardConfig.checks`, so not checked: $notSelected. '}'
    '${missing.isEmpty ? '' : 'Not available here: $missing. '}'
    'What each one needs: "What works where" in the README. Only a debug build prints this.',
  );
  return true;
}

const _android = {ReasonSource.android};
const _ios = {ReasonSource.ios};
const _both = {ReasonSource.android, ReasonSource.ios};
const _dart = {ReasonSource.dart};
const _macos = {ReasonSource.macos};
const _web = {ReasonSource.web};
const _windows = {ReasonSource.windows};
const _linux = {ReasonSource.linux};
const _desktopAndWeb = {ReasonSource.desktopAndWeb};
const _allClocks = {..._both, ..._desktopAndWeb};

const _detected = CheckState.detected;
const _unknown = CheckState.unknown;
const _notSupported = CheckState.notSupported;

/// Each reason of each check. A test compares it with the Kotlin, Swift and
/// Dart code, and `doc/reasons.md` is made from it.
const List<ReasonInfo> reasonTable = [
  ReasonInfo(null, 'error', _android, _unknown, 'The check stopped with an error. The part after `:` is the type of the error.'),
  ReasonInfo(null, 'platform_error', _dart, _unknown, 'The call to the platform side failed, or its answer cannot be read.'),
  ReasonInfo(null, 'native_side_missing', _dart, _unknown, 'The native code of the package did not answer. A tool removed it, or the Flutter engine has no registered plugins, or the call came too early or too late.'),
  ReasonInfo(null, 'scan_timeout', _dart, _unknown, 'The check was not ready after `scanTimeout`.'),
  ReasonInfo(null, 'platform_not_supported', _dart, _notSupported, 'The package has no such check on this system, or the configuration of the system does not select it. Not on Android and iOS. `timeSpoofing` gives it until the first trusted time.'),
  ReasonInfo(null, 'not_available', _both, _notSupported, 'The package has no such check on this platform.'),
  ReasonInfo(null, 'live_event_only', _both, _notSupported, 'A scan cannot read this threat. Only a live listener reports it.'),
  ReasonInfo(null, 'no_live_listener', _android, _notSupported, 'The package has no live listener for this threat.'),
  ReasonInfo(null, 'no_activity', _android, _unknown, 'The app has no screen now, so the live listener watches nothing. A screenshot never gives this reason.'),

  ReasonInfo(Threat.privilegedAccess, 'su_binary', _android, _detected, 'The program `su`, which gives root access, is in a usual folder.'),
  ReasonInfo(Threat.privilegedAccess, 'magisk_binary', _android, _detected, 'The program `magisk` is in a usual folder.'),
  ReasonInfo(Threat.privilegedAccess, 'root_mount', _android, _detected, 'The mount table shows a mount of a root tool.'),
  ReasonInfo(Threat.privilegedAccess, 'module_mount', _android, _detected, 'A module of a root tool replaces a file of the system.'),
  ReasonInfo(Threat.privilegedAccess, 'system_services_replaced', _android, _detected, 'A mount covers the file with the system services.'),
  ReasonInfo(Threat.privilegedAccess, 'system_certificates_replaced', _android, _detected, 'A mount covers a folder with the certificate authorities of the system, or a file in it.'),
  ReasonInfo(Threat.privilegedAccess, 'ro_debuggable', _android, _detected, 'The system build permits to debug each app.'),
  ReasonInfo(Threat.privilegedAccess, 'ro_secure_off', _android, _detected, 'The system build gives root access to `adb`.'),
  ReasonInfo(Threat.privilegedAccess, 'package', _android, _detected, 'The app of a root tool is installed. The part after `:` is its package name.'),
  ReasonInfo(Threat.privilegedAccess, 'test_keys', _android, _detected, 'The system is signed with test keys, as a custom system build is.'),
  ReasonInfo(Threat.privilegedAccess, 'mount_tables_unreadable', _android, _unknown, 'The mount tables could not be read.'),
  ReasonInfo(Threat.privilegedAccess, 'path', _ios, _detected, 'A file or a folder of a jailbreak exists. The part after `:` is its path.'),
  ReasonInfo(Threat.privilegedAccess, 'preboot_bootstrap', _ios, _detected, 'The folder of a rootless jailbreak is on the preboot volume.'),
  ReasonInfo(Threat.privilegedAccess, 'roothide_link', _ios, _detected, 'A link of a jailbreak that hides itself exists.'),
  ReasonInfo(Threat.privilegedAccess, 'hider_class', _ios, _detected, 'A tool that hides a jailbreak is loaded in the app. The part after `:` is its class.'),
  ReasonInfo(Threat.privilegedAccess, 'sandbox_write', _ios, _detected, 'The app can write outside its own folder.'),
  ReasonInfo(Threat.privilegedAccess, 'url_scheme', _ios, _detected, 'An installed app opens the links of a jailbreak tool. The part after `:` is the scheme.'),
  ReasonInfo(Threat.privilegedAccess, 'rootless_link', _ios, _detected, 'The link `/var/jb` exists. It can stay after a jailbreak is removed.'),
  ReasonInfo(Threat.privilegedAccess, 'simulator', _ios, _notSupported, 'A simulator shows the files of the Mac, so the check does not run.'),
  ReasonInfo(Threat.privilegedAccess, 'ios_app_on_mac', _ios, _notSupported, 'The app runs on a Mac, so the check does not run.'),
  ReasonInfo(Threat.privilegedAccess, 'win_process_elevated', _windows, _detected, 'The app runs with administrator rights. Somebody started it with "Run as administrator", or the account always gives these rights.'),
  ReasonInfo(Threat.privilegedAccess, 'win_token_unreadable', _windows, _unknown, 'Windows did not tell the rights of the app.'),
  ReasonInfo(Threat.privilegedAccess, 'mac_running_as_root', _macos, _detected, 'The app runs as the root user.'),
  ReasonInfo(Threat.privilegedAccess, 'mac_boot_argument', _macos, _detected, 'macOS started with an argument that turns off a test of signatures. The part after `:` is its name.'),
  ReasonInfo(Threat.privilegedAccess, 'mac_sip_debug_off', _macos, _detected, 'Only in a build with `RUNTIME_GUARD_SIP`: System Integrity Protection permits a debugger in each program.'),
  ReasonInfo(Threat.privilegedAccess, 'mac_sip_partial', _macos, _detected, 'Only in a build with `RUNTIME_GUARD_SIP`: another part of System Integrity Protection is off.'),
  ReasonInfo(Threat.privilegedAccess, 'mac_sip_not_checked', _macos, null, 'Information in a `clean` result: the package did not read if System Integrity Protection is on. Apple has no public function for it.'),
  ReasonInfo(Threat.privilegedAccess, 'mac_boot_arguments_unreadable', _macos, _unknown, 'macOS did not tell its start arguments.'),
  ReasonInfo(Threat.privilegedAccess, 'linux_runs_as_root', _linux, _detected, 'The app runs as the root user of the computer, for example with `sudo`.'),
  ReasonInfo(Threat.privilegedAccess, 'linux_status_unreadable', _linux, _unknown, 'The user of the app could not be read.'),

  ReasonInfo(Threat.hooks, 'frida_memory_marker', _android, _detected, 'The memory of the app has a text of Frida.'),
  ReasonInfo(Threat.hooks, 'frida_marker_in_app_file', _android, _detected, 'A text of Frida is only in a file of the app itself.'),
  ReasonInfo(Threat.hooks, 'frida_thread', _android, _detected, 'A thread of the app has a name that Frida uses.'),
  ReasonInfo(Threat.hooks, 'frida_library', _android, _detected, 'A library of Frida is loaded in the app.'),
  ReasonInfo(Threat.hooks, 'frida_pipe', _android, _detected, 'The app has an open pipe that Frida uses to enter an app.'),
  ReasonInfo(Threat.hooks, 'hook_framework_library', _android, _detected, 'A library of a hook framework, for example Zygisk or LSPosed, is loaded in the app.'),
  ReasonInfo(Threat.hooks, 'unnamed_executable_memory', _android, _detected, 'The app has executable memory from a memory file with no name, as some versions of LSPosed make it.'),
  ReasonInfo(Threat.hooks, 'runtime_compiler_replaced', _android, _detected, 'A mount covers the compiler of the Android runtime.'),
  ReasonInfo(Threat.hooks, 'xposed_bridge_class', _android, _detected, 'The app can load a class of the Xposed framework.'),
  ReasonInfo(Threat.hooks, 'library_count_mismatch', _android, _detected, 'The library list of the system loader is shorter than its own counters say.'),
  ReasonInfo(Threat.hooks, 'library_from_memory_file', _android, _detected, 'A loaded library has its code in a memory file and not in a file on disk.'),
  ReasonInfo(Threat.hooks, 'library_outside_loader', _android, _detected, 'Executable memory looks like a library that the system loader does not know.'),
  ReasonInfo(Threat.hooks, 'system_code_changed', _both, _detected, 'Android: the code of a system library in memory is not the code of its file. iOS: the code of a system function is a changed private copy. The part after `:` is the library or the function.'),
  ReasonInfo(Threat.hooks, 'threads_unreadable', _android, _unknown, 'The threads of the app could not be read.'),
  ReasonInfo(Threat.hooks, 'memory_map_unreadable', _android, _unknown, 'The memory map of the app could not be read.'),
  ReasonInfo(Threat.hooks, 'descriptors_unreadable', _android, _unknown, 'The open files of the app could not be read.'),
  ReasonInfo(Threat.hooks, 'mount_table_unreadable', _android, _unknown, 'The mount table could not be read.'),
  ReasonInfo(Threat.hooks, 'native_library_not_loaded', _android, _unknown, 'The native library of the package did not load, so a part of the check did not run.'),
  ReasonInfo(Threat.hooks, 'library', _ios, _detected, 'A loaded library has the name of a hook tool. The part after `:` is its file name.'),
  ReasonInfo(Threat.hooks, 'hider_class', _ios, _detected, 'A tool that hides a jailbreak is loaded in the app. The part after `:` is its class.'),
  ReasonInfo(Threat.hooks, 'untrusted_location', _ios, _detected, 'A loaded library is not from the system and not from the app. The part after `:` is its file name.'),
  ReasonInfo(Threat.hooks, 'loose_library', _ios, _detected, 'A loaded library of the app is not in a framework, as a tool that changes an app adds it. The part after `:` is its file name.'),
  ReasonInfo(Threat.hooks, 'security_function_replaced', _ios, _detected, 'A call of a security function does not go to the system. The part after `:` is the name of the function. Release builds only.'),
  ReasonInfo(Threat.hooks, 'win_tool_library', _windows, _detected, 'A library in the app has a file name of Frida. The part after `:` is this name.'),
  ReasonInfo(Threat.hooks, 'win_unlisted_library', _windows, _detected, 'The memory of the app has code with the header of a Windows library that Windows did not load. Frida enters a running app this way. The part after `:` is the name in the library, when it has one. A security program or a copy protection can be the honest cause.'),
  ReasonInfo(Threat.hooks, 'win_library_list_unreadable', _windows, _unknown, 'Windows did not give the list of the libraries or of the memory of the app.'),
  ReasonInfo(Threat.hooks, 'mac_hook_tool', _macos, _detected, 'A library in the app has a file name of Frida. The part after `:` is this name. `allowedLibraries` does not permit it.'),
  ReasonInfo(Threat.hooks, 'mac_library_outside_app', _macos, _detected, 'A library in the app is not from the app, not from macOS and not in `allowedLibraries`. The part after `:` is its file name. An audio plug-in, an input method or a printer driver can be the honest cause.'),
  ReasonInfo(Threat.hooks, 'mac_unnamed_executable_memory', _macos, _detected, 'The app has code in its memory that belongs to no file. Only in a release build on Apple silicon. An app with its own script compiler also has it.'),
  ReasonInfo(Threat.hooks, 'mac_library_insert_variable', _macos, _detected, 'Somebody started the app with `DYLD_INSERT_LIBRARIES`, which puts a library into it. With the Hardened Runtime, macOS ignores and removes this value.'),
  ReasonInfo(Threat.hooks, 'mac_library_list_unreadable', _macos, _unknown, 'macOS did not give the full list of the code in the memory of the app.'),
  ReasonInfo(Threat.hooks, 'linux_hook_library', _linux, _detected, 'A library in the app has a file name of Frida. The part after `:` is this name.'),
  ReasonInfo(Threat.hooks, 'linux_hook_thread', _linux, _detected, 'A thread of the app has a name that Frida uses. The part after `:` is this name.'),
  ReasonInfo(Threat.hooks, 'linux_maps_unreadable', _linux, _unknown, 'The list of the libraries in the app could not be read.'),
  ReasonInfo(Threat.hooks, 'linux_threads_unreadable', _linux, _unknown, 'The threads of the app could not be read.'),

  ReasonInfo(Threat.debug, 'jdwp', _android, _detected, 'A Java debugger is connected, or the app waits for one.'),
  ReasonInfo(Threat.debug, 'debuggable_flag', _android, _detected, 'The build of the app permits a debugger.'),
  ReasonInfo(Threat.debug, 'tracer_pid', _android, _detected, 'Another process traces the app.'),
  ReasonInfo(Threat.debug, 'process_status_unreadable', _android, _unknown, 'The process status of the app could not be read.'),
  ReasonInfo(Threat.debug, 'traced', _ios, _detected, 'A debugger traces the app.'),
  ReasonInfo(Threat.debug, 'process_info_unavailable', _ios, _unknown, 'The system gave no process information.'),
  ReasonInfo(Threat.debug, 'win_debugger', _windows, _detected, 'A debugger is attached to the app.'),
  ReasonInfo(Threat.debug, 'mac_traced', _macos, _detected, 'A debugger is attached to the app.'),
  ReasonInfo(Threat.debug, 'mac_was_debugged', _macos, _detected, 'A debugger was attached to this run of the app. The mark stays until the app ends. An app that itself debugs another program also gets it.'),
  ReasonInfo(Threat.debug, 'mac_process_info_unavailable', _macos, _unknown, 'macOS did not tell if a debugger is or was attached.'),
  ReasonInfo(Threat.debug, 'linux_tracer', _linux, _detected, 'Another process traces the app, for example a debugger.'),
  ReasonInfo(Threat.debug, 'linux_tracer_hidden_by_sandbox', _linux, _notSupported, 'A Flatpak, a container or a Snap does not show the app who traces it.'),
  ReasonInfo(Threat.debug, 'linux_status_unreadable', _linux, _unknown, 'The process status of the app could not be read.'),
  ReasonInfo(Threat.debug, 'linux_namespace_unreadable', _linux, _unknown, 'No tracer was found, but the app could not read if a container hides it.'),
  ReasonInfo(Threat.debug, 'web_debug_build', _web, _detected, 'The page is a debug or profile build. The check cannot see the developer tools of a browser, so a release build gives `notSupported`.'),

  ReasonInfo(Threat.simulator, 'emulator_device_file', _android, _detected, 'A file of the Android emulator or of Genymotion exists.'),
  ReasonInfo(Threat.simulator, 'app_player_file', _android, _detected, 'A file of an app player exists. The part after `:` is its path.'),
  ReasonInfo(Threat.simulator, 'app_player_property', _android, _detected, 'A system property of an app player is set. The part after `:` is its name.'),
  ReasonInfo(Threat.simulator, 'cloud_phone_property', _android, _detected, 'A system property of a cloud phone is set. The part after `:` is its name.'),
  ReasonInfo(Threat.simulator, 'computer_player_feature', _android, _detected, 'The app runs in Google Play Games on a computer.'),
  ReasonInfo(Threat.simulator, 'qemu_property', _android, _detected, 'The system says that it runs in the QEMU emulator.'),
  ReasonInfo(Threat.simulator, 'emulated_graphics', _android, _detected, 'The graphics driver is the one of the emulator.'),
  ReasonInfo(Threat.simulator, 'hardware', _android, _detected, 'The hardware name is the one of an emulator. The part after `:` is the name.'),
  ReasonInfo(Threat.simulator, 'manufacturer', _android, _detected, 'The manufacturer is Genymotion.'),
  ReasonInfo(Threat.simulator, 'package', _android, _detected, 'An app that only an emulator has is installed. The part after `:` is its package name.'),
  ReasonInfo(Threat.simulator, 'build', _android, _detected, 'The build values have a word of an emulator. The part after `:` is the word. It does not decide alone.'),
  ReasonInfo(Threat.simulator, 'generic_brand', _android, _detected, 'The brand and the device name are "generic". It does not decide alone.'),
  ReasonInfo(Threat.simulator, 'generic_fingerprint', _android, _detected, 'The build fingerprint starts with "generic". It does not decide alone.'),
  ReasonInfo(Threat.simulator, 'test_keys', _android, _detected, 'The system is signed with test keys. It does not decide alone.'),
  ReasonInfo(Threat.simulator, 'simulator', _ios, _detected, 'The app runs in the iOS simulator.'),
  ReasonInfo(Threat.simulator, 'win_virtual_machine', _windows, _detected, 'The hardware has the name of a virtual machine. The part after `:` tells which one, for example `hyper_v` or `cloud`. Many honest users have one: a cloud computer, or Windows on a Mac.'),
  ReasonInfo(Threat.simulator, 'win_windows_sandbox', _windows, _detected, 'The account has the name that only the Windows Sandbox uses.'),
  ReasonInfo(Threat.simulator, 'win_hardware_name_unreadable', _windows, _unknown, 'Windows did not give the names of the maker and of the computer.'),
  ReasonInfo(Threat.simulator, 'mac_virtual_machine', _macos, _detected, 'macOS says that it runs in a virtual machine.'),
  ReasonInfo(Threat.simulator, 'mac_vm_state_unavailable', _macos, _unknown, 'macOS did not tell if it runs in a virtual machine.'),
  ReasonInfo(Threat.simulator, 'linux_virtual_machine', _linux, _detected, 'The hardware has the name of a virtual machine. The part after `:` tells which one, for example `kvm` or `cloud`.'),
  ReasonInfo(Threat.simulator, 'linux_wsl', _linux, _detected, 'The app runs in the Linux of Windows (WSL).'),
  ReasonInfo(Threat.simulator, 'linux_no_dmi', _linux, _notSupported, 'The computer has no names of its hardware, as many computers with an ARM processor.'),
  ReasonInfo(Threat.simulator, 'linux_sandbox', _linux, _notSupported, 'The Snap has no right to read the names of the hardware.'),
  ReasonInfo(Threat.simulator, 'linux_dmi_unreadable', _linux, _unknown, 'The names of the hardware could not be read.'),

  ReasonInfo(Threat.appIntegrity, 'package_name', _android, _detected, 'The package name of the app is not in `packageNames`.'),
  ReasonInfo(Threat.appIntegrity, 'signing_certificate', _android, _detected, 'The system says that a certificate outside your list signed the app.'),
  ReasonInfo(Threat.appIntegrity, 'app_file_certificate', _android, _detected, 'The file of the app has a certificate outside your list.'),
  ReasonInfo(Threat.appIntegrity, 'app_file_in_data_folder', _android, _detected, 'The app runs from a file in its own folder, not from the file that the system installed.'),
  ReasonInfo(Threat.appIntegrity, 'attested_package_name', _android, _detected, 'The system wrote the name of another app into the key attestation.'),
  ReasonInfo(Threat.appIntegrity, 'attested_certificate', _android, _detected, 'The key attestation has a certificate that is not in your list and not in the history of the installed app.'),
  ReasonInfo(Threat.appIntegrity, 'bad_hash_configuration', _android, _unknown, 'A value of `signingCertificateHashes` is not a SHA-256 hash.'),
  ReasonInfo(Threat.appIntegrity, 'signing_certificate_unreadable', _android, _unknown, 'The system gave no certificate of the app.'),
  ReasonInfo(Threat.appIntegrity, 'app_file_certificate_unreadable', _android, _unknown, 'The certificate in the file of the app could not be read.'),
  ReasonInfo(Threat.appIntegrity, 'bundle_identifier', _ios, _detected, 'The bundle identifier of the app is not in `bundleIds`.'),
  ReasonInfo(Threat.appIntegrity, 'team_identifier', _ios, _detected, 'A team outside `teamIds` signed the app.'),
  ReasonInfo(Threat.appIntegrity, 'bad_team_id_configuration', _ios, _unknown, 'A value of `teamIds` does not have the form of a Team ID.'),
  ReasonInfo(Threat.appIntegrity, 'team_identifier_unavailable', _ios, _unknown, 'The Team ID of the app could not be read.'),
  ReasonInfo(Threat.appIntegrity, 'not_configured', _both, _unknown, 'The configuration has no expected value to compare with.'),
  ReasonInfo(Threat.appIntegrity, 'win_other_signer', _windows, _detected, 'The program has a signature of a name that is not in `signers`.'),
  ReasonInfo(Threat.appIntegrity, 'win_other_package', _windows, _detected, 'The app is an MSIX package, and its family name is not in `signers`.'),
  ReasonInfo(Threat.appIntegrity, 'win_not_signed', _windows, _detected, 'The program has no signature. Each app has none after `flutter build windows`.'),
  ReasonInfo(Threat.appIntegrity, 'win_signature_broken', _windows, _detected, 'The program is not as signed: it is damaged or changed.'),
  ReasonInfo(Threat.appIntegrity, 'win_only_exe_checked', _windows, null, 'Information in a `clean` result: only the `.exe` was checked. The signature does not cover your Dart code (`data\\app.so`), the libraries and the assets.'),
  ReasonInfo(Threat.appIntegrity, 'win_not_configured', _windows, _notSupported, '`signers` is empty, so there is nothing to compare.'),
  ReasonInfo(Threat.appIntegrity, 'win_root_missing', _windows, _unknown, 'This computer does not trust the certificate, so the name in it proves nothing. The name is a permitted one, or could not be read.'),
  ReasonInfo(Threat.appIntegrity, 'win_signer_unreadable', _windows, _unknown, 'Windows gave another status, for example for a certificate that ended and has no time stamp. Or the app is an MSIX package, and its program is not in the folder of the package.'),
  ReasonInfo(Threat.appIntegrity, 'linux_other_package', _linux, _detected, 'The name of the Flatpak or of the Snap is not in `packageNames`.'),
  ReasonInfo(Threat.appIntegrity, 'linux_not_configured', _linux, _notSupported, '`packageNames` is empty, or the app is not a Flatpak or a Snap.'),
  ReasonInfo(Threat.appIntegrity, 'linux_package_unreadable', _linux, _unknown, 'The app is a Flatpak or a Snap, but its name could not be read.'),
  ReasonInfo(Threat.appIntegrity, 'mac_signature_mismatch', _macos, _detected, 'Another team signed the app, or it has no signature of Apple, or its identifier is not in `bundleIds`. A build on your own computer also gives it.'),
  ReasonInfo(Threat.appIntegrity, 'mac_development_build', _macos, _detected, 'A permitted team signed the app, but with a certificate for development.'),
  ReasonInfo(Threat.appIntegrity, 'mac_code_invalid', _macos, _detected, 'macOS says that the running code is no longer valid.'),
  ReasonInfo(Threat.appIntegrity, 'mac_debug_entitlement', _macos, _detected, 'The entitlement `com.apple.security.get-task-allow` permits a debugger. A mistake of the release.'),
  ReasonInfo(Threat.appIntegrity, 'mac_library_validation_off', _macos, _detected, 'The entitlement `com.apple.security.cs.disable-library-validation` permits libraries of other teams. An app with foreign plugins needs it: then put this key in `ignoredReasons`.'),
  ReasonInfo(Threat.appIntegrity, 'mac_hardened_runtime_off', _macos, _detected, 'The app has a Developer ID signature with no Hardened Runtime. A mistake of the release.'),
  ReasonInfo(Threat.appIntegrity, 'mac_files_changed', _macos, _detected, 'Only with `checkFiles`: the Dart code or an asset is not as signed, two times with one minute or more between. The app files are damaged or changed.'),
  ReasonInfo(Threat.appIntegrity, 'mac_not_configured', _macos, _notSupported, '`teamIds` is empty, so there is nothing to compare.'),
  ReasonInfo(Threat.appIntegrity, 'mac_bad_configuration', _macos, _unknown, 'A value of `teamIds` or `bundleIds` has a wrong form.'),
  ReasonInfo(Threat.appIntegrity, 'mac_changed_while_running', _macos, _unknown, 'The files of the app are not the ones of the running program, for example after an update.'),
  ReasonInfo(Threat.appIntegrity, 'mac_code_not_found', _macos, _unknown, 'macOS did not find the code of the app.'),
  ReasonInfo(Threat.appIntegrity, 'mac_signing_info_unreadable', _macos, _unknown, 'The settings of the signature could not be read.'),
  ReasonInfo(Threat.appIntegrity, 'mac_team_unavailable', _macos, _unknown, 'Apple signed this copy for its store, and the signature does not name the team.'),
  ReasonInfo(Threat.appIntegrity, 'mac_signature_status', _macos, _unknown, 'macOS gave a status that proves nothing. The part after `:` is its number.'),
  ReasonInfo(Threat.appIntegrity, 'mac_file_check_again', _macos, _unknown, 'Only with `checkFiles`: the first look found a difference. A scan one minute later or more decides.'),
  ReasonInfo(Threat.appIntegrity, 'mac_trust_unavailable', _macos, _unknown, 'Only with `checkFiles`: macOS could not check the signature of the program, so its answer about the files proves nothing.'),
  ReasonInfo(Threat.appIntegrity, 'mac_files_store_copy', _macos, _unknown, 'Only with `checkFiles`: a copy from the App Store or TestFlight. The package does not check its files, because no such copy was tested.'),
  ReasonInfo(Threat.appIntegrity, 'mac_files_unreadable', _macos, _unknown, 'Only with `checkFiles`: the files could not be compared in half of `scanTimeout`, or a new file is there. The part after `:` is the number of macOS.'),
  ReasonInfo(Threat.appIntegrity, 'web_other_address', _web, _detected, 'The address of the page is not in `allowedOrigins`. The part after `:` is the address.'),
  ReasonInfo(Threat.appIntegrity, 'web_translated_page', _web, _detected, 'Google Translate shows the page under its own address.'),
  ReasonInfo(Threat.appIntegrity, 'web_company_proxy', _web, _detected, 'Microsoft Defender for Cloud Apps shows the page under its own address. A company sets this for its workers.'),
  ReasonInfo(Threat.appIntegrity, 'web_framed', _web, _detected, 'A site that is not in `allowedFrameOrigins` shows the page in a frame. The part after `:` is its address, `null` when it hides it. An old browser gives no address.'),
  ReasonInfo(Threat.appIntegrity, 'web_not_configured', _web, _notSupported, '`allowedOrigins` is empty and `allowedFrameOrigins` is null, so there is nothing to compare.'),
  ReasonInfo(Threat.appIntegrity, 'web_page_not_readable', _web, _unknown, 'The browser gave no address of the page.'),
  ReasonInfo(Threat.appIntegrity, 'web_address_hidden', _web, _unknown, 'The page has no web address of its own, for example in a frame with the `sandbox` attribute.'),
  ReasonInfo(Threat.appIntegrity, 'web_bad_address_configuration', _web, _unknown, 'A value of `allowedOrigins` or `allowedFrameOrigins` is not a full address, for example `https://app.example.com`.'),
  ReasonInfo(Threat.appIntegrity, 'web_frame_not_readable', _web, _unknown, 'The browser did not tell which site shows the page in a frame.'),

  ReasonInfo(Threat.unofficialStore, 'installer', _android, _detected, 'An installer outside your list installed the app. The part after `:` is its package name.'),
  ReasonInfo(Threat.unofficialStore, 'installer_unknown', _android, _detected, 'The system knows no installer of the app.'),
  ReasonInfo(Threat.unofficialStore, 'installer_of_record_only', _android, _detected, 'The installer is only a written name. The app that really did the installation is not known.'),
  ReasonInfo(Threat.unofficialStore, 'provisioning_profile', _ios, _detected, 'The app has a provisioning profile, which an app from the App Store does not have.'),
  ReasonInfo(Threat.unofficialStore, 'marketplace', _ios, _detected, 'The app is from a marketplace outside your list. The part after `:` is its identifier.'),
  ReasonInfo(Threat.unofficialStore, 'other_distribution', _ios, _detected, 'The system says that the app is from no store.'),
  ReasonInfo(Threat.unofficialStore, 'web_or_new_distribution', _ios, _detected, 'The app is from a web site, or from a source that the package does not know yet.'),
  ReasonInfo(Threat.unofficialStore, 'app_store', _ios, CheckState.clean, 'The app is from the App Store.'),
  ReasonInfo(Threat.unofficialStore, 'testflight', _ios, CheckState.clean, 'The app is from TestFlight.'),
  ReasonInfo(Threat.unofficialStore, 'ios_app_on_mac', _ios, null, 'The app runs on a Mac. The other reason tells the source.'),
  ReasonInfo(Threat.unofficialStore, 'simulator', _ios, _unknown, 'An app in a simulator has no store.'),
  ReasonInfo(Threat.unofficialStore, 'no_store_receipt', _ios, _unknown, 'The app on a Mac has no profile and no store receipt.'),
  ReasonInfo(Threat.unofficialStore, 'distributor_error', _ios, _unknown, 'The system gave an error for the question about the source.'),
  ReasonInfo(Threat.unofficialStore, 'no_answer', _ios, _unknown, 'The system did not answer the question about the source in time.'),
  ReasonInfo(Threat.unofficialStore, 'needs_ios_17_4', _ios, _unknown, 'The system tells the source only from iOS 17.4.'),
  ReasonInfo(Threat.unofficialStore, 'win_source_not_allowed', _windows, _detected, 'The source is not in `allowedSources`. The part after `:` is the kind of `installSource()`, or `no_package` for an app that is not an MSIX package.'),
  ReasonInfo(Threat.unofficialStore, 'win_not_configured', _windows, _notSupported, '`allowedSources` is empty, so there is nothing to compare.'),
  ReasonInfo(Threat.unofficialStore, 'win_source_unreadable', _windows, _unknown, 'Windows gave a source that the package does not know.'),
  ReasonInfo(Threat.unofficialStore, 'mac_source_not_allowed', _macos, _detected, 'The source is not in `allowedSources`. The part after `:` is the kind of `installSource()`.'),
  ReasonInfo(Threat.unofficialStore, 'mac_not_configured', _macos, _notSupported, '`allowedSources` is empty, so there is nothing to compare.'),
  ReasonInfo(Threat.unofficialStore, 'mac_source_unreadable', _macos, _unknown, 'The kind of `installSource()` is `unknown`.'),
  ReasonInfo(Threat.unofficialStore, 'linux_source_not_allowed', _linux, _detected, 'The source is not in `allowedSources`. The part after `:` is the kind of `installSource()`.'),
  ReasonInfo(Threat.unofficialStore, 'linux_not_configured', _linux, _notSupported, '`allowedSources` is empty, so there is nothing to compare.'),
  ReasonInfo(Threat.unofficialStore, 'linux_source_unreadable', _linux, _unknown, 'The app is in none of the known packages, for example in a folder of the user.'),

  ReasonInfo(Threat.obfuscationIssues, 'android_not_obfuscated', _android, _detected, 'The Kotlin and Java code of the build is not obfuscated.'),
  ReasonInfo(Threat.obfuscationIssues, 'dart_not_obfuscated', _dart, _detected, 'The Dart code of the build is not obfuscated.'),
  ReasonInfo(Threat.obfuscationIssues, 'web_names_readable', _web, _detected, 'The build has the real names of the classes in your code. A build with short names gives `notSupported`: that is not obfuscation.'),

  ReasonInfo(Threat.deviceBinding, 'device_key_missing', _both, _detected, 'The app data is here, but the key of the device is not. The data can be from another device.'),
  ReasonInfo(Threat.deviceBinding, 'device_key_changed', _both, _detected, 'The key of the device is not the one that the app data names.'),
  ReasonInfo(Threat.deviceBinding, 'device_key_unavailable', _both, _unknown, 'The key storage of the device gave an error.'),
  ReasonInfo(Threat.deviceBinding, 'marker_folder_unavailable', _ios, _unknown, 'The folder for the marker of the package is not available.'),
  ReasonInfo(Threat.deviceBinding, 'marker_unreadable', _ios, _unknown, 'The marker of the package could not be read.'),
  ReasonInfo(Threat.deviceBinding, 'marker_not_written', _ios, _unknown, 'The marker of the package could not be written.'),
  ReasonInfo(Threat.deviceBinding, 'win_data_from_other_device', _windows, _detected, 'The record in the app data is from another computer.'),
  ReasonInfo(Threat.deviceBinding, 'win_device_record_unreadable', _windows, _unknown, 'The record, its folder or the identifier of the computer could not be read, or the record could not be written.'),
  ReasonInfo(Threat.deviceBinding, 'mac_data_from_other_device', _macos, _detected, 'The record in the app data is from another computer.'),
  ReasonInfo(Threat.deviceBinding, 'mac_device_record_unreadable', _macos, _unknown, 'The record, its folder or the identifier of the computer could not be read, or the record could not be written.'),
  ReasonInfo(Threat.deviceBinding, 'linux_data_from_other_device', _linux, _detected, 'The record in the app data is from another computer.'),
  ReasonInfo(Threat.deviceBinding, 'linux_device_record_unreadable', _linux, _unknown, 'The record, its folder or the identifier of the computer could not be read, or the record could not be written.'),

  ReasonInfo(Threat.secureHardwareNotAvailable, 'key_storage_level_unknown', _android, _unknown,
      'The system does not know if the key is in secure hardware.'),
  ReasonInfo(Threat.secureHardwareNotAvailable, 'software_key_storage', _android, _detected, 'The device keeps keys in software, not in secure hardware.'),
  ReasonInfo(Threat.secureHardwareNotAvailable, 'no_secure_enclave', _ios, _detected, 'The device has no Secure Enclave.'),
  ReasonInfo(Threat.secureHardwareNotAvailable, 'simulator', _ios, _notSupported, 'A simulator has no secure hardware by design.'),

  ReasonInfo(Threat.systemVPN, 'vpn_transport', _android, _detected, 'The network of the app goes through a VPN.'),
  ReasonInfo(Threat.systemVPN, 'network_details_unavailable', _android, _unknown, 'The system gave no details of the network.'),
  ReasonInfo(Threat.systemVPN, 'tunnel_interface', _ios, _detected, 'The network settings have a tunnel. Some system services that are not a VPN also add one.'),
  ReasonInfo(Threat.systemVPN, 'proxy_settings_unavailable', _ios, _unknown, 'The system gave no network settings.'),
  ReasonInfo(Threat.systemVPN, 'win_vpn_route', _windows, _detected, 'The traffic to the internet goes through the adapter of a VPN. A PPPoE connection at home also gives it.'),
  ReasonInfo(Threat.systemVPN, 'win_no_route', _windows, _unknown, 'The computer has no way to the internet.'),
  ReasonInfo(Threat.systemVPN, 'win_route_unreadable', _windows, _unknown, 'Windows did not tell which adapter the traffic uses.'),
  ReasonInfo(Threat.systemVPN, 'mac_vpn_route', _macos, _detected, 'The main network interface is a tunnel. A PPPoE connection at home probably also gives it.'),
  ReasonInfo(Threat.systemVPN, 'mac_no_route', _macos, _unknown, 'The Mac has no main network interface, for example with no network.'),
  ReasonInfo(Threat.systemVPN, 'mac_route_unreadable', _macos, _unknown, 'macOS did not tell the main network interface.'),
  ReasonInfo(Threat.systemVPN, 'linux_vpn_route', _linux, _detected, 'The traffic to the internet goes through WireGuard or a TUN interface.'),
  ReasonInfo(Threat.systemVPN, 'linux_no_route', _linux, _unknown, 'The computer has no way to the internet, or Linux refused the question.'),
  ReasonInfo(Threat.systemVPN, 'linux_route_unreadable', _linux, _unknown, 'The app could not find out which interface the traffic uses.'),

  ReasonInfo(Threat.proxy, 'system_proxy', _android, _detected, 'The network has a proxy.'),
  ReasonInfo(Threat.proxy, 'user_certificate', _android, _detected, 'The user added a certificate authority to the device.'),
  ReasonInfo(Threat.proxy, 'private_dns_server', _android, _detected, 'The device uses a private DNS server with a fixed name.'),
  ReasonInfo(Threat.proxy, 'user_certificates_unreadable', _android, _unknown, 'The certificates that the user added could not be read.'),
  ReasonInfo(Threat.proxy, 'http_proxy', _ios, _detected, 'The network has an HTTP proxy.'),
  ReasonInfo(Threat.proxy, 'https_proxy', _ios, _detected, 'The network has a proxy for HTTPS.'),
  ReasonInfo(Threat.proxy, 'socks_proxy', _ios, _detected, 'The network has a SOCKS proxy.'),
  ReasonInfo(Threat.proxy, 'automatic_proxy', _ios, _detected, 'The network has a proxy configuration file.'),
  ReasonInfo(Threat.proxy, 'proxy_settings_unavailable', _ios, _unknown, 'The system gave no proxy settings.'),
  ReasonInfo(Threat.proxy, 'win_user_proxy', _windows, _detected, 'The user has a proxy in the settings of Windows. The web client of `dart:io` does not use it.'),
  ReasonInfo(Threat.proxy, 'win_automatic_proxy', _windows, _detected, 'The settings of the user have the address of a proxy script.'),
  ReasonInfo(Threat.proxy, 'win_machine_proxy', _windows, _detected, 'The computer has a proxy for system services (`netsh winhttp`).'),
  ReasonInfo(Threat.proxy, 'win_proxy_variable', _windows, _detected, 'An environment variable such as `HTTPS_PROXY` has a proxy. The web client of `dart:io` can use it.'),
  ReasonInfo(Threat.proxy, 'win_proxy_unreadable', _windows, _unknown, 'Windows did not give the proxy of the computer.'),
  ReasonInfo(Threat.proxy, 'mac_http_proxy', _macos, _detected, 'The network settings have a proxy for HTTP or HTTPS.'),
  ReasonInfo(Threat.proxy, 'mac_socks_proxy', _macos, _detected, 'The network settings have a SOCKS proxy.'),
  ReasonInfo(Threat.proxy, 'mac_automatic_proxy', _macos, _detected, 'The network settings have a proxy script or search for one.'),
  ReasonInfo(Threat.proxy, 'mac_proxy_unreadable', _macos, _unknown, 'macOS gave no proxy settings.'),
  ReasonInfo(Threat.proxy, 'linux_proxy_variable', _linux, _detected, 'An environment variable such as `https_proxy` has a proxy. The proxy setting of the desktop is not read.'),

  ReasonInfo(Threat.unsecureWifi, 'open_network', _both, _detected, 'The Wi-Fi network has no encryption.'),
  ReasonInfo(Threat.unsecureWifi, 'wep_network', _both, _detected, 'The Wi-Fi network uses WEP, which is broken.'),
  ReasonInfo(Threat.unsecureWifi, 'security_type_unavailable', _both, _unknown, 'The system does not tell the security of the Wi-Fi network.'),
  ReasonInfo(Threat.unsecureWifi, 'network_details_unavailable', _android, _unknown, 'The system gave no details of the network.'),
  ReasonInfo(Threat.unsecureWifi, 'needs_android_12', _android, _notSupported, 'The system tells the security of a network only from Android 12.'),
  ReasonInfo(Threat.unsecureWifi, 'wifi_details_unavailable', _ios, _unknown, 'The app has no right to read the Wi-Fi details, or the system gave none.'),
  ReasonInfo(Threat.unsecureWifi, 'needs_ios_15', _ios, _notSupported, 'The system tells the security of a network only from iOS 15.'),
  ReasonInfo(Threat.unsecureWifi, 'mac_open_network', _macos, _detected, 'The Wi-Fi network has no encryption.'),
  ReasonInfo(Threat.unsecureWifi, 'mac_wep_network', _macos, _detected, 'The Wi-Fi network uses WEP, which is broken.'),
  ReasonInfo(Threat.unsecureWifi, 'mac_wifi_unavailable', _macos, _unknown, 'macOS shows no Wi-Fi interface or no network. In the App Sandbox it needs the right `com.apple.security.network.client`.'),

  ReasonInfo(Threat.devMode, 'developer_options', _android, _detected, 'The developer options are on.'),
  ReasonInfo(Threat.devMode, 'developer_options_unreadable', _android, _unknown, 'The setting of the developer options could not be read.'),
  ReasonInfo(Threat.devMode, 'developer_image_mounted', _ios, _detected, 'The developer tools of a computer are mounted on the device.'),
  ReasonInfo(Threat.devMode, 'developer_image_unreadable', _ios, _unknown, 'The folders of the developer tools could not be read.'),
  ReasonInfo(Threat.devMode, 'simulator', _ios, _notSupported, 'The check does not run in a simulator.'),
  ReasonInfo(Threat.devMode, 'ios_app_on_mac', _ios, _notSupported, 'The app runs on a Mac, so the check does not run.'),

  ReasonInfo(Threat.adbEnabled, 'usb_debugging', _android, _detected, 'USB debugging is on.'),
  ReasonInfo(Threat.adbEnabled, 'wireless_debugging', _android, _detected, 'Wireless debugging is on.'),
  ReasonInfo(Threat.adbEnabled, 'usb_debugging_unreadable', _android, _unknown, 'The setting of USB debugging could not be read.'),
  ReasonInfo(Threat.adbEnabled, 'wireless_debugging_unreadable', _android, _unknown, 'The setting of wireless debugging could not be read.'),

  ReasonInfo(Threat.screenshot, 'screenshot_taken', _both, _detected, 'The user took a screenshot of the app.'),
  ReasonInfo(Threat.screenshot, 'needs_android_14', _android, _notSupported, 'The system reports a screenshot only from Android 14.'),

  ReasonInfo(Threat.screenRecording, 'screen_recorded', _android, _detected, 'The app is visible in a recording of the screen.'),
  ReasonInfo(Threat.screenRecording, 'needs_android_15', _android, _notSupported, 'The system reports a recording only from Android 15.'),
  ReasonInfo(Threat.screenRecording, 'screen_captured', _ios, _detected, 'The screen is recorded or mirrored.'),
  ReasonInfo(Threat.screenRecording, 'no_window_scene', _ios, _unknown, 'The app has no window yet, so the state is not known.'),

  ReasonInfo(Threat.ongoingCall, 'audio_mode', _android, _detected, 'The audio system is in a call mode. The part after `:` is the number of the mode.'),
  ReasonInfo(Threat.ongoingCall, 'call_active', _ios, _detected, 'A call is active.'),

  ReasonInfo(Threat.timeSpoofing, 'clock_skew', _both, _detected, 'The clock of the device differs from the trusted time by more than `timeTolerance` plus one minute and the error of the device timer.'),
  ReasonInfo(Threat.timeSpoofing, 'automatic_time_off', _android, null, 'The automatic time is off. It only explains a result and does not make a clean result a threat.'),
  ReasonInfo(Threat.timeSpoofing, 'clock_behind', _allClocks, _detected, 'The device or the app started again after the last trusted time, and the clock is before the earliest time that is possible. An empty battery can also cause it. On desktop and web also with no new start.'),
  ReasonInfo(Threat.timeSpoofing, 'clock_ahead', {..._ios, ..._desktopAndWeb}, _detected, 'iOS: the app started again after the last trusted time, and the clock is too late for the same run of the device and too early for a new one. An empty battery can also cause it. Linux, macOS, Windows: the clock is later than the trusted time and the time since it. Not on web.'),
  ReasonInfo(Threat.timeSpoofing, 'clock_before_build', _android, _detected, 'There is no trusted time, and the clock is more than one day before the build date of the system. An empty battery can also cause it.'),
  ReasonInfo(Threat.timeSpoofing, 'no_trusted_time', _allClocks, _unknown, 'There is no trusted time: the app never called `updateTrustedTime` or `setTrustedTime`, or the saved time was lost.'),
  ReasonInfo(Threat.timeSpoofing, 'same_boot_not_proved', _allClocks, _unknown, 'The clock fits the trusted time, but the check cannot prove that the device did not start again. On iOS this is the normal answer after a restart of the app. On the other systems it needs a boot identifier that the app cannot read.'),
  ReasonInfo(Threat.timeSpoofing, 'not_verified_since_reboot', _allClocks, _unknown, 'The device, or on web the page, started again after the last trusted time, or the check cannot prove that it did not, and the clock is not surely wrong. A right clock and a changed one can then look the same.'),
  ReasonInfo(Threat.timeSpoofing, 'state_not_readable', _allClocks, _unknown, 'The saved trusted time could not be read, for example before the first unlock of the device.'),
  ReasonInfo(Threat.timeSpoofing, 'clock_not_readable', _allClocks, _unknown, 'The clock could not be read in one step, 3 times.'),
  ReasonInfo(Threat.timeSpoofing, 'clock_ahead_not_proved', _desktopAndWeb, _unknown, 'Web only: the clock is later than expected, but the computer can also have slept. The timer of a browser can stop in sleep.'),

  ReasonInfo(Threat.locationSpoofing, 'mock_location', _android, _detected, 'The system marks a recent location as a mock location.'),
  ReasonInfo(Threat.locationSpoofing, 'mock_app_selected', _android, _detected, 'An app is selected as the mock location app. The part after `:` is its package name.'),
  ReasonInfo(Threat.locationSpoofing, 'location_creation_time_invalid', _android, _detected, 'A location has a creation time that the system does not give.'),
  ReasonInfo(Threat.locationSpoofing, 'location_class_hooked', _both, _detected, 'The location classes in the app are changed.'),
  ReasonInfo(Threat.locationSpoofing, 'location_method_native', _android, _detected, 'A method of the location class is native, as a hook makes it.'),
  ReasonInfo(Threat.locationSpoofing, 'satellite_provider_replaced', _android, _detected, 'The satellite location provider is not the one of the device.'),
  ReasonInfo(Threat.locationSpoofing, 'location_service_replaced', _android, _detected, 'The connection to the location service of the system is replaced in the app.'),
  ReasonInfo(Threat.locationSpoofing, 'passive_provider_missing', _android, _detected, 'The list of location providers misses one that each device has.'),
  ReasonInfo(Threat.locationSpoofing, 'mock_app_setting_unreadable', _android, _unknown, 'The setting of the mock location app, or the full list of the apps, could not be read.'),
  ReasonInfo(Threat.locationSpoofing, 'location_service_unreadable', _android, _unknown, 'The connection to the location service could not be read.'),
  ReasonInfo(Threat.locationSpoofing, 'simulated_location', _ios, _detected, 'The system marks the location as made by software.'),
  ReasonInfo(Threat.locationSpoofing, 'simulated_values', _ios, _detected, 'The location has the fixed values of a simulated location.'),
  ReasonInfo(Threat.locationSpoofing, 'accessory_location', _ios, _detected, 'An accessory gave the location. Only with `accessoryLocationIsThreat`.'),
  ReasonInfo(Threat.locationSpoofing, 'no_location_permission', _both, _unknown, 'The app has no location permission, so no location could be read.'),
  ReasonInfo(Threat.locationSpoofing, 'no_recent_location', _both, _unknown, 'The system holds no recent location.'),

  ReasonInfo(Threat.automation, 'monkey', _android, _detected, 'The test tool Monkey controls the device.'),
  ReasonInfo(Threat.automation, 'test_harness', _android, _detected, 'The device is in the test harness mode.'),
  ReasonInfo(Threat.automation, 'package', _android, _detected, 'An app of the test tool Appium is installed. The part after `:` is its package name.'),
  ReasonInfo(Threat.automation, 'test_configuration', _ios, _detected, 'The app was started with a test configuration of Xcode.'),
  ReasonInfo(Threat.automation, 'test_library', _ios, _detected, 'A test library of Xcode is loaded in the app.'),
  ReasonInfo(Threat.automation, 'web_driver', _web, _detected, 'The browser says that software controls it (`navigator.webdriver`). A test tool can hide this.'),
  ReasonInfo(Threat.automation, 'web_driver_names', _web, _detected, 'The page has the names that the test tool ChromeDriver puts in each page.'),
  ReasonInfo(Threat.automation, 'web_headless', _web, _detected, 'The browser says that it is Chrome with no window.'),
  ReasonInfo(Threat.automation, 'web_automation_not_readable', _web, _unknown, 'The browser gave no answer about its automation or its name.'),
  ReasonInfo(Threat.automation, 'web_automation_not_proved', _web, _notSupported, 'The browser shows no sign. That proves nothing, so the result is not `clean`.'),

  ReasonInfo(Threat.riskyAccessibilityService, 'service', _android, _detected, 'A service that is not an assistive tool can read, picture or control the screen. The part after `:` is its name.'),
  ReasonInfo(Threat.riskyAccessibilityService, 'input_service', _android, _detected, 'A service that is not an assistive tool gets the pressed keys or the typed text. The part after `:` is its name.'),
  ReasonInfo(Threat.riskyAccessibilityService, 'service_not_listed', _android, _detected, 'A service is on in the settings, but the system leaves it out of its list. The part after `:` is its name.'),
  ReasonInfo(Threat.riskyAccessibilityService, 'no_accessibility_manager', _android, _unknown, 'The device has no accessibility manager.'),
  ReasonInfo(Threat.riskyAccessibilityService, 'service_setting_unreadable', _android, _unknown, 'The setting with the active services could not be read.'),
  ReasonInfo(Threat.riskyAccessibilityService, 'bad_hash_configuration', _android, _unknown, 'A hash of `acceptedApps` is not a SHA-256 hash.'),
  ReasonInfo(Threat.riskyAccessibilityService, 'accepted_app_certificate_unreadable', _android, _unknown, 'The certificate of an app of `acceptedApps` could not be read.'),

  ReasonInfo(Threat.bootloader, 'verified_boot_*', _android, _detected, 'The start check of the system is not "green". The end of the key is the value of the device: `yellow`, `orange` or `red`.'),
  ReasonInfo(Threat.bootloader, 'flash_unlocked', _android, _detected, 'The system says that the bootloader is not locked.'),
  ReasonInfo(Threat.bootloader, 'device_state_unlocked', _android, _detected, 'The system says that the device is unlocked.'),
  ReasonInfo(Threat.bootloader, 'attested_bootloader_unlocked', _android, _detected, 'The key attestation says that the bootloader is not locked.'),
  ReasonInfo(Threat.bootloader, 'attested_boot_self_signed', _android, _detected, 'The key attestation says that the device started a system with another key.'),
  ReasonInfo(Threat.bootloader, 'attested_boot_unverified', _android, _detected, 'The key attestation says that the device did not verify the system at the start.'),
  ReasonInfo(Threat.bootloader, 'attested_boot_failed', _android, _detected, 'The key attestation says that the start check of the system failed.'),
  ReasonInfo(Threat.bootloader, 'attested_boot_unknown_state', _android, _detected, 'The key attestation gives a start state that the package does not know.'),
  ReasonInfo(Threat.bootloader, 'boot_hash_mismatch', _android, _detected, 'The hash of the started system is not the same in the system values and in the key attestation.'),
  ReasonInfo(Threat.bootloader, 'boot_hash_of_nothing', _android, _detected, 'The system value for the hash of the started system is the hash of no data.'),
  ReasonInfo(Threat.bootloader, 'boot_state_unreadable', _android, _unknown, 'The device gave no start state and no key attestation.'),
  ReasonInfo(Threat.bootloader, 'boot_key_unreadable', _android, _unknown, 'The device gave no key attestation to compare with `trustedBootKeys`.'),
  ReasonInfo(Threat.bootloader, 'bad_hash_configuration', _android, _unknown, 'A value of `trustedBootKeys` is not a SHA-256 hash.'),
  ReasonInfo(Threat.bootloader, 'server_side_only', _ios, _notSupported, 'Only a server can verify this on iOS.'),
  ReasonInfo(Threat.bootloader, 'win_test_signing', _windows, _detected, 'Windows permits drivers with a test signature. A developer of drivers needs it.'),
  ReasonInfo(Threat.bootloader, 'win_kernel_debugger', _windows, _detected, 'Windows says that a kernel debugger is attached.'),
  ReasonInfo(Threat.bootloader, 'win_code_integrity_off', _windows, _detected, 'Windows does not test the signatures of drivers.'),
  ReasonInfo(Threat.bootloader, 'win_boot_state_unreadable', _windows, _unknown, 'Windows did not tell how it tests signatures.'),

  ReasonInfo(Threat.passcode, 'no_screen_lock', _android, _detected, 'The device has no secure screen lock.'),
  ReasonInfo(Threat.passcode, 'keyguard_unavailable', _android, _unknown, 'The system gave no information about the screen lock.'),
  ReasonInfo(Threat.passcode, 'no_secure_lock_screen_feature', _android, _notSupported, 'The device has no screen lock function, for example a TV.'),
  ReasonInfo(Threat.passcode, 'no_passcode', _ios, _detected, 'The device has no passcode.'),
  ReasonInfo(Threat.passcode, 'passcode_state_unavailable', _ios, _unknown, 'The system did not tell if the device has a passcode.'),
  ReasonInfo(Threat.passcode, 'mac_no_password', _macos, _detected, 'The account of the user has no password.'),
  ReasonInfo(Threat.passcode, 'mac_password_state_unavailable', _macos, _unknown, 'macOS did not tell if the account has a password.'),

  ReasonInfo(Threat.appReinstalled, 'vendor_identifier_changed', _ios, _detected, 'The vendor identifier of the device is not the stored one.'),
  ReasonInfo(Threat.appReinstalled, 'vendor_identifier_unavailable', _ios, _unknown, 'The system gave no vendor identifier, for example before the first unlock.'),
  ReasonInfo(Threat.appReinstalled, 'stored_identifier_unavailable', _ios, _unknown, 'The stored identifier could not be read.'),
  ReasonInfo(Threat.appReinstalled, 'identifier_not_stored', _ios, _unknown, 'The identifier could not be stored.'),

  ReasonInfo(Threat.multiInstance, 'data_folder_outside_app', _android, _detected, 'The data folder is not the one that the system gives to the app.'),
  ReasonInfo(Threat.multiInstance, 'app_file_inside_other_app', _android, _detected, 'The file of the app is in the private data of an app.'),
  ReasonInfo(Threat.multiInstance, 'app_code_inside_other_app', _android, _detected, 'The app loaded its code from the private data of an app.'),
  ReasonInfo(Threat.multiInstance, 'user_id_of_other_app', _android, _detected, 'The process has the user id of another app.'),
  ReasonInfo(Threat.multiInstance, 'clone_or_private_profile', _android, _detected, 'The app runs in a clone profile or in the private space.'),
  ReasonInfo(Threat.multiInstance, 'host_screen_starter', _android, _detected, 'A class of another app starts the screens. The part after `:` is its name.'),
  ReasonInfo(Threat.multiInstance, 'host_environment_variable', _android, _detected, 'The process has an environment variable of a common cloning app.'),
  ReasonInfo(Threat.multiInstance, 'loaded_files_unreadable', _android, _unknown, 'The list of loaded files could not be read.'),
  ReasonInfo(Threat.multiInstance, 'user_id_owners_unreadable', _android, _unknown, 'The system did not tell which app has the user id.'),
  ReasonInfo(Threat.multiInstance, 'screen_starter_unreadable', _android, _unknown, 'The class that starts the screens could not be read.'),
  ReasonInfo(Threat.multiInstance, 'data_folder_inside_other_app', _ios, _detected, 'The data folder of the app is inside the folder of another app.'),
  ReasonInfo(Threat.multiInstance, 'main_program_is_library', _ios, _detected, 'The program of the app was changed to a library, as a host app does to run it.'),
  ReasonInfo(Threat.multiInstance, 'data_folder_unknown_form', _ios, _unknown, 'The path of the data folder has a form that the package does not know.'),
  ReasonInfo(Threat.multiInstance, 'main_program_unreadable', _ios, _unknown, 'The header of the program of the app could not be read.'),
  ReasonInfo(Threat.multiInstance, 'simulator', _ios, _notSupported, 'A simulator uses other folders, so the check does not run.'),
  ReasonInfo(Threat.multiInstance, 'ios_app_on_mac', _ios, _notSupported, 'The app runs on a Mac, so the check does not run.'),

  ReasonInfo(Threat.malware, 'blocked_app', _android, _detected, 'An app of `blockedPackageNames` is installed. The part after `:` is its package name.'),
  ReasonInfo(Threat.malware, 'watched_app', _android, _detected, 'An app of `watchedPackageNames` is installed. The part after `:` is its package name.'),
  ReasonInfo(Threat.malware, 'blocked_signer', _android, _detected, 'A certificate of `blockedSigningCertificateHashes` signed an installed app. The part after `:` is its package name.'),
  ReasonInfo(Threat.malware, 'risky_permissions_granted', _android, _detected, 'An app has all permissions of a set of `riskyPermissionSets`. The part after `:` is its package name.'),
  ReasonInfo(Threat.malware, 'risky_permissions', _android, _detected, 'An app requests all permissions of a set, but does not have all of them. The part after `:` is its package name.'),
  ReasonInfo(Threat.malware, 'not_configured', _android, _unknown, 'The configuration names no unsafe app.'),
  ReasonInfo(Threat.malware, 'bad_hash_configuration', _android, _unknown, 'A hash of `blockedSigningCertificateHashes` or `acceptedApps` is not a SHA-256 hash.'),
  ReasonInfo(Threat.malware, 'accepted_app_certificate_unreadable', _android, _unknown, 'The certificate of an app of `acceptedApps` could not be read.'),
  ReasonInfo(Threat.malware, 'no_visible_apps', _android, _unknown, 'The system shows no other app to your app.'),
  ReasonInfo(Threat.malware, 'app_list_unreadable', _android, _unknown, 'The list of the installed apps could not be read.'),
  ReasonInfo(Threat.malware, 'app_list_incomplete', _android, _unknown, 'The system did not give all apps of the list.'),
  ReasonInfo(Threat.malware, 'win_watched_program', _windows, _detected, 'A program of `watchedPrograms` runs. The part after `:` is the name in your list.'),
  ReasonInfo(Threat.malware, 'win_not_configured', _windows, _notSupported, '`watchedPrograms` is empty, so there is nothing to look for.'),
  ReasonInfo(Threat.malware, 'win_app_container', _windows, _notSupported, 'The app runs in an AppContainer, where Windows does not show the other programs.'),
  ReasonInfo(Threat.malware, 'win_program_list_unreadable', _windows, _unknown, 'Windows did not give the full list of the programs.'),
  ReasonInfo(Threat.malware, 'mac_watched_program', _macos, _detected, 'A program of `watchedPrograms` runs. The part after `:` is the identifier in your list.'),
  ReasonInfo(Threat.malware, 'mac_not_configured', _macos, _notSupported, '`watchedPrograms` is empty, so there is nothing to look for.'),
  ReasonInfo(Threat.malware, 'mac_program_list_unreadable', _macos, _unknown, 'macOS did not tell which programs run.'),
];
