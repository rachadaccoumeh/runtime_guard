# Reasons

Each reason that a check can give. The key is the part of a reason before the first `:`. Use it in
`reasonStrengths` and `ignoredReasons`, and for your log: `ThreatResult.reasonKeys` has only the keys, with
no name of another app.

The strength is the default one. It counts only for a `detected` result, so the other reasons have none.
A reason with the state "each" only adds information to a result.

This page is made from `lib/src/reason_table.dart`. To make it again:
`flutter test --update-goldens test/reason_table_test.dart`.

## Each check

| Key | Platform | State | Strength | Meaning |
|---|---|---|---|---|
| `error` | Android | unknown |  | The check stopped with an error. The part after `:` is the type of the error. |
| `platform_error` | all | unknown |  | The call to the platform side failed, or its answer cannot be read. |
| `native_side_missing` | all | unknown |  | The native code of the package did not answer. A tool removed it, or the Flutter engine has no registered plugins, or the call came too early or too late. |
| `scan_timeout` | all | unknown |  | The check was not ready after `scanTimeout`. |
| `platform_not_supported` | all | notSupported |  | The package has no such check on this system, or the configuration of the system does not select it. Not on Android and iOS. `timeSpoofing` gives it until the first trusted time. |
| `not_available` | Android, iOS | notSupported |  | The package has no such check on this platform. |
| `live_event_only` | Android, iOS | notSupported |  | A scan cannot read this threat. Only a live listener reports it. |
| `no_live_listener` | Android | notSupported |  | The package has no live listener for this threat. |
| `no_activity` | Android | unknown |  | The app has no screen now, so the live listener watches nothing. A screenshot never gives this reason. |

## `privilegedAccess`

| Key | Platform | State | Strength | Meaning |
|---|---|---|---|---|
| `su_binary` | Android | detected | strong | The program `su`, which gives root access, is in a usual folder. |
| `magisk_binary` | Android | detected | strong | The program `magisk` is in a usual folder. |
| `root_mount` | Android | detected | strong | The mount table shows a mount of a root tool. |
| `module_mount` | Android | detected | strong | A module of a root tool replaces a file of the system. |
| `system_services_replaced` | Android | detected | strong | A mount covers the file with the system services. |
| `system_certificates_replaced` | Android | detected | weak | A mount covers a folder with the certificate authorities of the system, or a file in it. |
| `ro_debuggable` | Android | detected | strong | The system build permits to debug each app. |
| `ro_secure_off` | Android | detected | strong | The system build gives root access to `adb`. |
| `package` | Android | detected | strong | The app of a root tool is installed. The part after `:` is its package name. |
| `test_keys` | Android | detected | weak | The system is signed with test keys, as a custom system build is. |
| `mount_tables_unreadable` | Android | unknown |  | The mount tables could not be read. |
| `path` | iOS | detected | strong | A file or a folder of a jailbreak exists. The part after `:` is its path. |
| `preboot_bootstrap` | iOS | detected | strong | The folder of a rootless jailbreak is on the preboot volume. |
| `roothide_link` | iOS | detected | strong | A link of a jailbreak that hides itself exists. |
| `hider_class` | iOS | detected | strong | A tool that hides a jailbreak is loaded in the app. The part after `:` is its class. |
| `sandbox_write` | iOS | detected | strong | The app can write outside its own folder. |
| `url_scheme` | iOS | detected | weak | An installed app opens the links of a jailbreak tool. The part after `:` is the scheme. |
| `rootless_link` | iOS | detected | weak | The link `/var/jb` exists. It can stay after a jailbreak is removed. |
| `simulator` | iOS | notSupported |  | A simulator shows the files of the Mac, so the check does not run. |
| `ios_app_on_mac` | iOS | notSupported |  | The app runs on a Mac, so the check does not run. |
| `win_process_elevated` | Windows | detected | weak | The app runs with administrator rights. Somebody started it with "Run as administrator", or the account always gives these rights. |
| `win_token_unreadable` | Windows | unknown |  | Windows did not tell the rights of the app. |
| `mac_running_as_root` | macOS | detected | weak | The app runs as the root user. |
| `mac_boot_argument` | macOS | detected | weak | macOS started with an argument that turns off a test of signatures. The part after `:` is its name. |
| `mac_sip_debug_off` | macOS | detected | weak | Only in a build with `RUNTIME_GUARD_SIP`: System Integrity Protection permits a debugger in each program. |
| `mac_sip_partial` | macOS | detected | weak | Only in a build with `RUNTIME_GUARD_SIP`: another part of System Integrity Protection is off. |
| `mac_sip_not_checked` | macOS | each | weak | Information in a `clean` result: the package did not read if System Integrity Protection is on. Apple has no public function for it. |
| `mac_boot_arguments_unreadable` | macOS | unknown |  | macOS did not tell its start arguments. |
| `linux_runs_as_root` | Linux | detected | weak | The app runs as the root user of the computer, for example with `sudo`. |
| `linux_status_unreadable` | Linux | unknown |  | The user of the app could not be read. |

## `hooks`

| Key | Platform | State | Strength | Meaning |
|---|---|---|---|---|
| `frida_memory_marker` | Android | detected | strong | The memory of the app has a text of Frida. |
| `frida_marker_in_app_file` | Android | detected | strong | A text of Frida is only in a file of the app itself. |
| `frida_thread` | Android | detected | strong | A thread of the app has a name that Frida uses. |
| `frida_library` | Android | detected | strong | A library of Frida is loaded in the app. |
| `frida_pipe` | Android | detected | strong | The app has an open pipe that Frida uses to enter an app. |
| `hook_framework_library` | Android | detected | strong | A library of a hook framework, for example Zygisk or LSPosed, is loaded in the app. |
| `unnamed_executable_memory` | Android | detected | strong | The app has executable memory from a memory file with no name, as some versions of LSPosed make it. |
| `runtime_compiler_replaced` | Android | detected | strong | A mount covers the compiler of the Android runtime. |
| `xposed_bridge_class` | Android | detected | strong | The app can load a class of the Xposed framework. |
| `library_count_mismatch` | Android | detected | weak | The library list of the system loader is shorter than its own counters say. |
| `library_from_memory_file` | Android | detected | weak | A loaded library has its code in a memory file and not in a file on disk. |
| `library_outside_loader` | Android | detected | weak | Executable memory looks like a library that the system loader does not know. |
| `system_code_changed` | Android, iOS | detected | weak | Android: the code of a system library in memory is not the code of its file. iOS: the code of a system function is a changed private copy. The part after `:` is the library or the function. |
| `threads_unreadable` | Android | unknown |  | The threads of the app could not be read. |
| `memory_map_unreadable` | Android | unknown |  | The memory map of the app could not be read. |
| `descriptors_unreadable` | Android | unknown |  | The open files of the app could not be read. |
| `mount_table_unreadable` | Android | unknown |  | The mount table could not be read. |
| `native_library_not_loaded` | Android | unknown |  | The native library of the package did not load, so a part of the check did not run. |
| `library` | iOS | detected | strong | A loaded library has the name of a hook tool. The part after `:` is its file name. |
| `hider_class` | iOS | detected | strong | A tool that hides a jailbreak is loaded in the app. The part after `:` is its class. |
| `untrusted_location` | iOS | detected | strong | A loaded library is not from the system and not from the app. The part after `:` is its file name. |
| `loose_library` | iOS | detected | weak | A loaded library of the app is not in a framework, as a tool that changes an app adds it. The part after `:` is its file name. |
| `security_function_replaced` | iOS | detected | weak | A call of a security function does not go to the system. The part after `:` is the name of the function. Release builds only. |
| `win_tool_library` | Windows | detected | weak | A library in the app has a file name of Frida. The part after `:` is this name. |
| `win_unlisted_library` | Windows | detected | weak | The memory of the app has code with the header of a Windows library that Windows did not load. Frida enters a running app this way. The part after `:` is the name in the library, when it has one. A security program or a copy protection can be the honest cause. |
| `win_library_list_unreadable` | Windows | unknown |  | Windows did not give the list of the libraries or of the memory of the app. |
| `mac_hook_tool` | macOS | detected | weak | A library in the app has a file name of Frida. The part after `:` is this name. `allowedLibraries` does not permit it. |
| `mac_library_outside_app` | macOS | detected | weak | A library in the app is not from the app, not from macOS and not in `allowedLibraries`. The part after `:` is its file name. An audio plug-in, an input method or a printer driver can be the honest cause. |
| `mac_unnamed_executable_memory` | macOS | detected | weak | The app has code in its memory that belongs to no file. Only in a release build on Apple silicon. An app with its own script compiler also has it. |
| `mac_library_insert_variable` | macOS | detected | weak | Somebody started the app with `DYLD_INSERT_LIBRARIES`, which puts a library into it. With the Hardened Runtime, macOS ignores and removes this value. |
| `mac_library_list_unreadable` | macOS | unknown |  | macOS did not give the full list of the code in the memory of the app. |
| `linux_hook_library` | Linux | detected | weak | A library in the app has a file name of Frida. The part after `:` is this name. |
| `linux_hook_thread` | Linux | detected | weak | A thread of the app has a name that Frida uses. The part after `:` is this name. |
| `linux_maps_unreadable` | Linux | unknown |  | The list of the libraries in the app could not be read. |
| `linux_threads_unreadable` | Linux | unknown |  | The threads of the app could not be read. |

## `debug`

| Key | Platform | State | Strength | Meaning |
|---|---|---|---|---|
| `jdwp` | Android | detected | strong | A Java debugger is connected, or the app waits for one. |
| `debuggable_flag` | Android | detected | strong | The build of the app permits a debugger. |
| `tracer_pid` | Android | detected | strong | Another process traces the app. |
| `process_status_unreadable` | Android | unknown |  | The process status of the app could not be read. |
| `traced` | iOS | detected | strong | A debugger traces the app. |
| `process_info_unavailable` | iOS | unknown |  | The system gave no process information. |
| `win_debugger` | Windows | detected | weak | A debugger is attached to the app. |
| `mac_traced` | macOS | detected | weak | A debugger is attached to the app. |
| `mac_was_debugged` | macOS | detected | weak | A debugger was attached to this run of the app. The mark stays until the app ends. An app that itself debugs another program also gets it. |
| `mac_process_info_unavailable` | macOS | unknown |  | macOS did not tell if a debugger is or was attached. |
| `linux_tracer` | Linux | detected | weak | Another process traces the app, for example a debugger. |
| `linux_tracer_hidden_by_sandbox` | Linux | notSupported |  | A Flatpak, a container or a Snap does not show the app who traces it. |
| `linux_status_unreadable` | Linux | unknown |  | The process status of the app could not be read. |
| `linux_namespace_unreadable` | Linux | unknown |  | No tracer was found, but the app could not read if a container hides it. |
| `web_debug_build` | web | detected | weak | The page is a debug or profile build. The check cannot see the developer tools of a browser, so a release build gives `notSupported`. |

## `simulator`

| Key | Platform | State | Strength | Meaning |
|---|---|---|---|---|
| `emulator_device_file` | Android | detected | strong | A file of the Android emulator or of Genymotion exists. |
| `app_player_file` | Android | detected | strong | A file of an app player exists. The part after `:` is its path. |
| `app_player_property` | Android | detected | strong | A system property of an app player is set. The part after `:` is its name. |
| `cloud_phone_property` | Android | detected | strong | A system property of a cloud phone is set. The part after `:` is its name. |
| `computer_player_feature` | Android | detected | strong | The app runs in Google Play Games on a computer. |
| `qemu_property` | Android | detected | strong | The system says that it runs in the QEMU emulator. |
| `emulated_graphics` | Android | detected | strong | The graphics driver is the one of the emulator. |
| `hardware` | Android | detected | strong | The hardware name is the one of an emulator. The part after `:` is the name. |
| `manufacturer` | Android | detected | strong | The manufacturer is Genymotion. |
| `package` | Android | detected | strong | An app that only an emulator has is installed. The part after `:` is its package name. |
| `build` | Android | detected | strong | The build values have a word of an emulator. The part after `:` is the word. It does not decide alone. |
| `generic_brand` | Android | detected | strong | The brand and the device name are "generic". It does not decide alone. |
| `generic_fingerprint` | Android | detected | strong | The build fingerprint starts with "generic". It does not decide alone. |
| `test_keys` | Android | detected | strong | The system is signed with test keys. It does not decide alone. |
| `simulator` | iOS | detected | strong | The app runs in the iOS simulator. |
| `win_virtual_machine` | Windows | detected | weak | The hardware has the name of a virtual machine. The part after `:` tells which one, for example `hyper_v` or `cloud`. Many honest users have one: a cloud computer, or Windows on a Mac. |
| `win_windows_sandbox` | Windows | detected | weak | The account has the name that only the Windows Sandbox uses. |
| `win_hardware_name_unreadable` | Windows | unknown |  | Windows did not give the names of the maker and of the computer. |
| `mac_virtual_machine` | macOS | detected | weak | macOS says that it runs in a virtual machine. |
| `mac_vm_state_unavailable` | macOS | unknown |  | macOS did not tell if it runs in a virtual machine. |
| `linux_virtual_machine` | Linux | detected | weak | The hardware has the name of a virtual machine. The part after `:` tells which one, for example `kvm` or `cloud`. |
| `linux_wsl` | Linux | detected | weak | The app runs in the Linux of Windows (WSL). |
| `linux_no_dmi` | Linux | notSupported |  | The computer has no names of its hardware, as many computers with an ARM processor. |
| `linux_sandbox` | Linux | notSupported |  | The Snap has no right to read the names of the hardware. |
| `linux_dmi_unreadable` | Linux | unknown |  | The names of the hardware could not be read. |

## `appIntegrity`

| Key | Platform | State | Strength | Meaning |
|---|---|---|---|---|
| `package_name` | Android | detected | strong | The package name of the app is not in `packageNames`. |
| `signing_certificate` | Android | detected | strong | The system says that a certificate outside your list signed the app. |
| `app_file_certificate` | Android | detected | strong | The file of the app has a certificate outside your list. |
| `app_file_in_data_folder` | Android | detected | weak | The app runs from a file in its own folder, not from the file that the system installed. |
| `attested_package_name` | Android | detected | weak | The system wrote the name of another app into the key attestation. |
| `attested_certificate` | Android | detected | weak | The key attestation has a certificate that is not in your list and not in the history of the installed app. |
| `bad_hash_configuration` | Android | unknown |  | A value of `signingCertificateHashes` is not a SHA-256 hash. |
| `signing_certificate_unreadable` | Android | unknown |  | The system gave no certificate of the app. |
| `app_file_certificate_unreadable` | Android | unknown |  | The certificate in the file of the app could not be read. |
| `bundle_identifier` | iOS | detected | strong | The bundle identifier of the app is not in `bundleIds`. |
| `team_identifier` | iOS | detected | strong | A team outside `teamIds` signed the app. |
| `bad_team_id_configuration` | iOS | unknown |  | A value of `teamIds` does not have the form of a Team ID. |
| `team_identifier_unavailable` | iOS | unknown |  | The Team ID of the app could not be read. |
| `not_configured` | Android, iOS | unknown |  | The configuration has no expected value to compare with. |
| `win_other_signer` | Windows | detected | weak | The program has a signature of a name that is not in `signers`. |
| `win_other_package` | Windows | detected | weak | The app is an MSIX package, and its family name is not in `signers`. |
| `win_not_signed` | Windows | detected | weak | The program has no signature. Each app has none after `flutter build windows`. |
| `win_signature_broken` | Windows | detected | weak | The program is not as signed: it is damaged or changed. |
| `win_only_exe_checked` | Windows | each | weak | Information in a `clean` result: only the `.exe` was checked. The signature does not cover your Dart code (`data\app.so`), the libraries and the assets. |
| `win_not_configured` | Windows | notSupported |  | `signers` is empty, so there is nothing to compare. |
| `win_root_missing` | Windows | unknown |  | This computer does not trust the certificate, so the name in it proves nothing. The name is a permitted one, or could not be read. |
| `win_signer_unreadable` | Windows | unknown |  | Windows gave another status, for example for a certificate that ended and has no time stamp. Or the app is an MSIX package, and its program is not in the folder of the package. |
| `linux_other_package` | Linux | detected | weak | The name of the Flatpak or of the Snap is not in `packageNames`. |
| `linux_not_configured` | Linux | notSupported |  | `packageNames` is empty, or the app is not a Flatpak or a Snap. |
| `linux_package_unreadable` | Linux | unknown |  | The app is a Flatpak or a Snap, but its name could not be read. |
| `mac_signature_mismatch` | macOS | detected | weak | Another team signed the app, or it has no signature of Apple, or its identifier is not in `bundleIds`. A build on your own computer also gives it. |
| `mac_development_build` | macOS | detected | weak | A permitted team signed the app, but with a certificate for development. |
| `mac_code_invalid` | macOS | detected | weak | macOS says that the running code is no longer valid. |
| `mac_debug_entitlement` | macOS | detected | weak | The entitlement `com.apple.security.get-task-allow` permits a debugger. A mistake of the release. |
| `mac_library_validation_off` | macOS | detected | weak | The entitlement `com.apple.security.cs.disable-library-validation` permits libraries of other teams. An app with foreign plugins needs it: then put this key in `ignoredReasons`. |
| `mac_hardened_runtime_off` | macOS | detected | weak | The app has a Developer ID signature with no Hardened Runtime. A mistake of the release. |
| `mac_files_changed` | macOS | detected | weak | Only with `checkFiles`: the Dart code or an asset is not as signed, two times with one minute or more between. The app files are damaged or changed. |
| `mac_not_configured` | macOS | notSupported |  | `teamIds` is empty, so there is nothing to compare. |
| `mac_bad_configuration` | macOS | unknown |  | A value of `teamIds` or `bundleIds` has a wrong form. |
| `mac_changed_while_running` | macOS | unknown |  | The files of the app are not the ones of the running program, for example after an update. |
| `mac_code_not_found` | macOS | unknown |  | macOS did not find the code of the app. |
| `mac_signing_info_unreadable` | macOS | unknown |  | The settings of the signature could not be read. |
| `mac_team_unavailable` | macOS | unknown |  | Apple signed this copy for its store, and the signature does not name the team. |
| `mac_signature_status` | macOS | unknown |  | macOS gave a status that proves nothing. The part after `:` is its number. |
| `mac_file_check_again` | macOS | unknown |  | Only with `checkFiles`: the first look found a difference. A scan one minute later or more decides. |
| `mac_trust_unavailable` | macOS | unknown |  | Only with `checkFiles`: macOS could not check the signature of the program, so its answer about the files proves nothing. |
| `mac_files_store_copy` | macOS | unknown |  | Only with `checkFiles`: a copy from the App Store or TestFlight. The package does not check its files, because no such copy was tested. |
| `mac_files_unreadable` | macOS | unknown |  | Only with `checkFiles`: the files could not be compared in half of `scanTimeout`, or a new file is there. The part after `:` is the number of macOS. |
| `web_other_address` | web | detected | weak | The address of the page is not in `allowedOrigins`. The part after `:` is the address. |
| `web_translated_page` | web | detected | weak | Google Translate shows the page under its own address. |
| `web_company_proxy` | web | detected | weak | Microsoft Defender for Cloud Apps shows the page under its own address. A company sets this for its workers. |
| `web_framed` | web | detected | weak | A site that is not in `allowedFrameOrigins` shows the page in a frame. The part after `:` is its address, `null` when it hides it. An old browser gives no address. |
| `web_not_configured` | web | notSupported |  | `allowedOrigins` is empty and `allowedFrameOrigins` is null, so there is nothing to compare. |
| `web_page_not_readable` | web | unknown |  | The browser gave no address of the page. |
| `web_address_hidden` | web | unknown |  | The page has no web address of its own, for example in a frame with the `sandbox` attribute. |
| `web_bad_address_configuration` | web | unknown |  | A value of `allowedOrigins` or `allowedFrameOrigins` is not a full address, for example `https://app.example.com`. |
| `web_frame_not_readable` | web | unknown |  | The browser did not tell which site shows the page in a frame. |

## `unofficialStore`

| Key | Platform | State | Strength | Meaning |
|---|---|---|---|---|
| `installer` | Android | detected | strong | An installer outside your list installed the app. The part after `:` is its package name. |
| `installer_unknown` | Android | detected | strong | The system knows no installer of the app. |
| `installer_of_record_only` | Android | detected | strong | The installer is only a written name. The app that really did the installation is not known. |
| `provisioning_profile` | iOS | detected | strong | The app has a provisioning profile, which an app from the App Store does not have. |
| `marketplace` | iOS | detected | strong | The app is from a marketplace outside your list. The part after `:` is its identifier. |
| `other_distribution` | iOS | detected | strong | The system says that the app is from no store. |
| `web_or_new_distribution` | iOS | detected | strong | The app is from a web site, or from a source that the package does not know yet. |
| `app_store` | iOS | clean |  | The app is from the App Store. |
| `testflight` | iOS | clean |  | The app is from TestFlight. |
| `ios_app_on_mac` | iOS | each | strong | The app runs on a Mac. The other reason tells the source. |
| `simulator` | iOS | unknown |  | An app in a simulator has no store. |
| `no_store_receipt` | iOS | unknown |  | The app on a Mac has no profile and no store receipt. |
| `distributor_error` | iOS | unknown |  | The system gave an error for the question about the source. |
| `no_answer` | iOS | unknown |  | The system did not answer the question about the source in time. |
| `needs_ios_17_4` | iOS | unknown |  | The system tells the source only from iOS 17.4. |
| `win_source_not_allowed` | Windows | detected | weak | The source is not in `allowedSources`. The part after `:` is the kind of `installSource()`, or `no_package` for an app that is not an MSIX package. |
| `win_not_configured` | Windows | notSupported |  | `allowedSources` is empty, so there is nothing to compare. |
| `win_source_unreadable` | Windows | unknown |  | Windows gave a source that the package does not know. |
| `mac_source_not_allowed` | macOS | detected | weak | The source is not in `allowedSources`. The part after `:` is the kind of `installSource()`. |
| `mac_not_configured` | macOS | notSupported |  | `allowedSources` is empty, so there is nothing to compare. |
| `mac_source_unreadable` | macOS | unknown |  | The kind of `installSource()` is `unknown`. |
| `linux_source_not_allowed` | Linux | detected | weak | The source is not in `allowedSources`. The part after `:` is the kind of `installSource()`. |
| `linux_not_configured` | Linux | notSupported |  | `allowedSources` is empty, so there is nothing to compare. |
| `linux_source_unreadable` | Linux | unknown |  | The app is in none of the known packages, for example in a folder of the user. |

## `obfuscationIssues`

| Key | Platform | State | Strength | Meaning |
|---|---|---|---|---|
| `android_not_obfuscated` | Android | detected | strong | The Kotlin and Java code of the build is not obfuscated. |
| `dart_not_obfuscated` | all | detected | strong | The Dart code of the build is not obfuscated. |
| `web_names_readable` | web | detected | weak | The build has the real names of the classes in your code. A build with short names gives `notSupported`: that is not obfuscation. |

## `deviceBinding`

| Key | Platform | State | Strength | Meaning |
|---|---|---|---|---|
| `device_key_missing` | Android, iOS | detected | strong | The app data is here, but the key of the device is not. The data can be from another device. |
| `device_key_changed` | Android, iOS | detected | strong | The key of the device is not the one that the app data names. |
| `device_key_unavailable` | Android, iOS | unknown |  | The key storage of the device gave an error. |
| `marker_folder_unavailable` | iOS | unknown |  | The folder for the marker of the package is not available. |
| `marker_unreadable` | iOS | unknown |  | The marker of the package could not be read. |
| `marker_not_written` | iOS | unknown |  | The marker of the package could not be written. |
| `win_data_from_other_device` | Windows | detected | weak | The record in the app data is from another computer. |
| `win_device_record_unreadable` | Windows | unknown |  | The record, its folder or the identifier of the computer could not be read, or the record could not be written. |
| `mac_data_from_other_device` | macOS | detected | weak | The record in the app data is from another computer. |
| `mac_device_record_unreadable` | macOS | unknown |  | The record, its folder or the identifier of the computer could not be read, or the record could not be written. |
| `linux_data_from_other_device` | Linux | detected | weak | The record in the app data is from another computer. |
| `linux_device_record_unreadable` | Linux | unknown |  | The record, its folder or the identifier of the computer could not be read, or the record could not be written. |

## `secureHardwareNotAvailable`

| Key | Platform | State | Strength | Meaning |
|---|---|---|---|---|
| `key_storage_level_unknown` | Android | unknown |  | The system does not know if the key is in secure hardware. |
| `software_key_storage` | Android | detected | strong | The device keeps keys in software, not in secure hardware. |
| `no_secure_enclave` | iOS | detected | strong | The device has no Secure Enclave. |
| `simulator` | iOS | notSupported |  | A simulator has no secure hardware by design. |

## `systemVPN`

| Key | Platform | State | Strength | Meaning |
|---|---|---|---|---|
| `vpn_transport` | Android | detected | strong | The network of the app goes through a VPN. |
| `network_details_unavailable` | Android | unknown |  | The system gave no details of the network. |
| `tunnel_interface` | iOS | detected | strong | The network settings have a tunnel. Some system services that are not a VPN also add one. |
| `proxy_settings_unavailable` | iOS | unknown |  | The system gave no network settings. |
| `win_vpn_route` | Windows | detected | weak | The traffic to the internet goes through the adapter of a VPN. A PPPoE connection at home also gives it. |
| `win_no_route` | Windows | unknown |  | The computer has no way to the internet. |
| `win_route_unreadable` | Windows | unknown |  | Windows did not tell which adapter the traffic uses. |
| `mac_vpn_route` | macOS | detected | weak | The main network interface is a tunnel. A PPPoE connection at home probably also gives it. |
| `mac_no_route` | macOS | unknown |  | The Mac has no main network interface, for example with no network. |
| `mac_route_unreadable` | macOS | unknown |  | macOS did not tell the main network interface. |
| `linux_vpn_route` | Linux | detected | weak | The traffic to the internet goes through WireGuard or a TUN interface. |
| `linux_no_route` | Linux | unknown |  | The computer has no way to the internet, or Linux refused the question. |
| `linux_route_unreadable` | Linux | unknown |  | The app could not find out which interface the traffic uses. |

## `proxy`

| Key | Platform | State | Strength | Meaning |
|---|---|---|---|---|
| `system_proxy` | Android | detected | strong | The network has a proxy. |
| `user_certificate` | Android | detected | weak | The user added a certificate authority to the device. |
| `private_dns_server` | Android | detected | weak | The device uses a private DNS server with a fixed name. |
| `user_certificates_unreadable` | Android | unknown |  | The certificates that the user added could not be read. |
| `http_proxy` | iOS | detected | strong | The network has an HTTP proxy. |
| `https_proxy` | iOS | detected | strong | The network has a proxy for HTTPS. |
| `socks_proxy` | iOS | detected | strong | The network has a SOCKS proxy. |
| `automatic_proxy` | iOS | detected | strong | The network has a proxy configuration file. |
| `proxy_settings_unavailable` | iOS | unknown |  | The system gave no proxy settings. |
| `win_user_proxy` | Windows | detected | weak | The user has a proxy in the settings of Windows. The web client of `dart:io` does not use it. |
| `win_automatic_proxy` | Windows | detected | weak | The settings of the user have the address of a proxy script. |
| `win_machine_proxy` | Windows | detected | weak | The computer has a proxy for system services (`netsh winhttp`). |
| `win_proxy_variable` | Windows | detected | weak | An environment variable such as `HTTPS_PROXY` has a proxy. The web client of `dart:io` can use it. |
| `win_proxy_unreadable` | Windows | unknown |  | Windows did not give the proxy of the computer. |
| `mac_http_proxy` | macOS | detected | weak | The network settings have a proxy for HTTP or HTTPS. |
| `mac_socks_proxy` | macOS | detected | weak | The network settings have a SOCKS proxy. |
| `mac_automatic_proxy` | macOS | detected | weak | The network settings have a proxy script or search for one. |
| `mac_proxy_unreadable` | macOS | unknown |  | macOS gave no proxy settings. |
| `linux_proxy_variable` | Linux | detected | weak | An environment variable such as `https_proxy` has a proxy. The proxy setting of the desktop is not read. |

## `unsecureWifi`

| Key | Platform | State | Strength | Meaning |
|---|---|---|---|---|
| `open_network` | Android, iOS | detected | strong | The Wi-Fi network has no encryption. |
| `wep_network` | Android, iOS | detected | strong | The Wi-Fi network uses WEP, which is broken. |
| `security_type_unavailable` | Android, iOS | unknown |  | The system does not tell the security of the Wi-Fi network. |
| `network_details_unavailable` | Android | unknown |  | The system gave no details of the network. |
| `needs_android_12` | Android | notSupported |  | The system tells the security of a network only from Android 12. |
| `wifi_details_unavailable` | iOS | unknown |  | The app has no right to read the Wi-Fi details, or the system gave none. |
| `needs_ios_15` | iOS | notSupported |  | The system tells the security of a network only from iOS 15. |
| `mac_open_network` | macOS | detected | weak | The Wi-Fi network has no encryption. |
| `mac_wep_network` | macOS | detected | weak | The Wi-Fi network uses WEP, which is broken. |
| `mac_wifi_unavailable` | macOS | unknown |  | macOS shows no Wi-Fi interface or no network. In the App Sandbox it needs the right `com.apple.security.network.client`. |

## `devMode`

| Key | Platform | State | Strength | Meaning |
|---|---|---|---|---|
| `developer_options` | Android | detected | strong | The developer options are on. |
| `developer_options_unreadable` | Android | unknown |  | The setting of the developer options could not be read. |
| `developer_image_mounted` | iOS | detected | strong | The developer tools of a computer are mounted on the device. |
| `developer_image_unreadable` | iOS | unknown |  | The folders of the developer tools could not be read. |
| `simulator` | iOS | notSupported |  | The check does not run in a simulator. |
| `ios_app_on_mac` | iOS | notSupported |  | The app runs on a Mac, so the check does not run. |

## `adbEnabled`

| Key | Platform | State | Strength | Meaning |
|---|---|---|---|---|
| `usb_debugging` | Android | detected | strong | USB debugging is on. |
| `wireless_debugging` | Android | detected | strong | Wireless debugging is on. |
| `usb_debugging_unreadable` | Android | unknown |  | The setting of USB debugging could not be read. |
| `wireless_debugging_unreadable` | Android | unknown |  | The setting of wireless debugging could not be read. |

## `screenshot`

| Key | Platform | State | Strength | Meaning |
|---|---|---|---|---|
| `screenshot_taken` | Android, iOS | detected | strong | The user took a screenshot of the app. |
| `needs_android_14` | Android | notSupported |  | The system reports a screenshot only from Android 14. |

## `screenRecording`

| Key | Platform | State | Strength | Meaning |
|---|---|---|---|---|
| `screen_recorded` | Android | detected | strong | The app is visible in a recording of the screen. |
| `needs_android_15` | Android | notSupported |  | The system reports a recording only from Android 15. |
| `screen_captured` | iOS | detected | strong | The screen is recorded or mirrored. |
| `no_window_scene` | iOS | unknown |  | The app has no window yet, so the state is not known. |

## `ongoingCall`

| Key | Platform | State | Strength | Meaning |
|---|---|---|---|---|
| `audio_mode` | Android | detected | strong | The audio system is in a call mode. The part after `:` is the number of the mode. |
| `call_active` | iOS | detected | strong | A call is active. |

## `timeSpoofing`

| Key | Platform | State | Strength | Meaning |
|---|---|---|---|---|
| `clock_skew` | Android, iOS | detected | strong | The clock of the device differs from the trusted time by more than `timeTolerance` plus one minute and the error of the device timer. |
| `automatic_time_off` | Android | each | weak | The automatic time is off. It only explains a result and does not make a clean result a threat. |
| `clock_behind` | Android, iOS, desktop, web | detected | weak | The device or the app started again after the last trusted time, and the clock is before the earliest time that is possible. An empty battery can also cause it. On desktop and web also with no new start. |
| `clock_ahead` | iOS, desktop, web | detected | weak | iOS: the app started again after the last trusted time, and the clock is too late for the same run of the device and too early for a new one. An empty battery can also cause it. Linux, macOS, Windows: the clock is later than the trusted time and the time since it. Not on web. |
| `clock_before_build` | Android | detected | weak | There is no trusted time, and the clock is more than one day before the build date of the system. An empty battery can also cause it. |
| `no_trusted_time` | Android, iOS, desktop, web | unknown |  | There is no trusted time: the app never called `updateTrustedTime` or `setTrustedTime`, or the saved time was lost. |
| `same_boot_not_proved` | Android, iOS, desktop, web | unknown |  | The clock fits the trusted time, but the check cannot prove that the device did not start again. On iOS this is the normal answer after a restart of the app. On the other systems it needs a boot identifier that the app cannot read. |
| `not_verified_since_reboot` | Android, iOS, desktop, web | unknown |  | The device, or on web the page, started again after the last trusted time, or the check cannot prove that it did not, and the clock is not surely wrong. A right clock and a changed one can then look the same. |
| `state_not_readable` | Android, iOS, desktop, web | unknown |  | The saved trusted time could not be read, for example before the first unlock of the device. |
| `clock_not_readable` | Android, iOS, desktop, web | unknown |  | The clock could not be read in one step, 3 times. |
| `clock_ahead_not_proved` | desktop, web | unknown |  | Web only: the clock is later than expected, but the computer can also have slept. The timer of a browser can stop in sleep. |

## `locationSpoofing`

| Key | Platform | State | Strength | Meaning |
|---|---|---|---|---|
| `mock_location` | Android | detected | strong | The system marks a recent location as a mock location. |
| `mock_app_selected` | Android | detected | strong | An app is selected as the mock location app. The part after `:` is its package name. |
| `location_creation_time_invalid` | Android | detected | strong | A location has a creation time that the system does not give. |
| `location_class_hooked` | Android, iOS | detected | strong | The location classes in the app are changed. |
| `location_method_native` | Android | detected | strong | A method of the location class is native, as a hook makes it. |
| `satellite_provider_replaced` | Android | detected | strong | The satellite location provider is not the one of the device. |
| `location_service_replaced` | Android | detected | strong | The connection to the location service of the system is replaced in the app. |
| `passive_provider_missing` | Android | detected | strong | The list of location providers misses one that each device has. |
| `mock_app_setting_unreadable` | Android | unknown |  | The setting of the mock location app, or the full list of the apps, could not be read. |
| `location_service_unreadable` | Android | unknown |  | The connection to the location service could not be read. |
| `simulated_location` | iOS | detected | strong | The system marks the location as made by software. |
| `simulated_values` | iOS | detected | strong | The location has the fixed values of a simulated location. |
| `accessory_location` | iOS | detected | strong | An accessory gave the location. Only with `accessoryLocationIsThreat`. |
| `no_location_permission` | Android, iOS | unknown |  | The app has no location permission, so no location could be read. |
| `no_recent_location` | Android, iOS | unknown |  | The system holds no recent location. |

## `automation`

| Key | Platform | State | Strength | Meaning |
|---|---|---|---|---|
| `monkey` | Android | detected | strong | The test tool Monkey controls the device. |
| `test_harness` | Android | detected | strong | The device is in the test harness mode. |
| `package` | Android | detected | strong | An app of the test tool Appium is installed. The part after `:` is its package name. |
| `test_configuration` | iOS | detected | strong | The app was started with a test configuration of Xcode. |
| `test_library` | iOS | detected | strong | A test library of Xcode is loaded in the app. |
| `web_driver` | web | detected | weak | The browser says that software controls it (`navigator.webdriver`). A test tool can hide this. |
| `web_driver_names` | web | detected | weak | The page has the names that the test tool ChromeDriver puts in each page. |
| `web_headless` | web | detected | weak | The browser says that it is Chrome with no window. |
| `web_automation_not_readable` | web | unknown |  | The browser gave no answer about its automation or its name. |
| `web_automation_not_proved` | web | notSupported |  | The browser shows no sign. That proves nothing, so the result is not `clean`. |

## `riskyAccessibilityService`

| Key | Platform | State | Strength | Meaning |
|---|---|---|---|---|
| `service` | Android | detected | strong | A service that is not an assistive tool can read, picture or control the screen. The part after `:` is its name. |
| `input_service` | Android | detected | weak | A service that is not an assistive tool gets the pressed keys or the typed text. The part after `:` is its name. |
| `service_not_listed` | Android | detected | weak | A service is on in the settings, but the system leaves it out of its list. The part after `:` is its name. |
| `no_accessibility_manager` | Android | unknown |  | The device has no accessibility manager. |
| `service_setting_unreadable` | Android | unknown |  | The setting with the active services could not be read. |
| `bad_hash_configuration` | Android | unknown |  | A hash of `acceptedApps` is not a SHA-256 hash. |
| `accepted_app_certificate_unreadable` | Android | unknown |  | The certificate of an app of `acceptedApps` could not be read. |

## `bootloader`

| Key | Platform | State | Strength | Meaning |
|---|---|---|---|---|
| `verified_boot_*` | Android | detected | strong | The start check of the system is not "green". The end of the key is the value of the device: `yellow`, `orange` or `red`. |
| `flash_unlocked` | Android | detected | strong | The system says that the bootloader is not locked. |
| `device_state_unlocked` | Android | detected | strong | The system says that the device is unlocked. |
| `attested_bootloader_unlocked` | Android | detected | strong | The key attestation says that the bootloader is not locked. |
| `attested_boot_self_signed` | Android | detected | strong | The key attestation says that the device started a system with another key. |
| `attested_boot_unverified` | Android | detected | strong | The key attestation says that the device did not verify the system at the start. |
| `attested_boot_failed` | Android | detected | strong | The key attestation says that the start check of the system failed. |
| `attested_boot_unknown_state` | Android | detected | strong | The key attestation gives a start state that the package does not know. |
| `boot_hash_mismatch` | Android | detected | weak | The hash of the started system is not the same in the system values and in the key attestation. |
| `boot_hash_of_nothing` | Android | detected | weak | The system value for the hash of the started system is the hash of no data. |
| `boot_state_unreadable` | Android | unknown |  | The device gave no start state and no key attestation. |
| `boot_key_unreadable` | Android | unknown |  | The device gave no key attestation to compare with `trustedBootKeys`. |
| `bad_hash_configuration` | Android | unknown |  | A value of `trustedBootKeys` is not a SHA-256 hash. |
| `server_side_only` | iOS | notSupported |  | Only a server can verify this on iOS. |
| `win_test_signing` | Windows | detected | weak | Windows permits drivers with a test signature. A developer of drivers needs it. |
| `win_kernel_debugger` | Windows | detected | weak | Windows says that a kernel debugger is attached. |
| `win_code_integrity_off` | Windows | detected | weak | Windows does not test the signatures of drivers. |
| `win_boot_state_unreadable` | Windows | unknown |  | Windows did not tell how it tests signatures. |

## `passcode`

| Key | Platform | State | Strength | Meaning |
|---|---|---|---|---|
| `no_screen_lock` | Android | detected | strong | The device has no secure screen lock. |
| `keyguard_unavailable` | Android | unknown |  | The system gave no information about the screen lock. |
| `no_secure_lock_screen_feature` | Android | notSupported |  | The device has no screen lock function, for example a TV. |
| `no_passcode` | iOS | detected | strong | The device has no passcode. |
| `passcode_state_unavailable` | iOS | unknown |  | The system did not tell if the device has a passcode. |
| `mac_no_password` | macOS | detected | weak | The account of the user has no password. |
| `mac_password_state_unavailable` | macOS | unknown |  | macOS did not tell if the account has a password. |

## `appReinstalled`

| Key | Platform | State | Strength | Meaning |
|---|---|---|---|---|
| `vendor_identifier_changed` | iOS | detected | strong | The vendor identifier of the device is not the stored one. |
| `vendor_identifier_unavailable` | iOS | unknown |  | The system gave no vendor identifier, for example before the first unlock. |
| `stored_identifier_unavailable` | iOS | unknown |  | The stored identifier could not be read. |
| `identifier_not_stored` | iOS | unknown |  | The identifier could not be stored. |

## `multiInstance`

| Key | Platform | State | Strength | Meaning |
|---|---|---|---|---|
| `data_folder_outside_app` | Android | detected | strong | The data folder is not the one that the system gives to the app. |
| `app_file_inside_other_app` | Android | detected | strong | The file of the app is in the private data of an app. |
| `app_code_inside_other_app` | Android | detected | strong | The app loaded its code from the private data of an app. |
| `user_id_of_other_app` | Android | detected | strong | The process has the user id of another app. |
| `clone_or_private_profile` | Android | detected | strong | The app runs in a clone profile or in the private space. |
| `host_screen_starter` | Android | detected | strong | A class of another app starts the screens. The part after `:` is its name. |
| `host_environment_variable` | Android | detected | strong | The process has an environment variable of a common cloning app. |
| `loaded_files_unreadable` | Android | unknown |  | The list of loaded files could not be read. |
| `user_id_owners_unreadable` | Android | unknown |  | The system did not tell which app has the user id. |
| `screen_starter_unreadable` | Android | unknown |  | The class that starts the screens could not be read. |
| `data_folder_inside_other_app` | iOS | detected | weak | The data folder of the app is inside the folder of another app. |
| `main_program_is_library` | iOS | detected | weak | The program of the app was changed to a library, as a host app does to run it. |
| `data_folder_unknown_form` | iOS | unknown |  | The path of the data folder has a form that the package does not know. |
| `main_program_unreadable` | iOS | unknown |  | The header of the program of the app could not be read. |
| `simulator` | iOS | notSupported |  | A simulator uses other folders, so the check does not run. |
| `ios_app_on_mac` | iOS | notSupported |  | The app runs on a Mac, so the check does not run. |

## `malware`

| Key | Platform | State | Strength | Meaning |
|---|---|---|---|---|
| `blocked_app` | Android | detected | strong | An app of `blockedPackageNames` is installed. The part after `:` is its package name. |
| `watched_app` | Android | detected | weak | An app of `watchedPackageNames` is installed. The part after `:` is its package name. |
| `blocked_signer` | Android | detected | strong | A certificate of `blockedSigningCertificateHashes` signed an installed app. The part after `:` is its package name. |
| `risky_permissions_granted` | Android | detected | strong | An app has all permissions of a set of `riskyPermissionSets`. The part after `:` is its package name. |
| `risky_permissions` | Android | detected | weak | An app requests all permissions of a set, but does not have all of them. The part after `:` is its package name. |
| `not_configured` | Android | unknown |  | The configuration names no unsafe app. |
| `bad_hash_configuration` | Android | unknown |  | A hash of `blockedSigningCertificateHashes` or `acceptedApps` is not a SHA-256 hash. |
| `accepted_app_certificate_unreadable` | Android | unknown |  | The certificate of an app of `acceptedApps` could not be read. |
| `no_visible_apps` | Android | unknown |  | The system shows no other app to your app. |
| `app_list_unreadable` | Android | unknown |  | The list of the installed apps could not be read. |
| `app_list_incomplete` | Android | unknown |  | The system did not give all apps of the list. |
| `win_watched_program` | Windows | detected | weak | A program of `watchedPrograms` runs. The part after `:` is the name in your list. |
| `win_not_configured` | Windows | notSupported |  | `watchedPrograms` is empty, so there is nothing to look for. |
| `win_app_container` | Windows | notSupported |  | The app runs in an AppContainer, where Windows does not show the other programs. |
| `win_program_list_unreadable` | Windows | unknown |  | Windows did not give the full list of the programs. |
| `mac_watched_program` | macOS | detected | weak | A program of `watchedPrograms` runs. The part after `:` is the identifier in your list. |
| `mac_not_configured` | macOS | notSupported |  | `watchedPrograms` is empty, so there is nothing to look for. |
| `mac_program_list_unreadable` | macOS | unknown |  | macOS did not tell which programs run. |
