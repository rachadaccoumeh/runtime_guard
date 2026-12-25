import 'dart:io';

import 'linux_package.dart';
import 'linux_process.dart';

// Reads the user of the running app and the names of the Linux computer. The rules are in
// linux_computer_rules.dart. No Flutter import, so that tool/soak can compile it.

/// The number of the user whose rights the app has, and the list that tells which users of
/// the computer the numbers mean. Null for a failed read.
typedef LinuxUser = ({int? user, String? map});

/// Reads the user of this process.
LinuxUser readLinuxUser({String status = '/proc/self/status', String map = '/proc/self/uid_map'}) => (
      user: switch (readLinuxText(status)) {
        final text? => linuxUserOf(text),
        null => null,
      },
      map: readLinuxText(map),
    );

/// The second number in the line `Uid` of [status], the effective user, or null.
int? linuxUserOf(String status) =>
    int.tryParse(RegExp(r'^Uid:\t\d+\t(\d+)\t', multiLine: true).firstMatch(status)?[1] ?? '');

/// The names that the maker gave to the computer and its firmware. Null in the list: a name
/// that Linux refused. [release] is the text of the running Linux.
typedef LinuxHardware = ({List<String?> names, bool hasFolder, String release, bool isSnap});

/// Reads the names of the hardware. [program] is the main program, a path with no links.
/// It reads no serial number.
LinuxHardware readLinuxHardware(
  String program, {
  required Map<String, String> environment,
  String folder = '/sys/class/dmi/id',
}) =>
    (
      names: [
        for (final name in const ['product_name', 'sys_vendor', 'board_vendor', 'bios_vendor', 'product_version'])
          if (File('$folder/$name').existsSync())
            if (readLinuxText('$folder/$name')?.trim() case final text when text != '') text,
      ],
      hasFolder: Directory(folder).existsSync(),
      release: Platform.operatingSystemVersion,
      isSnap: snapFolderOf(program, environment) != null,
    );
