import 'package:runtime_guard/src/system_checks.dart';

/// A record compares its list by identity, so the tests compare a text.
String textOf(SystemAnswer? answer) =>
    answer == null ? 'none' : [answer.state.name, ...answer.reasons].join(' ');
