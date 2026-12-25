import 'dart:async';
import 'dart:io';
import 'dart:ui';

import 'package:flutter/services.dart';

import 'slow_reads.dart';

/// Ends a Flutter app on macOS and Linux as its system does it, so the exit code
/// is 0. When the app still runs after 2 seconds, [end] ends the process. It
/// does so at once when one of the [reads] hangs.
Future<void> closeFlutterApp({void Function(int code) end = exit, SlowReads? reads}) async {
  if ((reads ?? SlowReads.shared).isHanging) return end(0);
  final request = ServicesBinding.instance.exitApplication(AppExitType.required);
  unawaited(request.then<void>((_) {}, onError: (Object _) {}));
  await Future<void>.delayed(const Duration(seconds: 2));
  end(0);
}
