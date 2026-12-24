import 'dart:async';
import 'dart:io';
import 'dart:ui';

import 'package:flutter/services.dart';

/// Ends a Flutter app on macOS and Linux as its system does it, so the exit code
/// is 0. When the app still runs after 2 seconds, [end] ends the process.
Future<void> closeFlutterApp({void Function(int code) end = exit}) async {
  final request = ServicesBinding.instance.exitApplication(AppExitType.required);
  unawaited(request.then<void>((_) {}, onError: (Object _) {}));
  await Future<void>.delayed(const Duration(seconds: 2));
  end(0);
}
