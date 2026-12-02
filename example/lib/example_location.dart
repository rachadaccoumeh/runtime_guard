import 'package:flutter/services.dart';

const _channel = MethodChannel('runtime_guard_example/location');

/// Asks the native side of the example for one location, with the
/// permission prompt of the system when it is necessary. The text that
/// comes back is for the screen and the test log.
Future<String> readExampleLocation() async {
  try {
    return await _channel.invokeMethod<String>('read') ?? 'No location.';
  } on PlatformException catch (error) {
    return error.message ?? error.code;
  }
}
