import 'package:flutter/services.dart';
import 'package:runtime_guard/src/messages.g.dart';

/// The real host API with a platform side that gives [answer] to each call.
/// Null is what Flutter gives when no platform side is there. A [ByteData] goes
/// to the reader as it is, and an [Error] is thrown before the call is sent.
/// Not for a browser, which cannot write the 64 bit numbers of the messages.
RuntimeGuardHostApi rawHost(Object? answer) => RuntimeGuardHostApi(binaryMessenger: _RawMessenger(answer));

class _RawMessenger implements BinaryMessenger {
  _RawMessenger(this.answer);

  final Object? answer;

  @override
  Future<ByteData?>? send(String channel, ByteData? message) => switch (answer) {
        final Error error => throw error,
        final ByteData bytes => Future.value(bytes),
        _ => Future.value(RuntimeGuardHostApi.pigeonChannelCodec.encodeMessage(answer)),
      };

  @override
  Future<void> handlePlatformMessage(String channel, ByteData? data, PlatformMessageResponseCallback? callback) =>
      throw UnimplementedError();

  @override
  void setMessageHandler(String channel, MessageHandler? handler) {}
}
