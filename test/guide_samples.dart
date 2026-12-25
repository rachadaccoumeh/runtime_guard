import 'dart:convert';
import 'dart:math';
import 'dart:ui';

import 'package:flutter/widgets.dart';
import 'package:runtime_guard/runtime_guard.dart';

// The samples of doc/desktop-and-web.md. guide_doc_test.dart compares them with the page.

/// The app saved a key before, and the store does not have it now.
class MissingKeyException implements Exception {}

/// Gives the key of the local data. It makes a key only when there never was one.
///
/// An error of a read goes to the caller: it means "I do not know", not "there is no key".
Future<String> openDataKey({
  required Future<String?> Function() readKey,
  required Future<void> Function(String key) writeKey,
  required Future<bool> Function() hasMarker,
  required Future<void> Function() setMarker,
}) async {
  final saved = await readKey();
  if (saved != null && saved.isNotEmpty) {
    await setMarker();
    return saved;
  }
  if (await hasMarker()) throw MissingKeyException();
  final random = Random.secure();
  final key = base64Encode([for (var i = 0; i < 32; i++) random.nextInt(256)]);
  await writeKey(key);
  if (await readKey() != key) throw MissingKeyException();
  await setMarker();
  return key;
}

/// Removes a copied secret before the app closes. Call it one time at the start.
AppLifecycleListener clearCopyAtExit(RuntimeGuard guard) => AppLifecycleListener(
      onExitRequested: () async {
        await guard.clearSensitiveCopy();
        return AppExitResponse.exit;
      },
    );

/// Asks the server at each return to the page. Call it one time after the sign-in.
///
/// [hasSession] gives false when the server knows no session, or one of another user.
AppLifecycleListener checkSessionAtReturn({
  required Future<bool> Function() hasSession,
  required VoidCallback signOut,
}) =>
    AppLifecycleListener(
      onResume: () async {
        try {
          if (!await hasSession()) signOut();
        } on Object {
          // No answer is not a "no". The server refuses each request with no session.
        }
      },
    );
