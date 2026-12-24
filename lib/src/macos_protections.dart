import 'dart:ffi';

import 'macos_native.dart';
import 'sensitive_clipboard.dart';
import 'system_call.dart';

// The protections of macOS. No Flutter import, so that tool/soak can compile it.

/// The clipboard of macOS. The text stays on this Mac and has the mark that
/// clipboard programs agreed on for a secret, see https://nspasteboard.org.
class MacClipboard extends SensitiveClipboard {
  /// The clipboard of the user, which needs the main thread. A test gives the
  /// [name] of an own one.
  MacClipboard({this.name});

  /// The name of an own clipboard, or null.
  final String? name;

  /// The `NSPasteboard`, or a null pointer. Only inside an autorelease pool.
  Pointer<Void> board(MacMemory memory) {
    final name = this.name;
    if (name != null) return _send(_boardClass, macSelector('pasteboardWithName:'), memory.text(name));
    return isMacMainThread() ? _get(_boardClass, macSelector('generalPasteboard')) : nullptr;
  }

  @override
  int? write(String text) => withAutoreleasePool(
        () => withMacMemory((memory) {
          final board = this.board(memory);
          final item = memory.own(_get(macClass('NSPasteboardItem'), macSelector('new')));
          if (board == nullptr || item == nullptr) return null;
          final isReady = _put(item, memory.text(text), memory.text('public.utf8-plain-text')) &&
              _put(item, memory.text(''), memory.text('org.nspasteboard.ConcealedType'));
          final items = _send(macClass('NSArray'), macSelector('arrayWithObject:'), item);
          if (!isReady || items == nullptr) return null;
          final number = systemCall(
            'objc_msgSend',
            0,
            () => _sendNumber(board, macSelector('prepareForNewContentsWithOptions:'), _currentHostOnly),
          );
          if (number <= 0) return null;
          final isWritten =
              systemCall('objc_msgSend', 0, () => _sendForBool(board, macSelector('writeObjects:'), items)) != 0;
          if (isWritten) return number;
          _getNumber(board, macSelector('clearContents'));
          return null;
        }),
      );

  @override
  bool? empty(int number) => withAutoreleasePool(
        () => withMacMemory((memory) {
          final board = this.board(memory);
          if (board == nullptr) return null;
          if (systemCall('objc_msgSend', 0, () => _getNumber(board, macSelector('changeCount'))) != number) return false;
          _getNumber(board, macSelector('clearContents'));
          return true;
        }),
      );

  static bool _put(Pointer<Void> item, Pointer<Void> text, Pointer<Void> type) =>
      systemCall('objc_msgSend', 0, () => _sendTwo(item, macSelector('setString:forType:'), text, type)) != 0;
}

/// Hides the keys from other programs. macOS counts the calls for each program, so
/// this makes one call for each change.
class MacKeyboard {
  bool _isOn = false;

  /// True when the keyboard is as [isOn] says. It needs the main thread.
  bool set({required bool isOn}) {
    if (isOn == _isOn) return true;
    if (!isMacMainThread()) return false;
    final error = isOn
        ? systemCall('EnableSecureEventInput', -1, _enableSecureInput)
        : systemCall('DisableSecureEventInput', -1, _disableSecureInput);
    if (error != 0) return false;
    _isOn = isOn;
    return true;
  }
}

final DynamicLibrary _carbon = openFramework('Carbon');
final _enableSecureInput = _carbon.lookupFunction<Int32 Function(), int Function()>('EnableSecureEventInput');
final _disableSecureInput = _carbon.lookupFunction<Int32 Function(), int Function()>('DisableSecureEventInput');

const int _currentHostOnly = 1; // NSPasteboardContentsCurrentHostOnly

/// A Flutter app has AppKit already.
final Pointer<Void> _boardClass = _appKitClass('NSPasteboard');

Pointer<Void> _appKitClass(String name) {
  openFramework('AppKit');
  return macClass(name);
}

Pointer<Void> _get(Pointer<Void> object, Pointer<Void> selector) =>
    object == nullptr ? nullptr : systemCall('objc_msgSend', nullptr, () => _getObject(object, selector));

Pointer<Void> _send(Pointer<Void> object, Pointer<Void> selector, Pointer<Void> value) =>
    object == nullptr ? nullptr : systemCall('objc_msgSend', nullptr, () => _sendObject(object, selector, value));

// `objc_msgSend` has the types of the function that it calls, so each form is a binding of its own.

@Native<Pointer<Void> Function(Pointer<Void>, Pointer<Void>)>(symbol: 'objc_msgSend')
external Pointer<Void> _getObject(Pointer<Void> object, Pointer<Void> selector);

@Native<Long Function(Pointer<Void>, Pointer<Void>)>(symbol: 'objc_msgSend')
external int _getNumber(Pointer<Void> object, Pointer<Void> selector);

@Native<Pointer<Void> Function(Pointer<Void>, Pointer<Void>, Pointer<Void>)>(symbol: 'objc_msgSend')
external Pointer<Void> _sendObject(Pointer<Void> object, Pointer<Void> selector, Pointer<Void> value);

@Native<Long Function(Pointer<Void>, Pointer<Void>, UnsignedLong)>(symbol: 'objc_msgSend')
external int _sendNumber(Pointer<Void> object, Pointer<Void> selector, int value);

@Native<Uint8 Function(Pointer<Void>, Pointer<Void>, Pointer<Void>)>(symbol: 'objc_msgSend')
external int _sendForBool(Pointer<Void> object, Pointer<Void> selector, Pointer<Void> value);

@Native<Uint8 Function(Pointer<Void>, Pointer<Void>, Pointer<Void>, Pointer<Void>)>(symbol: 'objc_msgSend')
external int _sendTwo(Pointer<Void> object, Pointer<Void> selector, Pointer<Void> first, Pointer<Void> second);
