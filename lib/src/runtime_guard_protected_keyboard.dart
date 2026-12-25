import 'dart:async';

import 'package:flutter/widgets.dart';

import 'runtime_guard.dart';

/// macOS: while a field in [child] has the keyboard focus, other programs cannot
/// read the keys. Put it around each password field:
///
/// ```dart
/// RuntimeGuardProtectedKeyboard(child: TextField(obscureText: true))
/// ```
///
/// It uses the secure event input of macOS. Flutter does not turn it on for
/// `obscureText`. It ends when the field loses the focus or goes away, and while
/// the app is not active, because it also stops the text tools and shortcuts that
/// read the keys for an honest reason.
///
/// It does not stop a program that is a part of this app, a keyboard device that
/// records the keys, or a picture of the screen. On each other system it does
/// nothing. After a hot restart in a debug build, macOS can keep it on until the
/// app ends.
class RuntimeGuardProtectedKeyboard extends StatefulWidget {
  /// Creates the protection.
  const RuntimeGuardProtectedKeyboard({super.key, required this.child});

  /// The field.
  final Widget child;

  /// The call of the system. A test replaces it.
  @visibleForTesting
  static Future<bool> Function(bool isOn) debugProtect = _protect;

  static Future<bool> _protect(bool isOn) => RuntimeGuard.instance.setKeyboardProtected(isOn);

  @override
  State<RuntimeGuardProtectedKeyboard> createState() => _RuntimeGuardProtectedKeyboardState();
}

class _RuntimeGuardProtectedKeyboardState extends State<RuntimeGuardProtectedKeyboard> with WidgetsBindingObserver {
  /// The widgets that need the protection now. macOS counts the calls, so only
  /// the first one starts it and the last one ends it.
  static int _owners = 0;

  final FocusNode _node = FocusNode();
  bool _isOwner = false;
  bool _hasFocus = false;

  // Null: the system did not report a state yet.
  bool _isActive =
      const {null, AppLifecycleState.resumed}.contains(WidgetsBinding.instance.lifecycleState);

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _readFocusLater();
  }

  @override
  void didUpdateWidget(RuntimeGuardProtectedKeyboard oldWidget) {
    super.didUpdateWidget(oldWidget);
    _readFocusLater();
  }

  /// A field that already has the focus can move into this widget, and Flutter does not report it.
  void _readFocusLater() => WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) _onFocus(_node.hasFocus);
      });

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _hasFocus = false;
    _update();
    _node.dispose();
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    _isActive = state == AppLifecycleState.resumed;
    _update();
  }

  void _onFocus(bool hasFocus) {
    _hasFocus = hasFocus;
    _update();
  }

  void _update() {
    final isOwner = _hasFocus && _isActive;
    if (isOwner == _isOwner) return;
    _isOwner = isOwner;
    _owners += isOwner ? 1 : -1;
    if (_owners == (isOwner ? 1 : 0)) unawaited(RuntimeGuardProtectedKeyboard.debugProtect(isOwner));
  }

  @override
  Widget build(BuildContext context) => Focus(
        focusNode: _node,
        canRequestFocus: false,
        skipTraversal: true,
        includeSemantics: false,
        onFocusChange: _onFocus,
        child: widget.child,
      );
}
