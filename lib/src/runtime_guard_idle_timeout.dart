import 'dart:async';

import 'package:flutter/widgets.dart';

/// Calls [onTimeout] when the user does not touch the app for [timeout].
///
/// Use it for an app that must not stay open on a phone that the user left
/// on a table, for example a banking app. In [onTimeout], lock the app or
/// ask the user to sign in again. The package only tells the time; your
/// app decides what to do.
///
/// Put it above the pages of the app, for example in `MaterialApp.builder`:
///
/// ```dart
/// MaterialApp(
///   builder: (context, child) => RuntimeGuardIdleTimeout(
///     timeout: const Duration(minutes: 5),
///     onTimeout: lockTheApp,
///     child: child!,
///   ),
/// )
/// ```
///
/// A touch on the app starts the time again. The time in the background
/// counts. After [onTimeout], the time starts again with the next touch.
///
/// Text from the keyboard of the system is not a touch on the app. Call
/// [reset] for it, for example in `TextField.onChanged`.
class RuntimeGuardIdleTimeout extends StatefulWidget {
  /// Creates the idle timeout.
  const RuntimeGuardIdleTimeout({
    super.key,
    required this.timeout,
    required this.onTimeout,
    required this.child,
  });

  /// The time with no action of the user.
  final Duration timeout;

  /// Called one time when [timeout] passed.
  final VoidCallback onTimeout;

  /// The app content.
  final Widget child;

  /// Counts as an action of the user and starts the time again.
  static void reset(BuildContext context) =>
      context.findAncestorStateOfType<_RuntimeGuardIdleTimeoutState>()?._restart();

  /// The clock. A test replaces it.
  @visibleForTesting
  static DateTime Function() debugNow = DateTime.now;

  @override
  State<RuntimeGuardIdleTimeout> createState() => _RuntimeGuardIdleTimeoutState();
}

class _RuntimeGuardIdleTimeoutState extends State<RuntimeGuardIdleTimeout> with WidgetsBindingObserver {
  Timer? _timer;
  late DateTime _lastAction;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _restart();
  }

  @override
  void didUpdateWidget(RuntimeGuardIdleTimeout oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.timeout != widget.timeout) _restart();
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _timer?.cancel();
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state != AppLifecycleState.resumed || _timer == null) return;
    // A timer does not run while the system suspends the app, so the clock
    // gives the time in the background.
    final idle = RuntimeGuardIdleTimeout.debugNow().difference(_lastAction);
    // A clock that went back cannot prove that the time is not over.
    if (idle.isNegative || idle >= widget.timeout) {
      _expire();
    } else {
      _start(widget.timeout - idle);
    }
  }

  void _restart() {
    _lastAction = RuntimeGuardIdleTimeout.debugNow();
    _start(widget.timeout);
  }

  void _start(Duration time) {
    _timer?.cancel();
    _timer = Timer(time, _expire);
  }

  void _expire() {
    _timer?.cancel();
    _timer = null;
    widget.onTimeout();
  }

  @override
  Widget build(BuildContext context) {
    return Listener(
      behavior: HitTestBehavior.translucent,
      onPointerDown: (_) => _restart(),
      child: widget.child,
    );
  }
}
