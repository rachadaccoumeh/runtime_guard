import 'dart:async';

import 'package:flutter/semantics.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';

/// Calls [onTimeout] when the user does not use the app for [timeout].
///
/// Use it for an app that must not stay open on a device that the user left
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
/// Each action of the user starts the time again: a touch, a key of a
/// hardware keyboard, the mouse wheel, the trackpad, a movement of the
/// mouse and an action with a screen reader. The time in the background and in the sleep of the device counts:
/// when it is over, the first action calls [onTimeout]. After [onTimeout],
/// the time starts again with the next action.
///
/// Text from the keyboard on the screen is not such an action. Call
/// [reset] for it, for example in `TextField.onChanged`. A screen reader that
/// only moves from item to item is not one too, because the system can also
/// move its focus. For a page with much text, call [reset] when it scrolls, or
/// use a longer [timeout].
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

  /// Counts as an action of the user and starts the time again. When
  /// [timeout] already passed, for example in the sleep of the device, it
  /// calls [onTimeout].
  static void reset(BuildContext context) =>
      context.findAncestorStateOfType<_RuntimeGuardIdleTimeoutState>()?._onAction();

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
    HardwareKeyboard.instance.addHandler(_onKey);
    SemanticsBinding.instance.addSemanticsActionListener(_onSemanticsAction);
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
    HardwareKeyboard.instance.removeHandler(_onKey);
    SemanticsBinding.instance.removeSemanticsActionListener(_onSemanticsAction);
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

  void _onAction() {
    // A computer can sleep with no lifecycle event, and the timer then stops.
    // A clock that went back does not count here: a small correction of the
    // clock between two actions must not call the timeout.
    final idle = RuntimeGuardIdleTimeout.debugNow().difference(_lastAction);
    if (_timer != null && idle >= widget.timeout) {
      _expire();
    } else {
      _restart();
    }
  }

  /// Only looks at the key. False lets the app handle it.
  bool _onKey(KeyEvent event) {
    // Flutter makes a synthesized event itself, to correct its key state.
    if (event is KeyDownEvent && !event.synthesized) _onAction();
    return false;
  }

  /// A person with a screen reader or a switch uses the app with these
  /// actions, and they give no touch. Focus changes are not in it: the
  /// system can also move the focus itself.
  void _onSemanticsAction(SemanticsActionEvent event) {
    const focusChanges = {
      SemanticsAction.didGainAccessibilityFocus,
      SemanticsAction.didLoseAccessibilityFocus,
      SemanticsAction.showOnScreen,
    };
    if (!focusChanges.contains(event.type)) _onAction();
  }

  void _onHover(PointerHoverEvent event) {
    // A window that opens under a still mouse gives an event with no movement.
    if (!event.synthesized && event.delta != Offset.zero) _onAction();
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
      onPointerDown: (_) => _onAction(),
      onPointerSignal: (_) => _onAction(),
      onPointerPanZoomStart: (_) => _onAction(),
      onPointerHover: _onHover,
      child: widget.child,
    );
  }
}
