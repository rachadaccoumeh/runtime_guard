import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/semantics.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';

import 'page_storage_io.dart' if (dart.library.js_interop) 'page_storage_web.dart';
import 'runtime_guard.dart';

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
/// hardware keyboard, the mouse wheel, the trackpad and a movement of the
/// mouse. The time in the background and in the sleep of the device counts:
/// when it is over, the first action calls [onTimeout], or a timer that looks
/// at the clock each 15 seconds while the app runs. So the call can come up to
/// 15 seconds after the device wakes up, and early when the user or the system
/// sets the clock forward. When the clock goes back while the system slows the
/// timers of a hidden app, the call can come late. After [onTimeout], the time
/// starts again with the next action.
///
/// An action with a screen reader counts too, also when it only reads.
///
/// Text from the keyboard on the screen is not such an action, and on Windows also not text
/// from an input method (for example Chinese, Japanese or Korean). Call
/// [reset] for it, for example in `TextField.onChanged`. The same is true on web for
/// a frame of another page (iframe), for example a payment form: the browser gives its
/// actions only to the frame.
class RuntimeGuardIdleTimeout extends StatefulWidget {
  /// Creates the idle timeout.
  const RuntimeGuardIdleTimeout({
    super.key,
    required this.timeout,
    required this.onTimeout,
    required this.child,
    this.lockWithSystem = false,
    this.acrossTabs = false,
  });

  /// The time with no action of the user.
  final Duration timeout;

  /// Called one time when [timeout] passed.
  final VoidCallback onTimeout;

  /// The app content.
  final Widget child;

  /// Windows: also calls [onTimeout] when the user locks the computer. The package
  /// asks Windows each 2 seconds, so the call can come a few seconds later. It
  /// comes one time for each lock, never after a read that failed, and not when
  /// [timeout] passed and the user did nothing after it.
  ///
  /// macOS and Linux do nothing: macOS has no documented call for it, and on Linux
  /// each desktop has its own service, with answers that can be wrong. There the
  /// app still gets the [timeout].
  final bool lockWithSystem;

  /// Web: an action in another tab of the app also counts, so the app does not lock a
  /// user who works in the other tab. Set it in each tab, with the same [timeout].
  ///
  /// Each tab saves the time of its last action in `localStorage`, at most one time in
  /// 5 seconds, so [onTimeout] can come up to 5 seconds early. When nobody used any tab
  /// for [timeout], a later action in one tab does not keep the others open. A time in
  /// the future and a browser with the storage turned off give no more time. The user
  /// can change this value: the time limit of the session on your server is the real
  /// one. On each other system it does nothing.
  final bool acrossTabs;

  /// Counts as an action of the user and starts the time again. When
  /// [timeout] already passed, for example in the sleep of the device, it
  /// calls [onTimeout].
  static void reset(BuildContext context) =>
      context.findAncestorStateOfType<_RuntimeGuardIdleTimeoutState>()?._onAction();

  /// The clock. A test replaces it.
  @visibleForTesting
  static DateTime Function() debugNow = DateTime.now;

  /// Reads if the user locked the computer. A test replaces it.
  @visibleForTesting
  static Future<bool?> Function() debugIsLocked = _isLocked;

  static Future<bool?> _isLocked() => RuntimeGuard.instance.isSystemLocked();

  @override
  State<RuntimeGuardIdleTimeout> createState() => _RuntimeGuardIdleTimeoutState();
}

class _RuntimeGuardIdleTimeoutState extends State<RuntimeGuardIdleTimeout> with WidgetsBindingObserver {
  static const Duration _step = Duration(seconds: 15);
  static const Duration _shareStep = Duration(seconds: 5);

  Timer? _timer;
  Timer? _lockTimer;

  /// The user starts the app in a session that is not locked.
  bool _wasLocked = false;
  late DateTime _lastAction;

  /// When this tab saved its last action, see [RuntimeGuardIdleTimeout.acrossTabs].
  DateTime? _lastShared;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    HardwareKeyboard.instance.addHandler(_onKey);
    SemanticsBinding.instance.addSemanticsActionListener(_onSemanticsAction);
    _restart();
    _watchLock();
  }

  @override
  void didUpdateWidget(RuntimeGuardIdleTimeout oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.lockWithSystem != widget.lockWithSystem) _watchLock();
    if (oldWidget.timeout != widget.timeout) _restart();
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    HardwareKeyboard.instance.removeHandler(_onKey);
    SemanticsBinding.instance.removeSemanticsActionListener(_onSemanticsAction);
    _timer?.cancel();
    _lockTimer?.cancel();
    super.dispose();
  }

  void _watchLock() {
    _lockTimer?.cancel();
    _wasLocked = false;
    if (!widget.lockWithSystem || kIsWeb || defaultTargetPlatform != TargetPlatform.windows) return;
    _lockTimer = Timer.periodic(const Duration(seconds: 2), (_) => unawaited(_readLock()));
  }

  Future<void> _readLock() async {
    final isLocked = await RuntimeGuardIdleTimeout.debugIsLocked();
    if (isLocked == null || isLocked == _wasLocked || !mounted || !widget.lockWithSystem) return;
    _wasLocked = isLocked;
    if (isLocked && _timer != null) _expire();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state != AppLifecycleState.resumed || _timer == null) return;
    // A timer does not run while the system suspends the app, so the clock
    // gives the time in the background.
    _takeOtherTab();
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
    _takeOtherTab();
    final idle = RuntimeGuardIdleTimeout.debugNow().difference(_lastAction);
    if (_timer != null && idle >= widget.timeout) {
      _expire();
    } else {
      _restart();
      _share();
    }
  }

  void _share() {
    if (!widget.acrossTabs || _lastShared != null && _lastAction.difference(_lastShared!).abs() < _shareStep) return;
    _lastShared = _lastAction;
    final time = _lastAction.millisecondsSinceEpoch;
    final tabs = _readTabs();
    final start = tabs == null || time - tabs.last >= widget.timeout.inMilliseconds ? time : tabs.start;
    try {
      writePageValue('active', '$start,$time');
    } on Object {
      // With no storage, each tab counts alone.
    }
  }

  /// The last action in any tab, and the start of the use: the first action with no pause
  /// of [RuntimeGuardIdleTimeout.timeout] after it. A time in the future counts for nothing.
  ({int start, int last})? _readTabs() {
    final value = widget.acrossTabs ? readPageValue('active') : null;
    final now = RuntimeGuardIdleTimeout.debugNow().millisecondsSinceEpoch;
    return switch (value?.split(',').map(int.tryParse).toList()) {
      [final int start, final int last] when start <= last && last <= now => (start: start, last: last),
      _ => null,
    };
  }

  /// The action in another tab that is newer than [_lastAction]. The browser can stop the
  /// timer of this tab, so an action that came after the timeout does not count.
  DateTime? _otherTabAction() {
    final tabs = _readTabs();
    final own = _lastAction.millisecondsSinceEpoch;
    if (tabs == null || tabs.last <= own || tabs.start - own >= widget.timeout.inMilliseconds) return null;
    return DateTime.fromMillisecondsSinceEpoch(tabs.last);
  }

  /// True when another tab had a newer action.
  bool _takeOtherTab() {
    final action = _otherTabAction();
    _lastAction = action ?? _lastAction;
    return action != null;
  }

  /// Only looks at the key. False lets the app handle it.
  bool _onKey(KeyEvent event) {
    // Flutter makes a synthesized event itself, to correct its key state.
    if (event is KeyDownEvent && !event.synthesized) _onAction();
    return false;
  }

  /// A screen reader gives no key and no touch to the app.
  void _onSemanticsAction(SemanticsActionEvent event) {
    // It comes together with the gain of the focus, or when the system takes it away.
    if (event.type != SemanticsAction.didLoseAccessibilityFocus) _onAction();
  }

  void _onMove(PointerEvent event) {
    // A window that opens under a still mouse gives an event with no movement.
    if (!event.synthesized && event.delta != Offset.zero) _onAction();
  }

  void _restart() {
    _lastAction = RuntimeGuardIdleTimeout.debugNow();
    _start(widget.timeout);
  }

  void _start(Duration time) {
    _timer?.cancel();
    final step = time < _step ? time : _step;
    _timer = Timer(step, () {
      // The timer can stop while the computer sleeps, so the clock can end the time
      // too. Never the clock alone: it can go back.
      final idle = RuntimeGuardIdleTimeout.debugNow().difference(_otherTabAction() ?? _lastAction);
      if (step == time || idle >= widget.timeout) {
        _onTimer();
      } else {
        _start(time - step);
      }
    });
  }

  void _onTimer() {
    if (_takeOtherTab()) {
      final idle = RuntimeGuardIdleTimeout.debugNow().difference(_lastAction);
      if (idle < widget.timeout) return _start(widget.timeout - idle);
    }
    _expire();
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
      // A movement with a pressed button is no hover.
      onPointerMove: (event) => _timer == null ? null : _onMove(event),
      // The end of the touch that called the timeout is no new action.
      onPointerUp: (_) => _timer == null ? null : _onAction(),
      onPointerSignal: (_) => _onAction(),
      onPointerPanZoomStart: (_) => _onAction(),
      onPointerHover: _onMove,
      child: widget.child,
    );
  }
}
