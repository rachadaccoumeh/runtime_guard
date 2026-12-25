import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';

import 'messages.g.dart';
import 'page_focus_io.dart' if (dart.library.js_interop) 'page_focus_web.dart';
import 'runtime_guard.dart';
import 'runtime_guard_messages.dart';
import 'threat_result.dart';

export 'runtime_guard_messages.dart';

/// Builds the screen that covers the app while [threats] block it.
typedef RuntimeGuardBlockBuilder = Widget Function(
  BuildContext context,
  List<ThreatResult> threats,
);

/// Covers [child] with a block screen while a threat with the action
/// `ThreatAction.blockScreen` is present, and before a
/// `ThreatAction.close` ends the app.
///
/// Put it above the pages of the app, for example in `MaterialApp.builder`:
///
/// ```dart
/// MaterialApp(
///   builder: (context, child) => RuntimeGuardScope(child: child!),
/// )
/// ```
///
/// [child] keeps its state while the block screen shows. It loses the
/// keyboard focus and gets no key input, and its animations stop. The focus
/// comes back when the block screen goes away. What the app puts above this
/// widget still gets keys: `MaterialApp.shortcuts`, a handler of
/// `HardwareKeyboard` and a `PlatformMenuBar`. Let it look at
/// [RuntimeGuard.blockingThreats] first.
///
/// A dialog that your app opens in `AppLifecycleListener.onExitRequested` is
/// under the block screen, so nobody can answer it and the window does not
/// close. While something blocks, save a draft and return
/// `AppExitResponse.exit` with no dialog.
///
/// The Android back action does not reach [child] while the block screen shows,
/// also with your own [blockBuilder]. It leaves the app, as on the first page
/// of an app. Two things can still get it first: a `WidgetsBindingObserver`
/// that your app added before this widget, and, with this widget around the
/// `MaterialApp` and not in its builder, the back gesture of Android after
/// [child] opened a page under the block screen.
class RuntimeGuardScope extends StatelessWidget {
  /// Creates the scope.
  const RuntimeGuardScope({
    super.key,
    required this.child,
    this.guard,
    this.blockBuilder,
    this.messages = const RuntimeGuardMessages(),
    this.coverWhenInactive = false,
  });

  /// The app content.
  final Widget child;

  /// The guard to listen to. The default is [RuntimeGuard.instance].
  final RuntimeGuard? guard;

  /// Builds your own block screen. The default is
  /// [RuntimeGuardBlockScreen].
  final RuntimeGuardBlockBuilder? blockBuilder;

  /// The texts of the default block screen.
  final RuntimeGuardMessages messages;

  /// Desktop and web: covers [child] with a plain color while the window is not
  /// active, so nobody reads it behind another window. It needs no started guard.
  ///
  /// It is not a lock: the cover goes away when the user comes back, and [child]
  /// keeps its state and its focus. It also comes for an honest user who reads the
  /// app next to another window, and for a file dialog of the system.
  ///
  /// The system can take its picture of a window or a tab before the cover shows. On
  /// web the cover does not come when the user clicks into a frame of the page, for
  /// example a payment form, also when the user then goes to another window. On a
  /// phone it does nothing: use [RuntimeGuard.setAppSwitcherCovered] (iOS) or
  /// [RuntimeGuard.setScreenCaptureBlocked] (Android).
  final bool coverWhenInactive;

  static bool get _hasWindow =>
      kIsWeb ||
      const {TargetPlatform.windows, TargetPlatform.macOS, TargetPlatform.linux}.contains(defaultTargetPlatform);

  @override
  Widget build(BuildContext context) {
    final activeGuard = guard ?? RuntimeGuard.instance;
    return ValueListenableBuilder<List<ThreatResult>>(
      valueListenable: activeGuard.blockingThreats,
      child: child,
      builder: (context, threats, content) {
        final blocked = threats.isNotEmpty;
        return Directionality(
          textDirection: Directionality.maybeOf(context) ?? TextDirection.ltr,
          child: Stack(
            fit: StackFit.expand,
            children: [
              _CoverableApp(covered: blocked, child: content!),
              if (blocked)
                blockBuilder?.call(context, threats) ??
                    RuntimeGuardBlockScreen(
                      threats: threats,
                      messages: messages,
                      onCheckAgain: () => _checkAgain(activeGuard),
                    )
              else if (coverWhenInactive && _hasWindow)
                const _InactiveCover(),
            ],
          ),
        );
      },
    );
  }

  static Future<void> _checkAgain(RuntimeGuard guard) async {
    // A screenshot is an event with no end, and no scan reads it.
    guard.dismiss(Threat.screenshot);
    await guard.scanAgain();
  }
}

/// Hides what is below it while the window is not active.
class _InactiveCover extends StatefulWidget {
  const _InactiveCover();

  @override
  State<_InactiveCover> createState() => _InactiveCoverState();
}

class _InactiveCoverState extends State<_InactiveCover> with WidgetsBindingObserver {
  /// Null until the next frame: a browser can report the lost focus of the page
  /// before it gives the focus to a frame of the page.
  bool? _covers;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    setState(() => _covers = null);
    // Flutter draws no normal frame for a hidden window, and the system can still show its picture.
    if (_isNeeded(state)) WidgetsBinding.instance.scheduleForcedFrame();
  }

  static bool _isNeeded(AppLifecycleState? state) => switch (state) {
        AppLifecycleState.inactive => !isFrameFocused,
        AppLifecycleState.hidden || AppLifecycleState.paused => true,
        // Null: the system did not report a state yet.
        AppLifecycleState.resumed || AppLifecycleState.detached || null => false,
      };

  @override
  Widget build(BuildContext context) => (_covers ??= _isNeeded(WidgetsBinding.instance.lifecycleState))
      ? ColoredBox(color: _BlockColors.of(context).background)
      : const SizedBox.shrink();
}

/// The app under the block screen.
class _CoverableApp extends StatefulWidget {
  const _CoverableApp({required this.covered, required this.child});

  final bool covered;
  final Widget child;

  @override
  State<_CoverableApp> createState() => _CoverableAppState();
}

class _CoverableAppState extends State<_CoverableApp> with WidgetsBindingObserver {
  final FocusNode _focusNode = FocusNode();

  /// The last word of the app: does it handle the next back action, or does
  /// Android? True until the app says it, because then Flutter always gets
  /// the back action and can still leave the app.
  bool _appHandlesBack = true;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    // The first observer that handles a back action ends it, and the app widget
    // is before this one. So it goes behind it. The pages come later in any case.
    if (context.findAncestorStateOfType<State<WidgetsApp>>() case final WidgetsBindingObserver observer) {
      WidgetsBinding.instance
        ..removeObserver(observer)
        ..addObserver(observer);
    }
    if (widget.covered) _giveBackToSystem();
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _focusNode.dispose();
    super.dispose();
  }

  @override
  Future<bool> didPopRoute() async {
    if (!widget.covered) return false;
    // The same call as Flutter makes on the first page of an app.
    await SystemNavigator.pop();
    return true;
  }

  /// Android 13 and later: without this, a back gesture goes to the covered
  /// page and not to [didPopRoute].
  void _giveBackToSystem() => unawaited(SystemNavigator.setFrameworkHandlesBack(false));

  void _giveBackToApp() {
    // For an app that does not answer the notification: it told Android only
    // once, or its app widget is under this widget.
    unawaited(SystemNavigator.setFrameworkHandlesBack(true));
    // The app widget corrects it, or the app does it with its own handler.
    NavigationNotification(canHandlePop: _appHandlesBack).dispatch(context);
  }

  bool _onNavigation(NavigationNotification notification) {
    _appHandlesBack = notification.canHandlePop;
    return widget.covered;
  }

  @override
  void didUpdateWidget(_CoverableApp oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (!oldWidget.covered && widget.covered) _giveBackToSystem();
    // After the frame, the block screen is gone and its focus is free.
    if (oldWidget.covered && !widget.covered) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (!mounted || widget.covered) return;
        _restoreFocus();
        _giveBackToApp();
      });
    }
  }

  /// Gives the focus back to the last place in the app. Without it, no
  /// widget has the focus and also the Tab key does nothing.
  void _restoreFocus() {
    final scope = FocusScope.of(context);
    final manager = FocusManager.instance;
    // A widget outside the scope can have the focus. It keeps it.
    if (!{null, scope, manager.rootScope}.contains(manager.primaryFocus)) return;
    // The outer scope is the last one: the Navigator, which knows its page.
    // The scope around this widget forgot it, because it was not focusable.
    (_focusNode.descendants.whereType<FocusScopeNode>().lastOrNull ?? scope).requestFocus();
  }

  @override
  Widget build(BuildContext context) {
    // Offstage keeps the state of the app and removes it from the screen,
    // from hit tests and from accessibility tools. It does not remove the
    // focus and does not stop animations. Focus is here an ExcludeFocus with
    // a node that _restoreFocus can read.
    return Offstage(
      offstage: widget.covered,
      child: TickerMode(
        enabled: !widget.covered,
        child: Focus(
          focusNode: _focusNode,
          canRequestFocus: false,
          skipTraversal: true,
          includeSemantics: false,
          descendantsAreFocusable: !widget.covered,
          child: NotificationListener<NavigationNotification>(
            onNotification: _onNavigation,
            // The app widget has one above the block screen, so a menu shortcut of a page would still run.
            child: ShortcutRegistrar(child: widget.child),
          ),
        ),
      ),
    );
  }
}

/// The default block screen. It tells the end user in plain words why the
/// app stopped and what to do. Its button takes the keyboard focus, and a
/// screen reader announces the title when the screen comes.
class RuntimeGuardBlockScreen extends StatelessWidget {
  /// Creates the block screen.
  const RuntimeGuardBlockScreen({
    super.key,
    required this.threats,
    this.messages = const RuntimeGuardMessages(),
    this.onCheckAgain,
  });

  /// The threats that block the app.
  final List<ThreatResult> threats;

  /// The texts to show.
  final RuntimeGuardMessages messages;

  /// Runs the checks again. Null hides the button.
  final Future<void> Function()? onCheckAgain;

  @override
  Widget build(BuildContext context) {
    final colors = _BlockColors.of(context);
    // A screen reader announces the name of a new route, on each platform.
    return Semantics(
      scopesRoute: true,
      explicitChildNodes: true,
      child: ColoredBox(
        color: colors.background,
        child: SafeArea(
          child: Center(
            child: SingleChildScrollView(
              padding: const EdgeInsets.all(32),
              child: ConstrainedBox(
                constraints: const BoxConstraints(maxWidth: 440),
                child: DefaultTextStyle(
                  style: TextStyle(color: colors.text, fontSize: 16, height: 1.45),
                  textAlign: TextAlign.center,
                  child: Column(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      _WarningBadge(colors: colors),
                      const SizedBox(height: 24),
                      Semantics(
                        namesRoute: true,
                        header: true,
                        child: Text(
                          messages.title,
                          style: TextStyle(
                            color: colors.title,
                            fontSize: 24,
                            height: 1.25,
                            fontWeight: FontWeight.w700,
                          ),
                        ),
                      ),
                      const SizedBox(height: 16),
                      for (final result in threats)
                        Padding(
                          padding: const EdgeInsets.only(bottom: 12),
                          child: Text(messages.describeResult(result)),
                        ),
                      if (onCheckAgain != null) ...[
                        const SizedBox(height: 12),
                        _CheckAgainButton(
                          label: messages.checkAgain,
                          colors: colors,
                          onPressed: onCheckAgain!,
                        ),
                      ],
                    ],
                  ),
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class _BlockColors {
  const _BlockColors({
    required this.background,
    required this.title,
    required this.text,
    required this.accent,
    required this.onAccent,
    required this.badge,
  });

  static _BlockColors of(BuildContext context) =>
      MediaQuery.maybePlatformBrightnessOf(context) == Brightness.dark ? dark : light;

  final Color background;
  final Color title;
  final Color text;
  final Color accent;
  final Color onAccent;
  final Color badge;

  static const light = _BlockColors(
    background: Color(0xFFF7F8FA),
    title: Color(0xFF14171F),
    text: Color(0xFF4A5160),
    accent: Color(0xFFD7373F),
    onAccent: Color(0xFFFFFFFF),
    badge: Color(0xFFFBE3E4),
  );

  static const dark = _BlockColors(
    background: Color(0xFF101217),
    title: Color(0xFFF2F4F8),
    text: Color(0xFFB4BAC6),
    accent: Color(0xFFFF6B70),
    onAccent: Color(0xFF101217),
    badge: Color(0xFF3A1F22),
  );
}

class _WarningBadge extends StatelessWidget {
  const _WarningBadge({required this.colors});

  final _BlockColors colors;

  @override
  Widget build(BuildContext context) {
    return ExcludeSemantics(
      child: Container(
        width: 88,
        height: 88,
        alignment: Alignment.center,
        decoration: BoxDecoration(
          color: colors.badge,
          shape: BoxShape.circle,
        ),
        child: Text(
          '!',
          style: TextStyle(
            color: colors.accent,
            fontSize: 44,
            height: 1,
            fontWeight: FontWeight.w800,
          ),
        ),
      ),
    );
  }
}

class _CheckAgainButton extends StatefulWidget {
  const _CheckAgainButton({
    required this.label,
    required this.colors,
    required this.onPressed,
  });

  final String label;
  final _BlockColors colors;
  final Future<void> Function() onPressed;

  @override
  State<_CheckAgainButton> createState() => _CheckAgainButtonState();
}

class _CheckAgainButtonState extends State<_CheckAgainButton> {
  // The scope can be above WidgetsApp, which has the default shortcuts.
  static const Map<ShortcutActivator, Intent> _shortcuts = {
    SingleActivator(LogicalKeyboardKey.enter): ActivateIntent(),
    SingleActivator(LogicalKeyboardKey.numpadEnter): ActivateIntent(),
    SingleActivator(LogicalKeyboardKey.space): ActivateIntent(),
    SingleActivator(LogicalKeyboardKey.select): ActivateIntent(),
  };

  final FocusNode _focusNode = FocusNode();
  bool _busy = false;
  bool _showsFocus = false;

  @override
  void initState() {
    super.initState();
    // Not autofocus: that does nothing when the covered app had the focus.
    _focusNode.requestFocus();
  }

  @override
  void dispose() {
    _focusNode.dispose();
    super.dispose();
  }

  Future<void> _press() async {
    if (_busy) return;
    setState(() => _busy = true);
    try {
      await widget.onPressed();
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    return Semantics(
      button: true,
      enabled: !_busy,
      child: FocusableActionDetector(
        focusNode: _focusNode,
        shortcuts: _shortcuts,
        actions: {ActivateIntent: CallbackAction<ActivateIntent>(onInvoke: (_) => _press())},
        onShowFocusHighlight: (shows) => setState(() => _showsFocus = shows),
        child: GestureDetector(
          onTap: _press,
          behavior: HitTestBehavior.opaque,
          child: AnimatedOpacity(
            opacity: _busy ? 0.5 : 1,
            duration: const Duration(milliseconds: 150),
            child: Container(
              constraints: const BoxConstraints(minHeight: 52, minWidth: 200),
              padding: const EdgeInsets.symmetric(horizontal: 28, vertical: 14),
              alignment: Alignment.center,
              decoration: BoxDecoration(
                color: widget.colors.accent,
                borderRadius: BorderRadius.circular(14),
              ),
              foregroundDecoration: _showsFocus
                  ? BoxDecoration(
                      border: Border.all(color: widget.colors.title, width: 3),
                      borderRadius: BorderRadius.circular(14),
                    )
                  : null,
              child: Text(
                widget.label,
                style: TextStyle(
                  color: widget.colors.onAccent,
                  fontSize: 17,
                  fontWeight: FontWeight.w600,
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}
