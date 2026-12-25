import 'dart:async';

import 'package:flutter/widgets.dart';

import 'runtime_guard.dart';

/// Keeps the app out of screenshots and recordings while [child] is in the tree.
/// Put it around each page or dialog that shows a secret:
///
/// ```dart
/// RuntimeGuardCaptureBlock(
///   onResult: (isBlocked) => setState(() => showsWarning = !isBlocked),
///   child: const RecoveryPhrase(),
/// )
/// ```
///
/// It counts the open secret pages, so the block ends only after the last one
/// closes. A page under another page is still open. On Windows, an app with one Flutter
/// engine for each window must use it only in one of them, see `doc/limits.md`. It uses
/// [RuntimeGuard.setScreenCaptureBlocked], with the same limits: it works on
/// Android and Windows, and it hides the full app, not only [child]. On each other
/// system nothing is hidden and [onResult] gets false.
class RuntimeGuardCaptureBlock extends StatefulWidget {
  /// Creates the block.
  const RuntimeGuardCaptureBlock({super.key, required this.child, this.onResult, this.guard});

  /// The secret content.
  final Widget child;

  /// Gets the answer of the system: false means that a picture of the screen can
  /// show the secret. It runs again only when the answer changes, for example on
  /// Windows when the window comes after the first frame.
  final ValueChanged<bool>? onResult;

  /// The guard that makes the call. The default is [RuntimeGuard.instance].
  final RuntimeGuard? guard;

  @override
  State<RuntimeGuardCaptureBlock> createState() => _RuntimeGuardCaptureBlockState();
}

class _RuntimeGuardCaptureBlockState extends State<RuntimeGuardCaptureBlock> with WidgetsBindingObserver {
  late final RuntimeGuard _guard = widget.guard ?? RuntimeGuard.instance;
  Timer? _retry;
  bool? _isBlocked;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    unawaited(_tell(_guard.openSecretPage()));
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _retry?.cancel();
    unawaited(_guard.closeSecretPage());
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed) _askAgain();
  }

  void _askAgain() => unawaited(_tell(_guard.applyCaptureBlock()));

  Future<void> _tell(Future<bool> answer) async {
    final isBlocked = await answer;
    if (!mounted) return;
    // The window of a Windows app comes after the first frame.
    if (!isBlocked) _retry ??= Timer(const Duration(seconds: 1), _askAgain);
    if (isBlocked == _isBlocked) return;
    _isBlocked = isBlocked;
    widget.onResult?.call(isBlocked);
  }

  @override
  Widget build(BuildContext context) => widget.child;
}
