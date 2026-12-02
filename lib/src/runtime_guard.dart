import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/widgets.dart';

import 'guard_config.dart';
import 'messages.g.dart';
import 'obfuscation_canary.dart';
import 'threat_result.dart';

/// Runs the selected checks and applies the selected actions.
///
/// ```dart
/// await RuntimeGuard.instance.start(
///   RuntimeGuardConfig(
///     enforce: kReleaseMode,
///     checks: {
///       Threat.privilegedAccess: ThreatAction.blockScreen,
///       Threat.systemVPN: ThreatAction.report,
///     },
///   ),
/// );
/// ```
class RuntimeGuard with WidgetsBindingObserver {
  RuntimeGuard._(this._host);

  /// Creates a guard that talks to [host]. For tests only.
  @visibleForTesting
  RuntimeGuard.withHost(RuntimeGuardHostApi host) : this._(host);

  /// The guard of the app.
  static final RuntimeGuard instance = RuntimeGuard._(RuntimeGuardHostApi());

  /// Threats that are events. A scan cannot read them: only a live
  /// listener reports them.
  static const Set<Threat> _liveOnlyThreats = {
    Threat.screenshot,
    Threat.screenRecording,
    Threat.ongoingCall,
  };

  /// Threats that have a live listener.
  static const Set<Threat> _liveThreats = {
    ..._liveOnlyThreats,
    Threat.timeSpoofing,
  };

  final RuntimeGuardHostApi _host;
  final StreamController<ThreatResult> _results =
      StreamController<ThreatResult>.broadcast();
  final ValueNotifier<List<ThreatResult>> _blockingThreats =
      ValueNotifier<List<ThreatResult>>(const []);
  final Map<Threat, ThreatResult> _latest = {};

  RuntimeGuardConfig? _config;
  Timer? _rescanTimer;
  Future<List<ThreatResult>>? _runningScan;

  /// Each result, from scans and from live listeners.
  Stream<ThreatResult> get results => _results.stream;

  /// The threats that block the app now. `RuntimeGuardScope` shows the
  /// block screen while this list is not empty.
  ValueListenable<List<ThreatResult>> get blockingThreats => _blockingThreats;

  /// The newest result of each check.
  Map<Threat, ThreatResult> get latestResults => Map.unmodifiable(_latest);

  /// True between [start] and [stop].
  bool get isStarted => _config != null;

  /// Starts the guard with [config], runs the first scan and returns its
  /// results. A second call replaces the configuration.
  Future<List<ThreatResult>> start(RuntimeGuardConfig config) async {
    await stop();
    _config = config;
    WidgetsFlutterBinding.ensureInitialized().addObserver(this);
    RuntimeGuardFlutterApi.setUp(_ResultReceiver(_handle));

    final liveThreats = config.checks.keys.where(_liveThreats.contains).toList();
    if (liveThreats.isNotEmpty) await _host.startMonitoring(liveThreats);

    final interval = config.rescanInterval;
    if (interval != null) {
      _rescanTimer = Timer.periodic(interval, (_) => unawaited(scan()));
    }
    return scan();
  }

  /// Stops the listeners and the timer, and removes the block screen.
  Future<void> stop() async {
    if (_config == null) return;
    _config = null;
    _rescanTimer?.cancel();
    _rescanTimer = null;
    WidgetsBinding.instance.removeObserver(this);
    RuntimeGuardFlutterApi.setUp(null);
    _latest.clear();
    _blockingThreats.value = const [];
    await _host.stopMonitoring();
  }

  /// Runs all selected checks now, for example before a sensitive
  /// action. When a scan is in progress, its results are returned.
  Future<List<ThreatResult>> scan() {
    final config = _config;
    if (config == null) {
      throw StateError('RuntimeGuard.start() must complete before scan().');
    }
    return _runningScan ??= _scan(config).whenComplete(() => _runningScan = null);
  }

  /// Gives the time check a trusted time from your server. Call it after
  /// each response that carries the server time.
  Future<void> setTrustedTime(DateTime serverTime) =>
      _host.setTrustedTime(serverTime.millisecondsSinceEpoch);

  /// Removes [threat] from the block screen. Use it for an event that has
  /// no end, for example [Threat.screenshot].
  void dismiss(Threat threat) => _setBlocking(threat, null);

  /// Hides the app content in screenshots, recordings and the recent-apps
  /// view. Returns false when the platform has no such protection.
  Future<bool> setScreenCaptureBlocked(bool blocked) =>
      _host.setScreenCaptureBlocked(blocked);

  /// Protects the app against windows that other apps draw over it.
  /// Returns false when the platform has no such protection.
  Future<bool> setOverlayWindowsBlocked(bool blocked) =>
      _host.setOverlayWindowsBlocked(blocked);

  /// Lets only assistive tools read or control the screen. Returns false
  /// when the platform has no such protection.
  Future<bool> setScreenControlBlocked(bool blocked) =>
      _host.setScreenControlBlocked(blocked);

  /// Handles a result as if the platform sent it. For tests only.
  @visibleForTesting
  ThreatResult? debugHandleNativeResult(CheckResultMessage message) => _handle(message);

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    final config = _config;
    if (state == AppLifecycleState.resumed && config != null && config.rescanOnResume) {
      unawaited(scan());
    }
  }

  Future<List<ThreatResult>> _scan(RuntimeGuardConfig config) async {
    final threats =
        config.checks.keys.where((t) => !_liveOnlyThreats.contains(t)).toList();
    if (threats.isEmpty) return const [];
    final messages = await _host.runChecks(threats, _nativeConfig(config));
    // The configuration can change while the native scan runs.
    if (!identical(config, _config)) return const [];
    return [
      for (final message in messages)
        if (_handle(message) case final result?) result,
    ];
  }

  NativeConfigMessage _nativeConfig(RuntimeGuardConfig config) => NativeConfigMessage(
        androidSigningCertificateHashes: config.android.signingCertificateHashes,
        androidPackageNames: config.android.packageNames,
        androidAllowedInstallers: config.android.allowedInstallers,
        iosBundleIds: config.ios.bundleIds,
        iosAllowedMarketplaces: config.ios.allowedMarketplaces,
        timeToleranceSeconds: config.timeTolerance.inSeconds,
      );

  /// Publishes one native result and applies its action. Returns null for
  /// a threat that the configuration does not select.
  ThreatResult? _handle(CheckResultMessage message) {
    final config = _config;
    final action = config?.checks[message.threat];
    if (config == null || action == null) return null;

    final checked = message.threat == Threat.obfuscationIssues
        ? _withDartObfuscation(message)
        : message;
    final isThreat = checked.state == CheckState.detected ||
        (checked.state == CheckState.unknown &&
            config.unknownIsThreat.contains(checked.threat));
    final result = ThreatResult(
      threat: checked.threat,
      state: checked.state,
      reasons: List.unmodifiable(checked.reasons),
      isThreat: isThreat,
      action: action,
    );
    _latest[result.threat] = result;
    _results.add(result);
    _apply(result, enforce: config.enforce);
    return result;
  }

  void _apply(ThreatResult result, {required bool enforce}) {
    final blocks = enforce && result.isThreat && result.action == ThreatAction.blockScreen;
    _setBlocking(result.threat, blocks ? result : null);
    if (enforce && result.isThreat && result.action == ThreatAction.close) {
      unawaited(_host.closeApp());
    }
  }

  void _setBlocking(Threat threat, ThreatResult? result) {
    final current = _blockingThreats.value;
    final others = current.where((r) => r.threat != threat).toList();
    if (result == null && others.length == current.length) return;
    _blockingThreats.value = List.unmodifiable([...others, if (result != null) result]);
  }

  /// The Dart code has its own obfuscation, which only Dart can check.
  CheckResultMessage _withDartObfuscation(CheckResultMessage native) {
    if (isDartCodeObfuscated()) {
      return native.state == CheckState.notSupported
          ? CheckResultMessage(threat: native.threat, state: CheckState.clean, reasons: const [])
          : native;
    }
    return CheckResultMessage(
      threat: native.threat,
      state: CheckState.detected,
      reasons: [
        if (native.state == CheckState.detected) ...native.reasons,
        'dart_not_obfuscated',
      ],
    );
  }
}

class _ResultReceiver implements RuntimeGuardFlutterApi {
  _ResultReceiver(this._onResult);

  final void Function(CheckResultMessage) _onResult;

  @override
  void onResult(CheckResultMessage result) => _onResult(result);
}
