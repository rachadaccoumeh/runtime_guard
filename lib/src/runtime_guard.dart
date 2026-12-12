import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/widgets.dart';

import 'device_id.dart';
import 'guard_config.dart';
import 'install_source.dart';
import 'installed_app.dart';
import 'messages.g.dart';
import 'obfuscation_canary.dart';
import 'reason_strength.dart';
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
    Threat.locationSpoofing,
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
  Future<void> _lifecycle = Future<void>.value();
  bool _closing = false;

  /// The longest time that [RuntimeGuardConfig.beforeClose] can delay the
  /// close action.
  static const Duration _beforeCloseLimit = Duration(seconds: 3);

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
  ///
  /// It does not throw when the platform side fails: the checks then
  /// report [CheckState.unknown].
  Future<List<ThreatResult>> start(RuntimeGuardConfig config) async {
    await _serialized(() async {
      await _stop();
      await _setUp(config);
    });
    // A later start() or stop() can run before this line.
    return identical(_config, config) ? scan() : const [];
  }

  /// Stops the listeners and the timer, and removes the block screen.
  Future<void> stop() => _serialized(_stop);

  /// Runs all selected checks now, for example before a sensitive
  /// action. When a scan is in progress, its results are returned.
  Future<List<ThreatResult>> scan() {
    final config = _config;
    if (config == null) {
      throw StateError('RuntimeGuard.start() must complete before scan().');
    }
    final running = _runningScan;
    if (running != null) return running;
    final scan = _scan(config);
    _runningScan = scan;
    return scan.whenComplete(() {
      if (identical(_runningScan, scan)) _runningScan = null;
    });
  }

  /// Gives the time check a trusted time from your server. Call it after
  /// each response that carries the server time.
  Future<void> setTrustedTime(DateTime serverTime) =>
      _host.setTrustedTime(serverTime.millisecondsSinceEpoch);

  /// Accepts this device as the new home of the app data. Call it after
  /// [Threat.deviceBinding] or [Threat.appReinstalled] reported a threat and
  /// your app verified the user again, for example with a new sign-in.
  /// The next scan records this device.
  Future<void> resetDeviceBinding() => _host.resetDeviceBinding();

  /// Reads how the app came to the device: a store, a test channel, a
  /// package file or a developer tool. The guard does not need to be
  /// started. The answer does not change while the app runs.
  ///
  /// It does not throw: when the platform side fails, the kind is
  /// [InstallSourceKind.unknown].
  Future<InstallSource> installSource() async {
    try {
      final source = await _host.installSource();
      return InstallSource(
        kind: source.kind,
        installer: source.installer,
        signals: List.unmodifiable(source.signals),
      );
    } on Exception {
      return const InstallSource(kind: InstallSourceKind.unknown, signals: ['platform_error']);
    }
  }

  /// Gives one identifier for this app on this device. It stays the same
  /// when the user removes the app and installs it again. The guard does
  /// not need to be started.
  ///
  /// An app that already has an identifier gives it as [existingId]. iOS
  /// stores it when the package has no identifier yet, so the users keep
  /// their identifier. Android always gives the identifier of the system.
  ///
  /// It does not throw: when the platform side fails, the kind is
  /// [DeviceIdKind.unknown].
  Future<DeviceId> deviceId({String? existingId}) async {
    try {
      final id = await _host.deviceId(existingId);
      return DeviceId(kind: id.kind, value: id.value, signals: List.unmodifiable(id.signals));
    } on Exception {
      return const DeviceId(kind: DeviceIdKind.unknown, signals: ['platform_error']);
    }
  }

  /// Android: reads the name and the icon of an other app, for example to
  /// tell the end user which app to remove. The package name is the part
  /// after the `:` of a [Threat.malware] reason. The guard does not need
  /// to be started.
  ///
  /// Returns null when the app is not installed, when the system does not
  /// show it to this app, on iOS, and when the platform side fails.
  Future<InstalledApp?> installedApp(String packageName) async {
    try {
      final app = await _host.installedApp(packageName);
      return app == null
          ? null
          : InstalledApp(packageName: app.packageName, label: app.label, icon: app.icon);
    } on Exception {
      return null;
    }
  }

  /// Android: the SHA-256 hashes of the certificates that signed this
  /// installed app. iOS: its Team ID. Use it to find the values for
  /// [AndroidGuardConfig.signingCertificateHashes] and
  /// [IosGuardConfig.teamIds]: run a build from the store test track and
  /// read the result. With Play App Signing, that build has the key of
  /// Google Play.
  ///
  /// The guard does not need to be started. Empty when the system gives
  /// no value, for example in an iOS simulator, and when the platform
  /// side fails.
  Future<List<String>> appSigners() async {
    try {
      return await _host.appSigners();
    } on Exception {
      return const [];
    }
  }

  /// Runs one check with [config], with no action and nothing on
  /// [results]. For [RuntimeGuardSecrets].
  @internal
  Future<ThreatResult> checkOnce(Threat threat, RuntimeGuardConfig config) async {
    final checked = _withoutIgnoredReasons(await _runCheck(threat, _nativeConfig(config), config.scanTimeout), config);
    return ThreatResult(
      threat: checked.threat,
      state: checked.state,
      reasons: List.unmodifiable(checked.reasons),
      isThreat: _isThreat(checked, config),
      action: ThreatAction.report,
    );
  }

  /// Removes [threat] from the block screen. Use it for an event that has
  /// no end, for example [Threat.screenshot].
  void dismiss(Threat threat) => _setBlocking(threat, null);

  /// Hides the app content in screenshots, recordings and the recent-apps
  /// view. Returns false when the protection is not applied.
  Future<bool> setScreenCaptureBlocked(bool blocked) =>
      _protection(() => _host.setScreenCaptureBlocked(blocked));

  /// Protects the app against windows that other apps draw over it.
  /// Returns false when the protection is not applied.
  Future<bool> setOverlayWindowsBlocked(bool blocked) =>
      _protection(() => _host.setOverlayWindowsBlocked(blocked));

  /// Lets only assistive tools read or control the screen. Returns false
  /// when the protection is not applied.
  Future<bool> setScreenControlBlocked(bool blocked) =>
      _protection(() => _host.setScreenControlBlocked(blocked));

  /// iOS: covers the app with a blur while it is not active. iOS takes the
  /// picture for the app switcher at that time, so the picture shows the
  /// blur, not your data. Returns false when the protection is not applied,
  /// and on Android: there, [setScreenCaptureBlocked] also hides the app in
  /// the recent-apps view.
  Future<bool> setAppSwitcherCovered(bool covered) =>
      _protection(() => _host.setAppSwitcherCovered(covered));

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

  /// Runs [action] after each earlier start() and stop() completed, so
  /// two calls never set up or tear down the guard at the same time.
  Future<void> _serialized(Future<void> Function() action) {
    final result = _lifecycle.then((_) => action());
    _lifecycle = result.catchError((Object _) {});
    return result;
  }

  Future<void> _setUp(RuntimeGuardConfig config) async {
    assert(
      [
        ...config.android.signingCertificateHashes,
        ...config.android.blockedSigningCertificateHashes,
      ].every(_isSha256Hex),
      'signingCertificateHashes and blockedSigningCertificateHashes must hold '
      'SHA-256 hashes: 64 hex characters each.',
    );
    _config = config;
    WidgetsFlutterBinding.ensureInitialized().addObserver(this);
    RuntimeGuardFlutterApi.setUp(_ResultReceiver(_handle));

    final liveThreats = config.checks.keys.where(_liveThreats.contains).toList();
    if (liveThreats.isNotEmpty) {
      try {
        await _host.startMonitoring(liveThreats);
      } on Exception {
        liveThreats.where(_liveOnlyThreats.contains).map(_platformError).forEach(_handle);
      }
    }

    final interval = config.rescanInterval;
    if (interval != null) {
      _rescanTimer = Timer.periodic(interval, (_) {
        if (isStarted) unawaited(scan());
      });
    }
  }

  Future<void> _stop() async {
    if (_config == null) return;
    _config = null;
    _runningScan = null;
    _rescanTimer?.cancel();
    _rescanTimer = null;
    WidgetsBinding.instance.removeObserver(this);
    RuntimeGuardFlutterApi.setUp(null);
    _latest.clear();
    _blockingThreats.value = const [];
    try {
      await _host.stopMonitoring();
    } on Exception {
      // The listeners end with the platform side. Nothing more to stop.
    }
  }

  Future<bool> _protection(Future<bool> Function() apply) async {
    try {
      return await apply();
    } on Exception {
      return false;
    }
  }

  /// Calls the hook of the app, then ends the process. A second close
  /// result while the hook runs does not call it again.
  Future<void> _close(ThreatResult result, RuntimeGuardConfig config) async {
    if (_closing) return;
    _closing = true;
    final beforeClose = config.beforeClose;
    if (beforeClose != null) {
      try {
        await beforeClose(result).timeout(_beforeCloseLimit);
      } on Object {
        // The app must close also when its hook fails or is too slow.
      }
    }
    try {
      await _host.closeApp();
    } on Exception {
      // The result of the check is already published to the app.
    } finally {
      _closing = false;
    }
  }

  static bool _isSha256Hex(String hash) =>
      RegExp(r'^[0-9a-fA-F]{64}$').hasMatch(hash.replaceAll(RegExp('[^0-9a-zA-Z]'), ''));

  static CheckResultMessage _platformError(Threat threat, [String reason = 'platform_error']) =>
      CheckResultMessage(threat: threat, state: CheckState.unknown, reasons: [reason]);

  /// Each check is a call of its own with its own time limit: a slow
  /// check loses only its own result, not the results of the others.
  Future<List<ThreatResult>> _scan(RuntimeGuardConfig config) async {
    final threats = config.checks.keys.where((t) => !_liveOnlyThreats.contains(t));
    final nativeConfig = _nativeConfig(config);
    final messages = await Future.wait([
      for (final threat in threats) _runCheck(threat, nativeConfig, config.scanTimeout),
    ]);
    // The configuration can change while the native scan runs.
    if (!identical(config, _config)) return const [];
    return [
      for (final message in messages)
        if (_handle(message) case final result?) result,
    ];
  }

  /// A check that did not run is "unknown". It is never "clean".
  Future<CheckResultMessage> _runCheck(
    Threat threat,
    NativeConfigMessage nativeConfig,
    Duration timeout,
  ) async {
    try {
      final messages = await _host.runChecks([threat], nativeConfig).timeout(timeout);
      return messages.firstWhere((m) => m.threat == threat, orElse: () => _platformError(threat));
    } on TimeoutException {
      return _platformError(threat, 'scan_timeout');
    } on Exception {
      return _platformError(threat);
    }
  }

  NativeConfigMessage _nativeConfig(RuntimeGuardConfig config) => NativeConfigMessage(
        androidSigningCertificateHashes: config.android.signingCertificateHashes,
        androidPackageNames: config.android.packageNames,
        androidAllowedInstallers: config.android.allowedInstallers,
        androidBlockedPackageNames: config.android.blockedPackageNames,
        androidBlockedSigningCertificateHashes: config.android.blockedSigningCertificateHashes,
        androidRiskyPermissionSets: config.android.riskyPermissionSets,
        androidTrustedAppSources: config.android.trustedAppSources,
        iosBundleIds: config.ios.bundleIds,
        iosTeamIds: config.ios.teamIds,
        iosAllowedMarketplaces: config.ios.allowedMarketplaces,
        iosAccessoryLocationIsThreat: config.ios.accessoryLocationIsThreat,
        // A development build must stay open for the debugger.
        iosDenyDebugger: config.ios.denyDebugger && kReleaseMode,
        timeToleranceSeconds: config.timeTolerance.inSeconds,
      );

  /// Publishes one native result and applies its action. Returns null for
  /// a threat that the configuration does not select.
  ThreatResult? _handle(CheckResultMessage message) {
    final config = _config;
    final action = config?.checks[message.threat];
    if (config == null || action == null) return null;

    final checked = _withoutIgnoredReasons(
      message.threat == Threat.obfuscationIssues ? _withDartObfuscation(message) : message,
      config,
    );
    final result = ThreatResult(
      threat: checked.threat,
      state: checked.state,
      reasons: List.unmodifiable(checked.reasons),
      isThreat: _isThreat(checked, config),
      action: action,
    );
    _latest[result.threat] = result;
    _results.add(result);
    _apply(result, config);
    return result;
  }

  /// A detected result with no reason left after the removal is clean.
  CheckResultMessage _withoutIgnoredReasons(CheckResultMessage message, RuntimeGuardConfig config) {
    if (message.state != CheckState.detected || config.ignoredReasons.isEmpty) return message;
    final kept = message.reasons.where((r) => !config.ignoredReasons.contains(reasonKey(r))).toList();
    if (kept.length == message.reasons.length) return message;
    return CheckResultMessage(
      threat: message.threat,
      state: kept.isEmpty ? CheckState.clean : CheckState.detected,
      reasons: kept,
    );
  }

  /// A detected result is a threat when the check is strict, when it gives
  /// no reason, or when one reason is strong.
  bool _isThreat(CheckResultMessage message, RuntimeGuardConfig config) => switch (message.state) {
        CheckState.detected => config.strictThreats.contains(message.threat) ||
            message.reasons.isEmpty ||
            message.reasons.any(
              (r) => reasonStrength(message.threat, r, config.reasonStrengths) == ReasonStrength.strong,
            ),
        CheckState.unknown => config.unknownIsThreat.contains(message.threat),
        _ => false,
      };

  void _apply(ThreatResult result, RuntimeGuardConfig config) {
    final acts = config.enforce && result.isThreat;
    // The close action also blocks: the app stays covered until the process ends.
    final blocks = acts && result.action != ThreatAction.report;
    _setBlocking(result.threat, blocks ? result : null);
    if (acts && result.action == ThreatAction.close) unawaited(_close(result, config));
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
