import 'dart:async';
import 'dart:convert';
import 'dart:math';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';

import 'clock_record_store.dart';
import 'device_id.dart';
import 'device_key.dart';
import 'guard_config.dart';
import 'install_source.dart';
import 'installed_app.dart';
import 'messages.g.dart';
import 'reason_table.dart';
import 'result_judge.dart';
import 'page_rules_web.dart';
import 'system_checks.dart';
import 'system_fact.dart';
import 'system_name_io.dart' if (dart.library.js_interop) 'system_name_web.dart';
import 'threat_result.dart';
import 'trusted_time_range.dart';
import 'unsupported_host.dart';

/// Runs the selected checks and applies the selected actions.
///
/// Start with a configuration that only reports. Turn on an action when the
/// reports of real users are clean, see `doc/rollout.md`.
///
/// ```dart
/// await RuntimeGuard.instance.start(
///   const RuntimeGuardConfig(
///     enforce: false,
///     checks: {
///       Threat.privilegedAccess: ThreatAction.report,
///       Threat.systemVPN: ThreatAction.report,
///     },
///   ),
/// );
/// ```
class RuntimeGuard with WidgetsBindingObserver {
  RuntimeGuard._(
    this._host, [
    this._focusScanInterval = const Duration(seconds: 30),
    this._now = DateTime.now,
  ]);

  /// Creates a guard that talks to [host]. For tests only. [now] is the
  /// device clock of [updateTrustedTime] on Android and iOS.
  @visibleForTesting
  RuntimeGuard.withHost(
    RuntimeGuardHostApi host, {
    Duration focusScanInterval = const Duration(seconds: 30),
    DateTime Function() now = DateTime.now,
  }) : this._(host, focusScanInterval, now);

  /// The guard of the app.
  static final RuntimeGuard instance = RuntimeGuard._(platformHost());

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

  /// The reasons of a check that gave no answer.
  static const String _timeoutReason = 'scan_timeout';
  static const String _noNativeSideReason = 'native_side_missing';
  static const String _errorReason = 'platform_error';

  /// Android 17 and later give these reasons when the setting is off.
  static const Set<String> _hiddenOffReasons = {
    'developer_options_unreadable',
    'usb_debugging_unreadable',
    'wireless_debugging_unreadable',
  };

  final RuntimeGuardHostApi _host;
  final DateTime Function() _now;

  /// The shortest time between two scans when the app only lost the focus,
  /// for example during a permission question or a fingerprint prompt.
  final Duration _focusScanInterval;
  final StreamController<ThreatResult> _results =
      StreamController<ThreatResult>.broadcast();
  final ValueNotifier<List<ThreatResult>> _blockingThreats =
      ValueNotifier<List<ThreatResult>>(const []);
  final Map<Threat, ThreatResult> _latest = {};

  /// The order number of each result in [_latest]. A check gets its number
  /// when it starts, a live result when it arrives.
  final Map<Threat, int> _latestOrder = {};
  int _order = 0;

  /// Changes on each stop, so a check that started before it is known.
  int _run = 0;

  RuntimeGuardConfig? _config;
  Timer? _rescanTimer;
  Future<List<ThreatResult>>? _runningScan;

  /// The checks of a scan that did not end yet.
  final Map<Threat, Future<ThreatResult?>> _openChecks = {};

  /// The checks that wait for the open one of the same threat.
  final Map<Threat, Future<ThreatResult?>> _nextChecks = {};

  /// Runs from the start of the last scan.
  final Stopwatch _sinceScan = Stopwatch();
  bool _wasInBackground = false;

  /// The last start() or stop(), or null when none runs. A completed future
  /// must not stay here: it belongs to the zone that made it, so a widget
  /// test would wait for it without end.
  Future<void>? _lifecycle;
  bool _closing = false;

  /// The threats that already had their call of
  /// [RuntimeGuardConfig.beforeClose].
  final Set<Threat> _closeReported = {};

  /// The threats that came while [RuntimeGuardConfig.beforeClose] ran for
  /// another one. Each gets its own call after it.
  final Map<Threat, ThreatResult> _closeWaiting = {};

  /// The last value of [setScreenCaptureBlocked].
  bool _blocksCapture = false;

  /// The secret pages that are open now, see [openSecretPage].
  int _secretPages = 0;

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
  /// results. A second call replaces the configuration. A threat that blocks
  /// the app then stays on the block screen until the new check gives its
  /// first result, when [config] also blocks for it. A screenshot has no later
  /// result: its block stays until [dismiss].
  ///
  /// Do not wait for it before `runApp`: it returns after the slowest check,
  /// and the user sees only the launch screen in that time.
  ///
  /// It does not throw when the platform side fails: the checks then
  /// report [CheckState.unknown]. On a system other than Android and iOS, a
  /// check that the package does not have there reports [CheckState.notSupported].
  /// A debug build prints one line with your checks that the package has on this
  /// system. The README has the same as a table, "What works where".
  Future<List<ThreatResult>> start(RuntimeGuardConfig config) async {
    await _serialized(() async {
      _debugCheck(config);
      await _stop(next: config);
      await _setUp(config);
    });
    // A later start() or stop() can run before this line.
    return identical(_config, config) ? scan() : const [];
  }

  /// Stops the listeners and the timer, and removes the block screen.
  Future<void> stop() => _serialized(_stop);

  /// Runs all selected checks now, for example before a sensitive
  /// action. When a scan is in progress, its results are returned.
  ///
  /// Each result goes to [results], and its action runs, when its check
  /// is ready. The returned list comes after the slowest check. When a newer
  /// result of the same threat came during a check, for example from a live
  /// listener, the list has the newer result.
  Future<List<ThreatResult>> scan() {
    final config = _config;
    if (config == null) {
      throw StateError('RuntimeGuard.start() must complete before scan() or serverReport().');
    }
    return _runningScan ?? _startScan(config);
  }

  /// Reads the state of now, for example after the user changed a setting. A
  /// scan that already runs can have results from before the change, so each
  /// check runs again. A check that is still open runs again after it ended:
  /// two runs of one check never go on at the same time.
  @internal
  Future<List<ThreatResult>> scanAgain() {
    final config = _config;
    return config == null ? Future.value(const []) : _startScan(config, again: true);
  }

  Future<List<ThreatResult>> _startScan(RuntimeGuardConfig config, {bool again = false}) {
    final scan = _scan(config, again: again);
    _runningScan = scan;
    return scan.whenComplete(() {
      if (identical(_runningScan, scan)) _runningScan = null;
    });
  }

  /// Runs a new scan and gives its results as one JSON text for your server.
  /// Use it for one sensitive action, for example a payment.
  ///
  /// [challenge] is a new random value of your server for this action: 16 to
  /// 256 characters, only letters, digits and `-_.+/=`, or the call throws an
  /// [ArgumentError]. A scan that already runs does not answer: the report
  /// waits for it and then runs its own.
  ///
  /// The text has the challenge, the name of the system (`android`, `ios`,
  /// `windows`, `macos`, `linux`, `web`, or another one, for example `tvos`), the
  /// time of the device, and for each check the state, `isThreat` and the reason
  /// keys. The name of the system is what the app says, not a proof: a changed
  /// app can send another one. The text has no name of another app and no device
  /// id. A check that gave no answer stays in it as `unknown`.
  /// [Threat.screenshot], [Threat.screenRecording] and [Threat.ongoingCall]
  /// are not in it, because a scan does not read them.
  ///
  /// It throws a [StateError] when the guard is not started, and when it stops
  /// or starts again before the report is ready. The results also go to
  /// [results] and their actions run, as for [scan].
  ///
  /// **It is a report and not a proof.** A hook inside the app can send
  /// `clean`, and `clean` can hide a source that was not read. Bind the exact
  /// bytes of the text to a device proof (Play Integrity, App Attest), see
  /// `doc/server.md`.
  Future<String> serverReport(String challenge) async {
    if (!RegExp(r'^[A-Za-z0-9_.+/=-]{16,256}$').hasMatch(challenge)) {
      throw ArgumentError('must have 16 to 256 characters, only letters, digits and -_.+/=', 'challenge');
    }
    final run = _run;
    while (_runningScan != null || _openChecks.isNotEmpty) {
      await (_runningScan ?? Future.wait(_openChecks.values.toList()));
    }
    final results = await scan();
    // An empty list from a scan that stopped must not look like a good report.
    if (run != _run) {
      throw StateError('RuntimeGuard stopped or started again before the server report was ready.');
    }
    return jsonEncode({
      'format': 1,
      'challenge': challenge,
      'platform': systemName,
      'time': DateTime.now().toUtc().toIso8601String(),
      'results': [
        for (final result in results)
          {
            'threat': result.threat.name,
            'state': result.state.name,
            'isThreat': result.isThreat,
            'reasons': result.reasonKeys,
          },
      ],
    });
  }

  /// Runs [fetch], a request of your app for the time of your server, and gives
  /// the answer to the time check when it is fresh. Use it in place of
  /// [setTrustedTime]: it finds an answer that is too old.
  ///
  /// Returns false when the request took more than 10 seconds, also when the
  /// system stopped the app in that time. Ask again then. An error of [fetch]
  /// goes to your app. Give the request a time limit in [fetch]: this call
  /// waits for it. A system with no time check, for example tvOS, always
  /// returns false and does not run [fetch].
  ///
  /// ```dart
  /// final isFresh = await RuntimeGuard.instance.updateTrustedTime(readServerTime);
  /// ```
  ///
  /// The answer must be from your server and not from a cache, see
  /// `doc/network-and-storage.md`.
  ///
  /// On Linux, macOS, Windows and web the package saves how long the request
  /// took, so the limit of the check is smaller than with [setTrustedTime]. On
  /// Android and iOS it cannot see a stop of the app in the last step, between
  /// Dart and the system, before that step ends: it then returns false, and
  /// the old answer stays until you ask again.
  Future<bool> updateTrustedTime(Future<DateTime> Function() fetch) async {
    if (_host case final UnsupportedHost host) {
      final isSaved = await host.updateTrustedTime(fetch);
      if (isSaved) _recheckTimeNow();
      return isSaved;
    }
    final watch = Stopwatch()..start();
    final start = _now();
    // Stopwatch can stop in sleep, and the user can change the clock.
    bool isFresh() =>
        max(watch.elapsedMilliseconds, _now().difference(start).inMilliseconds.abs()) <= ClockRecordStore.maxTrip;
    final time = await fetch();
    if (!isFresh()) return false;
    await _host.setTrustedTime(time.millisecondsSinceEpoch);
    // A check with the old answer would find a wrong clock on an honest device.
    if (!isFresh()) return false;
    _recheckTimeNow();
    return true;
  }

  /// Gives the earliest and the latest possible real time, for an expiry, an
  /// unlock date or a daily reward. It never uses the device clock. The guard
  /// does not need to be started.
  ///
  /// Linux, macOS, Windows: both ends when the device did not start again after
  /// the last trusted time. If not, only the earliest one. Web: always only the
  /// earliest one, because the timer of a browser can stop in sleep.
  ///
  /// The answer is empty with no trusted time, after an error, and **always on
  /// Android and iOS**: this version has no native part for it.
  ///
  /// On a desktop it reads a file, so it can take up to
  /// [RuntimeGuardConfig.scanTimeout].
  Future<TrustedTimeRange> trustedNow() async {
    final config = _config ?? const RuntimeGuardConfig(checks: {}, enforce: false);
    return switch (_host) {
      final UnsupportedHost host => host.trustedNow(config.timeTolerance, limit: config.scanTimeout),
      _ => const TrustedTimeRange(),
    };
  }

  /// Gives the time check a trusted time from your server. Prefer
  /// [updateTrustedTime], which refuses an old answer. Call this one after
  /// each response that carries the server time, at once: a time that waits
  /// makes a right clock look ahead.
  ///
  /// The package saves it on the device, so it also counts after a restart
  /// of the app, until the next trusted time. So a wrong time also stays.
  /// After a restart of the device, and on iOS also of the app, a right clock
  /// gives [CheckState.unknown] until the next one. See `doc/limits.md`.
  ///
  /// It also works on Linux, macOS, Windows and web, where each reason is weak.
  /// Without a trusted time, the check is [CheckState.notSupported] there. On a
  /// desktop this call waits up to 5 seconds for the save in a file. A slower
  /// save goes on, and the time counts for this run of the app from the start.
  ///
  /// When the guard is started and [Threat.timeSpoofing] is selected, that
  /// check then runs at once. This call does not wait for it: the result
  /// goes to [results] when it is not equal to the latest one.
  Future<void> setTrustedTime(DateTime serverTime) async {
    await _host.setTrustedTime(serverTime.millisecondsSinceEpoch);
    _recheckTimeNow();
  }

  void _recheckTimeNow() {
    final config = _config;
    if (config != null) _recheckTime(config, config.scanTimeout);
  }

  /// Accepts this device as the new home of the app data. Call it after
  /// [Threat.deviceBinding] or [Threat.appReinstalled] reported a threat and
  /// your app verified the user again, for example with a new sign-in.
  /// The next scan records this device and removes a block, so call [scan]
  /// after it. On Android and iOS it throws a [PlatformException] when the
  /// record of the old device cannot be deleted.
  ///
  /// On Windows, macOS and Linux it accepts this computer and keeps the value of
  /// [deviceId]. A damaged record is deleted. When the identifier of the
  /// computer or the disk gives an error, nothing changes and the next scan gives the
  /// same answer.
  Future<void> resetDeviceBinding() async {
    await _host.resetDeviceBinding();
    // A check that is still open can have read the old record.
    _runningScan = null;
    _openChecks
      ..remove(Threat.deviceBinding)
      ..remove(Threat.appReinstalled);
  }

  /// Reads how the app came to the device: a store, a test channel, a
  /// package file or a developer tool. The guard does not need to be
  /// started. The answer does not change while the app runs.
  ///
  /// Windows knows only the source of an MSIX package. macOS reads the kind of the
  /// certificate, so a copy on another website also gives
  /// [InstallSourceKind.developerId]. On Linux the user can change the values that it
  /// reads. An app in a folder of the user is [InstallSourceKind.unknown] on Windows and
  /// Linux. On web it is always [InstallSourceKind.unknown].
  ///
  /// It does not throw when the platform side fails: the kind is then
  /// [InstallSourceKind.unknown].
  Future<InstallSource> installSource() async {
    try {
      return await _ask(() async {
        final source = await _host.installSource();
        return InstallSource(
          kind: source.kind,
          installer: source.installer,
          signals: List.unmodifiable(source.signals),
        );
      });
    } on Exception catch (error) {
      return InstallSource(kind: InstallSourceKind.unknown, signals: List.unmodifiable([_failure(error)]));
    }
  }

  /// Gives one identifier for this app on this device. On Android and iOS it stays
  /// the same when the user removes the app and installs it again. The guard does
  /// not need to be started.
  ///
  /// On Windows, macOS and Linux the first call makes a random value and **stores it in
  /// a file of the app data**, so it goes away when this data is deleted. An app with no
  /// identifier in the system gets a new value when it moves to another folder: each
  /// Windows app that is not an MSIX package. On web there is no value.
  ///
  /// An app that already has an identifier gives it as [existingId]. iOS and
  /// a desktop store it when the package has no identifier yet, so the users keep
  /// their identifier. Android always gives the identifier of the system.
  ///
  /// On a desktop, a scan with [Threat.deviceBinding] makes the same file. So make the
  /// first call before [start] when your app uses [existingId] or [DeviceId.isNew].
  ///
  /// It does not throw when the platform side fails: the kind is then
  /// [DeviceIdKind.unknown].
  Future<DeviceId> deviceId({String? existingId}) async {
    try {
      return await _ask(() async {
        final id = await _host.deviceId(existingId);
        return DeviceId(kind: id.kind, value: id.value, signals: List.unmodifiable(id.signals));
      });
    } on Exception catch (error) {
      return DeviceId(kind: DeviceIdKind.unknown, signals: List.unmodifiable([_failure(error)]));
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
      final app = await _ask(() => _host.installedApp(packageName));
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
  /// macOS: the Team ID, for [MacosGuardConfig.teamIds]. Windows: the owner of the
  /// certificate in the `.exe` as `CN=<name>; O=<organization>`, or the package family name
  /// of an MSIX app, for [WindowsGuardConfig.signers]. Only when the system trusts the
  /// signature, so a build of `flutter build` has none. Linux and web: always empty.
  ///
  /// The guard does not need to be started. Empty when the system gives
  /// no value, for example in an iOS simulator, and when the platform
  /// side fails.
  Future<List<String>> appSigners() async {
    try {
      return await _ask(() async => [...await _host.appSigners()]);
    } on Exception {
      return const [];
    }
  }

  /// Runs one check with [config], with no action and nothing on
  /// [results]. For [RuntimeGuardSecrets].
  @internal
  Future<ThreatResult> checkOnce(Threat threat, RuntimeGuardConfig config) async {
    final message = await _runCheck(threat, config, config.scanTimeout);
    return _judge(message, config, ThreatAction.report);
  }

  /// Removes [threat] from the block screen. Use it for an event that has
  /// no end, for example [Threat.screenshot]. The "Check again" button of
  /// `RuntimeGuardScope` does this for a screenshot.
  void dismiss(Threat threat) {
    _forgetClose(threat);
    _setBlocking(threat, null);
  }

  /// Hides the app content in screenshots and recordings, on Android also in the
  /// recent-apps view. Returns false when the protection is not applied: always
  /// on iOS, macOS, Linux and web, which have no public call for it.
  ///
  /// For one secret page, use `RuntimeGuardCaptureBlock`. While such a page is
  /// open, false waits until it closes.
  ///
  /// Windows: a picture shows the window with no content, also for screen sharing,
  /// remote support and a magnifier. True means that each window of the app has the
  /// setting. A new window gets it at the next scan and when the app comes back to
  /// the front. Before the first frame the app has no window, and the answer is
  /// false: call it again then. **Microsoft says that this is not a security
  /// feature:** a photo of the screen or a changed app can still show the content.
  Future<bool> setScreenCaptureBlocked(bool blocked) {
    _blocksCapture = blocked;
    return applyCaptureBlock();
  }

  /// Applies the block again. For `RuntimeGuardCaptureBlock`.
  @internal
  Future<bool> applyCaptureBlock() =>
      _protection(() => _host.setScreenCaptureBlocked(_blocksCapture || _secretPages > 0));

  /// Counts one more secret page. For `RuntimeGuardCaptureBlock`.
  @internal
  Future<bool> openSecretPage() {
    _secretPages++;
    return applyCaptureBlock();
  }

  /// The end of one [openSecretPage].
  @internal
  Future<void> closeSecretPage() async {
    _secretPages--;
    if (_secretPages == 0) await applyCaptureBlock();
  }

  /// Protects the app against windows that other apps draw over it.
  /// Returns false when the protection is not applied.
  ///
  /// On Android 14 and later the system then also hides the content from
  /// accessibility services that are not assistive tools.
  Future<bool> setOverlayWindowsBlocked(bool blocked) =>
      _protection(() => _host.setOverlayWindowsBlocked(blocked));

  /// Lets only assistive tools read the content and use its accessibility
  /// actions. Returns false when the protection is not applied.
  ///
  /// It does not stop touches that a service injects at a place on the
  /// screen: Android 16 is the first version with a filter for them, and not
  /// each device has it on.
  Future<bool> setScreenControlBlocked(bool blocked) =>
      _protection(() => _host.setScreenControlBlocked(blocked));

  /// iOS: covers the app with a blur while it is not active. iOS takes the
  /// picture for the app switcher at that time, so the picture shows the
  /// blur, not your data. Returns false when the protection is not applied,
  /// and on Android: there, [setScreenCaptureBlocked] also hides the app in
  /// the recent-apps view.
  Future<bool> setAppSwitcherCovered(bool covered) =>
      _protection(() => _host.setAppSwitcherCovered(covered));

  /// Copies a secret, for example a password, with the protection of the
  /// system. Returns false when the text is not copied: on web and Linux, and
  /// when the platform side fails. This call then never copies without the
  /// protection. The app can tell the user, or copy with `Clipboard`.
  ///
  /// Android: the text has the "sensitive" mark, so the copy preview of
  /// Android 13 and later hides it. Android 12 and earlier copy the text,
  /// but do not use the mark. Android has no expiry, so [expiry] does nothing
  /// there and the text stays until the system or a new copy removes it.
  ///
  /// iOS: the text stays on this device, so the user cannot paste it on
  /// another Apple device, and iOS removes it after [expiry]. The default of
  /// 2 minutes gives time to open another app and paste.
  ///
  /// Windows: the text stays out of the clipboard history and does not go to
  /// other devices. macOS: it does not go to other Apple devices, and it has the
  /// mark of a secret, which some clipboard programs obey. On both, the app
  /// removes it after [expiry], when no other text came. **The text stays when
  /// the app ends first:** call [clearSensitiveCopy] before. A text with a zero
  /// character inside is not copied there, because only the part before it would be.
  ///
  /// It does not stop an app that can read the clipboard in that time, for
  /// example the keyboard of the user.
  Future<bool> copySensitive(String text, {Duration expiry = const Duration(minutes: 2)}) {
    if (expiry < const Duration(milliseconds: 1)) {
      throw ArgumentError.value(expiry, 'expiry', 'must be one millisecond or more');
    }
    return _protection(() => _host.copySensitive(text, expiry.inMilliseconds));
  }

  /// Windows and macOS: removes the text of the last [copySensitive] now, for
  /// example at a sign-out or before the app ends. A text that came later stays.
  ///
  /// Returns true when the text was still there and is removed. Always false on
  /// each other system.
  Future<bool> clearSensitiveCopy() => _systemProtection((calls) => calls.clearSensitiveCopy());

  /// Windows and Linux: limits what this process does, for the rest of its life.
  /// Call it as the first line of `main()`. The guard does not need to be started.
  ///
  /// Windows: a library that a plugin opens by its name comes only from the folder
  /// of the app or from the system folder, one with the name of a system library
  /// comes from the system folder, one that a program with low rights wrote does
  /// not load, and a crash report to Microsoft has no heap. The libraries that
  /// Windows opened before `main()` are not checked again. **It cannot be undone,
  /// and a plugin that finds its library through `PATH` or in the current folder
  /// stops to work.** So test each plugin of your app with it.
  ///
  /// Linux: asks the system to keep no memory image after a crash, so you also get
  /// none for your own search. A crash program can ignore it. Each program that the
  /// app starts gets the same limit.
  ///
  /// Returns true only when each part works. False can mean that some parts
  /// work. Always false on each other system.
  Future<bool> hardenProcess() => _systemProtection((calls) => calls.hardenProcess());

  /// Linux and macOS: closes the file or the folder at [path] for the other users
  /// of the computer. Dart makes a file that they can often read.
  ///
  /// A file gets the rights 0600 and a folder 0700. A link changes its target. What
  /// is in a folder keeps its own rights, but no other user can open the folder.
  /// It does not encrypt, and it does not stop another program of the same user
  /// or an administrator. Call it before you write the secret.
  ///
  /// Returns false when nothing is there, when the system refuses it or needs more
  /// than 5 seconds, when the disk keeps no such rights (many USB sticks and external
  /// disks), and always on each other system: in the data folder of the
  /// user, Windows already closes a new file for other users.
  Future<bool> protectFile(String path) => _systemProtection((calls) => calls.protectFile(path));

  /// Web: hides the app on a printed page and in "Save as PDF", or shows it there
  /// again. Use it only while a page has secret data: a user can need a printed
  /// receipt. The guard does not need to be started.
  ///
  /// It stops a print by mistake. It does not stop a screenshot, a photo or a browser
  /// extension that removes the rule. Another script of the page that replaces
  /// `document.adoptedStyleSheets` also removes it.
  ///
  /// Returns false when the browser has no such function, and always on each other
  /// system.
  Future<bool> setPrintHidden(bool hidden) => _systemProtection((calls) => calls.setPrintHidden(hidden));

  /// Reads the [wanted] facts about the system or the page, and nothing else. A fact
  /// is information, never a threat, and it is not in [serverReport]. The guard does
  /// not need to be started.
  ///
  /// A fact that is **not in the answer** does not exist on this system. **Null** means
  /// that it could not be read, so do not read it as false. Windows, macOS, Linux and web
  /// have facts, and each [SystemFact] names its systems. The answer is empty on Android
  /// and iOS. Many facts together can identify a computer: do not send or save them so.
  ///
  /// ```dart
  /// final facts = await RuntimeGuard.instance.systemFacts({SystemFact.passkeyDevice});
  /// final offersPasskey = facts[SystemFact.passkeyDevice] == true;
  /// ```
  Future<Map<SystemFact, Object?>> systemFacts(Set<SystemFact> wanted) async => switch (_host) {
        final UnsupportedHost host => await host.systemFacts(wanted),
        _ => const {},
      };

  /// **Null means that this system or this browser cannot do it:** each system except web,
  /// a page with no `https`, and a browser with its storage turned off. There is no weaker
  /// key in its place.
  ///
  /// Web: opens the signing key with this [name], or makes it. The browser keeps the
  /// private part and gives it to no script, so your server can see that the same browser
  /// signs again, and a copied token fails. It is **no proof** that the page or the visitor
  /// is honest: a script in the page can use the key too. See `doc/server.md`. The guard
  /// does not need to be started, and the package sends nothing.
  ///
  /// Use one name for each account, for example `session-` and the number of the account.
  /// A [name] has 1 to 64 letters, digits, dots, `-` or `_`. Another one throws an
  /// [ArgumentError].
  ///
  /// It throws a [PlatformException] when the browser cannot tell now if there is a key,
  /// and it never makes a new key over an old one. Try again later. A damaged key gives
  /// the same error each time: [deleteDeviceKey] repairs it, and the user signs in again.
  /// The browser can also lose the key. You then get a new one with [DeviceKey.isNew].
  ///
  /// ```dart
  /// final key = await RuntimeGuard.instance.deviceKey('session-$accountNumber');
  /// ```
  Future<DeviceKey?> deviceKey(String name) async {
    checkKeyName(name);
    return switch (_host) {
      final UnsupportedHost host => await host.calls.deviceKey(name),
      _ => null,
    };
  }

  /// Web: deletes the key with this [name], also a damaged one. Call it at the sign-out.
  /// It does nothing when there is no such key, and on each other system. With the storage
  /// of the browser turned off it can do nothing: an old key can come back with the storage.
  ///
  /// Else it throws a [PlatformException] when the key can still be there. A [DeviceKey] that
  /// is open, also in another tab, can sign until its page closes. So end the session on
  /// your server first.
  Future<void> deleteDeviceKey(String name) async {
    checkKeyName(name);
    if (_host case final UnsupportedHost host) await host.calls.deleteDeviceKey(name);
  }

  /// Windows: true when the user locked the computer. Null when nobody knows it. For
  /// `RuntimeGuardIdleTimeout`.
  @internal
  Future<bool?> isSystemLocked() async => switch (_host) {
        final UnsupportedHost host => await host.isLocked(),
        _ => null,
      };

  /// For `RuntimeGuardProtectedKeyboard`, which counts the fields.
  @internal
  Future<bool> setKeyboardProtected(bool isOn) => _systemProtection((calls) => calls.setKeyboardProtected(isOn));

  /// Handles a result as if the platform sent it. For tests only.
  @visibleForTesting
  ThreatResult? debugHandleNativeResult(CheckResultMessage message) => _handle(message);

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    final config = _config;
    if (config == null) return;
    if (_isBackground(state)) _wasInBackground = true;
    if (state == AppLifecycleState.resumed) {
      final isReturn = _wasInBackground;
      _wasInBackground = false;
      // A permission question only takes the focus for a moment. But the user
      // can also change a setting there, for example turn off a VPN that blocks the app.
      if (config.rescanOnResume &&
          (isReturn || _blockingThreats.value.isNotEmpty || _sinceScan.elapsed >= _focusScanInterval)) {
        unawaited(scanAgain());
      } else {
        // A window that opened before the app came to the front has no block yet.
        _renewCaptureBlock();
      }
    }
    // The time check saves how long the device was on. Flutter gives "paused"
    // one time on the way to the background, and "hidden" also on the way back.
    // No time limit: the system can stop the app during this check, and a limit
    // would then end first and give "unknown" for an honest user.
    if (state == AppLifecycleState.paused) _recheckTime(config, null);
  }

  /// Runs the time check alone, when it is selected. An equal result is not
  /// published again.
  void _recheckTime(RuntimeGuardConfig config, Duration? timeout) {
    if (!config.checks.containsKey(Threat.timeSpoofing)) return;
    unawaited(_checkAndHandle(Threat.timeSpoofing, config, timeout, onlyChange: true));
  }

  /// Runs [action] after each earlier start() and stop() completed, so
  /// two calls never set up or tear down the guard at the same time.
  Future<void> _serialized(Future<void> Function() action) {
    final result = (_lifecycle ?? Future<void>.value()).then((_) => action());
    final done = result.catchError((Object _) {});
    _lifecycle = done;
    unawaited(done.then((_) {
      if (identical(_lifecycle, done)) _lifecycle = null;
    }));
    return result;
  }

  /// Finds a mistake in [config] in a debug build, before the present guard stops.
  static void _debugCheck(RuntimeGuardConfig config) {
    assert(
      [
        ...config.android.signingCertificateHashes,
        ...config.android.blockedSigningCertificateHashes,
        for (final app in config.android.acceptedApps)
          ?app.certificateHash,
        ...config.android.trustedBootKeys,
      ].every(_isSha256Hex),
      'signingCertificateHashes, blockedSigningCertificateHashes, trustedBootKeys and '
      'the hashes of acceptedApps must be SHA-256 hashes: 64 hex characters each.',
    );
    assert(
      config.timeTolerance >= const Duration(seconds: 1),
      'timeTolerance must be one second or more.',
    );
    assert(
      [...?config.web?.allowedOrigins, ...?config.web?.allowedFrameOrigins].every((entry) => originOf(entry) != null),
      'allowedOrigins and allowedFrameOrigins must be full addresses, for example https://app.example.com. '
      'Write a name with other letters in its xn-- form. A wildcard is not supported: name each address.',
    );
    assert(
      !(config.windows?.watchedPrograms ?? const []).any((name) => !name.contains('.') || name.contains(RegExp(r'[\\/]'))),
      'watchedPrograms of WindowsGuardConfig must be file names with no path, for example example.exe.',
    );
    assert(debugCheckReasonKeys([...config.reasonStrengths.keys, ...config.ignoredReasons]));
  }

  Future<void> _setUp(RuntimeGuardConfig config) async {
    // Not for the guard of a test.
    assert(!identical(this, instance) || debugPrintChecks(
        config.checks.keys,
        systemName,
        turnedOn: switch (defaultTargetPlatform) {
          _ when kIsWeb => {...?config.web?.checks},
          TargetPlatform.windows => {...?config.windows?.checks},
          TargetPlatform.macOS => {...?config.macos?.checks},
          TargetPlatform.linux => {...?config.linux?.checks},
          _ => null,
        },
      ),
    );
    _config = config;
    WidgetsFlutterBinding.ensureInitialized().addObserver(this);
    _wasInBackground = _isInBackground;
    RuntimeGuardFlutterApi.setUp(_ResultReceiver(_handle));

    final liveThreats = config.checks.keys.where(_liveThreats.contains).toList();
    if (liveThreats.isNotEmpty) {
      try {
        await _ask(() => _host.startMonitoring(liveThreats));
        if (_host is UnsupportedHost) {
          // A scan does not read these threats, so it cannot report them.
          final liveOnly = liveThreats.where(_liveOnlyThreats.contains);
          (await Future.wait([
            for (final threat in liveOnly) _runCheck(threat, config, config.scanTimeout),
          ]))
              .forEach(_handle);
        }
      } on Exception catch (error) {
        for (final threat in liveThreats.where(_liveOnlyThreats.contains)) {
          _handle(_unknown(threat, _failure(error)));
        }
      }
    }

    final interval = config.rescanInterval;
    if (interval != null) {
      _rescanTimer = Timer.periodic(interval, (_) {
        if (isStarted && !_isInBackground) unawaited(scan());
      });
    }
  }

  static bool get _isInBackground => _isBackground(WidgetsBinding.instance.lifecycleState);

  static bool _isBackground(AppLifecycleState? state) => switch (state) {
        AppLifecycleState.hidden || AppLifecycleState.paused || AppLifecycleState.detached => true,
        // Null: the system did not report a state yet.
        AppLifecycleState.resumed || AppLifecycleState.inactive || null => false,
      };

  /// With [next], the guard starts again at once: the app must not be open
  /// between the old block and the first result of the new check.
  Future<void> _stop({RuntimeGuardConfig? next}) async {
    if (next == null) _blockingThreats.value = const [];
    if (_config == null) return;
    _config = null;
    _run++;
    _runningScan = null;
    _openChecks.clear();
    _nextChecks.clear();
    _rescanTimer?.cancel();
    _rescanTimer = null;
    WidgetsBinding.instance.removeObserver(this);
    // With no receiver, Flutter keeps the last result and gives it to the next
    // start(). That is right only when the guard starts again at once.
    RuntimeGuardFlutterApi.setUp(next == null ? _ResultReceiver((_) {}) : null);
    _latest.clear();
    _latestOrder.clear();
    _closeReported.clear();
    _closeWaiting.clear();
    if (next != null) {
      _blockingThreats.value = List.unmodifiable([
        for (final result in _blockingThreats.value)
          ?_judgeAgain(result, next),
      ]);
    }
    try {
      await _ask(_host.stopMonitoring);
    } on Exception {
      // The listeners end with the platform side. Nothing more to stop.
    }
  }

  Future<bool> _protection(Future<bool> Function() apply) async {
    try {
      return await _ask(apply);
    } on Exception {
      return false;
    }
  }

  /// Runs a call that only desktop systems have.
  Future<bool> _systemProtection(FutureOr<bool> Function(SystemCalls calls) call) async => switch (_host) {
        final UnsupportedHost host => await host.protect(call),
        _ => false,
      };

  void _forgetClose(Threat threat) {
    _closeReported.remove(threat);
    _closeWaiting.remove(threat);
  }

  /// Calls the hook of the app, then ends the process. Another threat that
  /// comes while the hook runs waits: it gets its call when the process did
  /// not end. Then each scan tries to close, with no new call of the hook
  /// for a threat that is still there.
  Future<void> _close(ThreatResult result, RuntimeGuardConfig config) async {
    if (_closing) {
      if (!_closeReported.contains(result.threat)) _closeWaiting[result.threat] = result;
      return;
    }
    final run = _run;
    final isNew = _closeReported.add(result.threat);
    _closing = isNew;
    final beforeClose = config.beforeClose;
    if (beforeClose != null && isNew) {
      try {
        await beforeClose(result).timeout(_beforeCloseLimit);
      } on Object {
        // The app must close also when its hook fails or is too slow.
      }
    }
    try {
      // stop() or a new configuration can come while the hook runs.
      if (run == _run) {
        await _ask(switch (_host) {
          final UnsupportedHost host => () => host.closeSystemApp(config),
          final host => host.closeApp,
        });
      }
    } on Exception {
      // The result of the check is already published to the app.
    } finally {
      if (isNew) {
        _closing = false;
        // stop() empties the list, so a waiting threat is always from the run of now.
        final next = _closeWaiting.remove(_closeWaiting.keys.firstOrNull);
        if (next != null) unawaited(_close(next, _config!));
      }
    }
  }

  static bool _isSha256Hex(String hash) =>
      RegExp(r'^[0-9a-fA-F]{64}$').hasMatch(hash.replaceAll(RegExp('[^0-9a-zA-Z]'), ''));

  /// Runs [call] and turns an answer that cannot be read into an [Exception].
  /// Dart gives an [Error] for it, and `on Exception` does not catch that.
  /// A [StateError] goes to the app: Flutter gives it in a background isolate
  /// with no messenger, which is a mistake in the code of the app.
  static Future<T> _ask<T>(Future<T> Function() call) async {
    try {
      return await call();
    } on TypeError catch (error) {
      throw FormatException('$error');
    } on RangeError catch (error) {
      // The answer has an enum value that this version does not know, or a value is missing.
      throw FormatException('$error');
    }
  }

  /// Flutter gives the code `channel-error` when nothing answers on the channel.
  static String _failure(Exception error) => switch (error) {
        TimeoutException() => _timeoutReason,
        PlatformException(code: 'channel-error') => _noNativeSideReason,
        _ => _errorReason,
      };

  static CheckResultMessage _unknown(Threat threat, String reason) =>
      CheckResultMessage(threat: threat, state: CheckState.unknown, reasons: [reason]);

  /// Each check is a call of its own with its own time limit: a slow
  /// check loses only its own result, not the results of the others. On a
  /// desktop the reads wait for each other, see `SlowReads`.
  Future<List<ThreatResult>> _scan(RuntimeGuardConfig config, {required bool again}) async {
    _renewCaptureBlock();
    final run = _run;
    final threats = config.checks.keys.where((t) => !_liveOnlyThreats.contains(t));
    _sinceScan
      ..reset()
      ..start();
    final results = await Future.wait([
      for (final threat in threats)
        switch (_openChecks[threat]) {
          null => _openCheck(threat, config),
          final open => again ? _checkAfter(open, threat, config) : open,
        },
    ]);
    // The guard can stop or start again while the native scan runs.
    if (run != _run) return const [];
    return [
      for (final result in results)
        ?result,
    ];
  }

  void _renewCaptureBlock() {
    if (_host case final UnsupportedHost host) unawaited(host.renewCaptureBlock());
  }

  Future<ThreatResult?> _openCheck(Threat threat, RuntimeGuardConfig config) {
    final check = _checkAndHandle(threat, config, config.scanTimeout);
    _openChecks[threat] = check;
    return check.whenComplete(() {
      if (identical(_openChecks[threat], check)) _openChecks.remove(threat);
    });
  }

  /// Runs one more check after [open]. All scans that wait for [open] share it.
  Future<ThreatResult?> _checkAfter(Future<ThreatResult?> open, Threat threat, RuntimeGuardConfig config) {
    final run = _run;
    return _nextChecks[threat] ??= open.then((_) {
      if (run != _run) return null;
      // Not at its end: a later request must not get the answer of a check that runs.
      unawaited(_nextChecks.remove(threat));
      return _openCheck(threat, config);
    });
  }

  /// Runs one check and handles its result at once. A newer result of the
  /// same threat stays, and is returned.
  Future<ThreatResult?> _checkAndHandle(
    Threat threat,
    RuntimeGuardConfig config,
    Duration? timeout, {
    bool onlyChange = false,
  }) async {
    final run = _run;
    final order = ++_order;
    final message = await _runCheck(threat, config, timeout);
    if (run != _run) return null;
    if ((_latestOrder[threat] ?? 0) > order) return _latest[threat];
    return _handle(message, order, onlyChange);
  }

  /// A check that did not run is "unknown". It is never "clean".
  Future<CheckResultMessage> _runCheck(
    Threat threat,
    RuntimeGuardConfig config,
    Duration? timeout,
  ) async {
    try {
      return await _ask(() async {
        final nativeConfig = _nativeConfig(config, threat);
        final answer = switch (_host) {
          final UnsupportedHost host => host.runSystemChecks([threat], nativeConfig, config),
          final host => host.runChecks([threat], nativeConfig),
        };
        final messages = await (timeout == null ? answer : answer.timeout(timeout));
        final message = messages.firstWhere(
          (m) => m.threat == threat,
          orElse: () => _unknown(threat, _errorReason),
        );
        // The copy reads each reason here, so a wrong type gives its error here.
        return CheckResultMessage(threat: threat, state: message.state, reasons: [...message.reasons]);
      });
    } on Exception catch (error) {
      return _unknown(threat, _failure(error));
    }
  }

  ThreatResult _judge(CheckResultMessage message, RuntimeGuardConfig config, ThreatAction action) =>
      judgeResult(message, config, action, isDartHost: _host is UnsupportedHost);

  /// The lists of unsafe apps can be long, and only the malware check reads
  /// them. So the message of each other [threat] has empty lists.
  NativeConfigMessage _nativeConfig(RuntimeGuardConfig config, Threat threat) {
    final isMalware = threat == Threat.malware;
    return NativeConfigMessage(
      androidSigningCertificateHashes: config.android.signingCertificateHashes,
      androidPackageNames: config.android.packageNames,
      androidAllowedInstallers: config.android.allowedInstallers,
      androidBlockedPackageNames: isMalware ? config.android.blockedPackageNames : const [],
      androidWatchedPackageNames: isMalware ? config.android.watchedPackageNames : const [],
      androidBlockedSigningCertificateHashes: isMalware ? config.android.blockedSigningCertificateHashes : const [],
      androidRiskyPermissionSets: isMalware ? config.android.riskyPermissionSets : const [],
      androidTrustedAppSources: isMalware ? config.android.trustedAppSources : const [],
      androidAcceptedApps: [
        for (final app in config.android.acceptedApps)
          AcceptedAppMessage(packageName: app.packageName, certificateHash: app.certificateHash),
      ],
      androidTrustedBootKeys: config.android.trustedBootKeys,
      iosBundleIds: config.ios.bundleIds,
      iosTeamIds: config.ios.teamIds,
      iosAllowedMarketplaces: config.ios.allowedMarketplaces,
      iosAccessoryLocationIsThreat: config.ios.accessoryLocationIsThreat,
      // A development build must stay open for the debugger.
      iosDenyDebugger: config.ios.denyDebugger && kReleaseMode,
      // With zero, each clock is wrong.
      timeToleranceSeconds: max(1, config.timeTolerance.inSeconds),
    );
  }

  /// Publishes one native result and applies its action. Returns null for
  /// a threat that the configuration does not select. A live result has no
  /// [order]: it is the newest, but "unknown" is no news for a running check.
  ThreatResult? _handle(CheckResultMessage message, [int? order, bool onlyChange = false]) {
    final config = _config;
    final action = config?.checks[message.threat];
    if (config == null || action == null) return null;

    final result = _judge(message, config, action);
    final latest = _latest[result.threat];
    _latest[result.threat] = result;
    if (order != null || result.state != CheckState.unknown) {
      _latestOrder[result.threat] = order ?? ++_order;
    }
    // An app that sends each result to its server and gives each response time
    // to setTrustedTime() would make an endless loop.
    if (onlyChange && latest?.state == result.state && listEquals(latest?.reasons, result.reasons)) {
      return result;
    }
    _results.add(result);
    _apply(result, config);
    return result;
  }

  void _apply(ThreatResult result, RuntimeGuardConfig config) {
    final acts = config.enforce && result.isThreat;
    // The close action also blocks: the app stays covered until the process ends.
    final blocks = acts && result.action != ThreatAction.report;
    if (blocks || !_keepsBlock(result)) _setBlocking(result.threat, blocks ? result : null);
    if (acts && result.action == ThreatAction.close) {
      unawaited(_close(result, config));
    } else if (result.state != CheckState.unknown) {
      _forgetClose(result.threat);
    }
  }

  /// The present block under a new configuration, or null when [config] does not block for it.
  ThreatResult? _judgeAgain(ThreatResult result, RuntimeGuardConfig config) {
    final action = config.checks[result.threat];
    if (!config.enforce || action == null || action == ThreatAction.report) return null;
    final message = CheckResultMessage(threat: result.threat, state: result.state, reasons: result.reasons);
    final judged = _judge(message, config, action);
    return judged.isThreat ? judged : null;
  }

  /// "Unknown" does not say that the threat went away, so an earlier block stays.
  /// Two cases do not count: no scan reads a live-only threat, so its block would
  /// stay without end, and Android 17 hides that a developer setting is off.
  static bool _keepsBlock(ThreatResult result) =>
      result.state == CheckState.unknown &&
      !_liveOnlyThreats.contains(result.threat) &&
      !result.reasonKeys.any(_hiddenOffReasons.contains);

  void _setBlocking(Threat threat, ThreatResult? result) {
    final blocking = {for (final r in _blockingThreats.value) r.threat: r};
    if (result == null && blocking.remove(threat) == null) return;
    if (result != null) blocking[threat] = result;
    // The order of the checks, so the block screen does not depend on which check is ready first.
    _blockingThreats.value = List.unmodifiable([
      // No configuration: start() replaces it at this moment.
      for (final selected in _config?.checks.keys ?? blocking.keys)
        ?blocking[selected],
    ]);
  }
}

class _ResultReceiver implements RuntimeGuardFlutterApi {
  _ResultReceiver(this._onResult);

  final void Function(CheckResultMessage) _onResult;

  @override
  void onResult(CheckResultMessage result) => _onResult(result);
}
