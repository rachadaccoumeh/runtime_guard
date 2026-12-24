import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:runtime_guard/runtime_guard.dart';

import 'example_location.dart';

/// Lab build options, all off by default:
/// `--dart-define=REPORT_URL=https://...` sends the report after each scan,
/// `--dart-define=AUTO_COPY=true` copies the report once after the first scan,
/// `--dart-define=CERT_SHA256=<64 hex characters>` gives `appIntegrity` the certificate that signs the Android build.
const _reportUrl = String.fromEnvironment('REPORT_URL');
const _autoCopy = bool.fromEnvironment('AUTO_COPY');
const _certificateHash = String.fromEnvironment('CERT_SHA256');

void main() {
  runApp(const ExampleApp());
}

/// Shows each check result live, and lets a tester select the action of
/// each check.
class ExampleApp extends StatelessWidget {
  const ExampleApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'runtime_guard example',
      theme: ThemeData(colorSchemeSeed: Colors.indigo),
      darkTheme: ThemeData(colorSchemeSeed: Colors.indigo, brightness: Brightness.dark),
      builder: (context, child) => RuntimeGuardScope(child: child!),
      home: const ChecksPage(),
    );
  }
}

class ChecksPage extends StatefulWidget {
  const ChecksPage({super.key});

  @override
  State<ChecksPage> createState() => _ChecksPageState();
}

class _ChecksPageState extends State<ChecksPage> {
  final RuntimeGuard _guard = RuntimeGuard.instance;
  final Map<Threat, ThreatAction> _actions = {
    for (final threat in Threat.values) threat: ThreatAction.report,
  };
  final Map<_Protection, bool> _protections = {};

  StreamSubscription<ThreatResult>? _subscription;
  bool _enforce = false;
  bool _scanning = false;
  String? _lastLocation;
  InstallSource? _installSource;
  DeviceId? _deviceId;

  @override
  void initState() {
    super.initState();
    final firstReads = [_readInstallSource(), _readDeviceId()];
    _subscription = _guard.results.listen((result) {
      // The device log is the lab report of a release build.
      debugPrint('RESULT ${result.threat.name}: ${result.state.name} ${result.reasons}');
      setState(() {});
    });
    final firstScan = _restart();
    if (_autoCopy) unawaited(Future.wait([...firstReads, firstScan]).then((_) => _copyReport()));
  }

  @override
  void dispose() {
    unawaited(_subscription?.cancel());
    unawaited(_guard.stop());
    super.dispose();
  }

  String get _installSourceText {
    final source = _installSource;
    if (source == null) return 'Reading';
    return [source.kind.name, if (source.installer != null) source.installer!, ...source.signals].join(' · ');
  }

  Future<void> _readInstallSource() async {
    final source = await _guard.installSource();
    debugPrint('INSTALL_SOURCE ${source.kind.name}: ${source.installer} ${source.signals}');
    if (mounted) setState(() => _installSource = source);
  }

  String get _deviceIdText {
    final id = _deviceId;
    if (id == null) return 'Reading';
    return [id.kind.name, if (id.value != null) id.value!, ...id.signals].join(' · ');
  }

  Future<void> _readDeviceId() async {
    final id = await _guard.deviceId();
    debugPrint('DEVICE_ID ${id.kind.name}: ${id.value} ${id.signals}');
    if (mounted) setState(() => _deviceId = id);
  }

  Future<void> _restart() => _run(
        () => _guard.start(
          RuntimeGuardConfig(
            checks: Map.of(_actions),
            enforce: _enforce,
            android: const AndroidGuardConfig(
              signingCertificateHashes: [if (_certificateHash != '') _certificateHash],
            ),
          ),
        ),
      );

  /// The lab report holds all: each result, the install source and the device id.
  Future<String> _report() async => const JsonEncoder.withIndent('  ').convert({
        'platform': defaultTargetPlatform.name,
        'results': [for (final result in _guard.latestResults.values) result.toJson()],
        'installSource': (await _guard.installSource()).toJson(),
        'deviceId': (await _guard.deviceId()).toJson(),
      });

  /// A real app sends with its own client and login token, see the README.
  Future<void> _sendReport() async {
    final client = HttpClient();
    try {
      final request = await client.postUrl(Uri.parse(_reportUrl));
      final body = utf8.encode(await _report());
      request.headers.contentType = ContentType.json;
      request.contentLength = body.length;
      request.add(body);
      await (await request.close()).drain<void>();
    } on Exception catch (error) {
      debugPrint('REPORT not sent: $error');
    } finally {
      client.close();
    }
  }

  Future<void> _copyReport() async {
    await Clipboard.setData(ClipboardData(text: await _report()));
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('Report copied')));
  }

  Future<void> _run(Future<void> Function() work) async {
    setState(() => _scanning = true);
    try {
      await work();
      if (_reportUrl.isNotEmpty) unawaited(_sendReport());
    } finally {
      if (mounted) setState(() => _scanning = false);
    }
  }

  /// The app reads the location, as an app with a check-in does. Then the
  /// scan judges that location.
  Future<void> _readLocation() async {
    final location = await readExampleLocation();
    if (!mounted) return;
    setState(() => _lastLocation = location);
    await _run(_guard.scan);
  }

  Future<void> _setProtection(_Protection protection, bool on) async {
    final applied = await switch (protection) {
      _Protection.screenCapture => _guard.setScreenCaptureBlocked(on),
      _Protection.overlayWindows => _guard.setOverlayWindowsBlocked(on),
      _Protection.screenControl => _guard.setScreenControlBlocked(on),
      _Protection.appSwitcher => _guard.setAppSwitcherCovered(on),
    };
    if (!mounted) return;
    setState(() => _protections[protection] = applied && on);
    if (!applied) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('${protection.label} is not available on this device.')),
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    final results = _guard.latestResults;
    return Scaffold(
      appBar: AppBar(
        title: const Text('runtime_guard'),
        actions: [
          IconButton(
            onPressed: _copyReport,
            icon: const Icon(Icons.copy),
            tooltip: 'Copy report',
          ),
        ],
        bottom: _scanning
            ? const PreferredSize(
                preferredSize: Size.fromHeight(4),
                child: LinearProgressIndicator(),
              )
            : null,
      ),
      floatingActionButton: FloatingActionButton.extended(
        onPressed: _scanning ? null : () => _run(_guard.scan),
        icon: const Icon(Icons.refresh),
        label: const Text('Scan now'),
      ),
      body: ListView(
        padding: const EdgeInsets.only(bottom: 96),
        children: [
          SwitchListTile(
            title: const Text('Enforce actions'),
            subtitle: const Text('Off: each check only reports. On: block screen and close are active.'),
            value: _enforce,
            onChanged: (value) {
              setState(() => _enforce = value);
              unawaited(_restart());
            },
          ),
          for (final protection in _Protection.values)
            SwitchListTile(
              title: Text(protection.label),
              value: _protections[protection] ?? false,
              onChanged: (on) => _setProtection(protection, on),
            ),
          ListTile(
            title: const Text('Test only: use the device time as the trusted time'),
            subtitle: const Text('It stays saved until the next one. Then change the device clock and scan again.'),
            trailing: const Icon(Icons.schedule),
            // A real app must give the time of its server: the device clock can be wrong.
            onTap: () => _guard.setTrustedTime(DateTime.now()),
          ),
          ListTile(
            title: const Text('Read the device location'),
            subtitle: Text(_lastLocation ?? 'Asks for the location permission, reads one location, then scans.'),
            trailing: const Icon(Icons.my_location),
            onTap: _scanning ? null : _readLocation,
          ),
          ListTile(
            title: const Text('Install source'),
            subtitle: Text(_installSourceText),
            trailing: const Icon(Icons.storefront),
          ),
          ListTile(
            title: const Text('Device id'),
            subtitle: Text(_deviceIdText),
            trailing: const Icon(Icons.fingerprint),
          ),
          const Divider(),
          for (final threat in Threat.values)
            _ThreatTile(
              threat: threat,
              result: results[threat],
              action: _actions[threat]!,
              onActionChanged: (action) {
                setState(() => _actions[threat] = action);
                unawaited(_restart());
              },
            ),
        ],
      ),
    );
  }
}

enum _Protection {
  screenCapture('Block screen capture'),
  overlayWindows('Block overlay windows'),
  screenControl('Block screen control'),
  appSwitcher('Cover in the app switcher');

  const _Protection(this.label);

  final String label;
}

class _ThreatTile extends StatelessWidget {
  const _ThreatTile({
    required this.threat,
    required this.result,
    required this.action,
    required this.onActionChanged,
  });

  final Threat threat;
  final ThreatResult? result;
  final ThreatAction action;
  final ValueChanged<ThreatAction> onActionChanged;

  @override
  Widget build(BuildContext context) {
    final state = result?.state;
    final reasons = result?.reasons ?? const [];
    return ListTile(
      leading: Icon(_icon(state), color: _color(context, state)),
      title: Text(threat.name),
      subtitle: Text(
        [state?.name ?? 'no result yet', if (reasons.isNotEmpty) reasons.join(', ')].join(' · '),
      ),
      trailing: PopupMenuButton<ThreatAction>(
        initialValue: action,
        onSelected: onActionChanged,
        itemBuilder: (context) => [
          for (final option in ThreatAction.values)
            PopupMenuItem(value: option, child: Text(option.name)),
        ],
        child: Chip(label: Text(action.name)),
      ),
    );
  }

  IconData _icon(CheckState? state) => switch (state) {
        CheckState.clean => Icons.check_circle,
        CheckState.detected => Icons.warning_amber_rounded,
        CheckState.unknown => Icons.help_outline,
        CheckState.notSupported => Icons.block,
        null => Icons.hourglass_empty,
      };

  Color _color(BuildContext context, CheckState? state) {
    final scheme = Theme.of(context).colorScheme;
    return switch (state) {
      CheckState.clean => Colors.green,
      CheckState.detected => scheme.error,
      CheckState.unknown => Colors.orange,
      CheckState.notSupported || null => scheme.outline,
    };
  }
}
