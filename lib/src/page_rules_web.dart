import 'messages.g.dart';
import 'system_checks.dart';

/// The decisions of the checks for a browser page. Each function gets the values
/// that the page read, null for a failed read, so a test has all cases.

SystemAnswer _unknown(String reason) => (state: CheckState.unknown, reasons: [reason]);

/// The scheme, the host and the port of [address] as a browser writes them. Null
/// when it is not a full web address.
String? originOf(String address) {
  final uri = Uri.tryParse(address);
  if (uri == null || !(uri.isScheme('https') || uri.isScheme('http'))) return null;
  // Dart does not change other letters to the xn-- form of a browser.
  return uri.host.isEmpty || uri.host.contains('%') ? null : uri.origin;
}

/// Compares the address of the [page] with [allowed]. [security] is the address
/// that the browser uses for its own rules: `null` as a text in a sandboxed frame.
SystemAnswer checkAddress(List<String> allowed, {required String? page, required String? security}) {
  if (allowed.isEmpty) return (state: CheckState.notSupported, reasons: const ['web_not_configured']);
  if (page == null || security == null) return _unknown('web_page_not_readable');
  if (security == 'null' || originOf(page) == null) return _unknown('web_address_hidden');
  final origins = allowed.map(originOf);
  if (origins.contains(page)) return (state: CheckState.clean, reasons: const []);
  if (origins.contains(null)) return _unknown('web_bad_address_configuration');
  final host = Uri.parse(page).host;
  return (
    state: CheckState.detected,
    reasons: [
      if (host.endsWith('.translate.goog') || host == 'translate.googleusercontent.com')
        'web_translated_page'
      // Microsoft Defender for Cloud Apps opens the app of a company under these names.
      else if (const ['.mcas.ms', '.mcas-gov.us', '.mcas-gov.ms'].any(host.endsWith))
        'web_company_proxy'
      else
        'web_other_address:$page',
    ],
  );
}

/// The pages around this one. [parents] is null in a browser with no list of them.
/// [isOwnTop] is true when the page is in no frame, or when the direct parent and the
/// top page are of its site.
typedef PageFrame = ({List<String>? parents, bool isOwnTop});

/// Compares the parents of the page with [allowed] and with its [own] address.
SystemAnswer checkFrames(List<String> allowed, {required String? own, required PageFrame? frame}) {
  if (own == null || frame == null) return _unknown('web_frame_not_readable');
  final parents = frame.parents;
  if (parents == null && !frame.isOwnTop) {
    return allowed.isEmpty
        ? (state: CheckState.detected, reasons: const ['web_framed'])
        : _unknown('web_frame_not_readable');
  }
  final permitted = {own, ...allowed.map(originOf)};
  // A parent that hides its address gives the text `null`. An attacker would do that.
  final foreign = {...?parents}.difference(permitted);
  if (foreign.isEmpty) return (state: CheckState.clean, reasons: const []);
  if (permitted.contains(null)) return _unknown('web_bad_address_configuration');
  return (state: CheckState.detected, reasons: [for (final parent in foreign) 'web_framed:$parent']);
}

/// One answer for the checks of one threat: detected wins, then unknown, then clean.
SystemAnswer joinAnswers(List<SystemAnswer> answers) {
  for (final state in const [CheckState.detected, CheckState.unknown, CheckState.clean]) {
    final same = answers.where((answer) => answer.state == state);
    if (same.isNotEmpty) return (state: state, reasons: [for (final answer in same) ...answer.reasons]);
  }
  return answers.first;
}

/// Looks at what the browser says about itself. Never clean: a tool can hide.
SystemAnswer checkAutomation({required bool? driver, required String? userAgent}) {
  final reasons = [
    if (driver ?? false) 'web_driver',
    if (userAgent?.contains('HeadlessChrome/') ?? false) 'web_headless',
  ];
  if (reasons.isNotEmpty) return (state: CheckState.detected, reasons: reasons);
  if (driver == null || userAgent == null) return _unknown('web_automation_not_readable');
  return (state: CheckState.notSupported, reasons: const ['web_automation_not_proved']);
}

/// Null for a release build: a page cannot see the developer tools of the browser.
SystemAnswer? checkDebugBuild({required bool isRelease}) =>
    isRelease ? null : (state: CheckState.detected, reasons: const ['web_debug_build']);

/// Looks at the [name] of a class in this build. Null for a short name: that is not
/// obfuscation.
SystemAnswer? checkNames(String name) =>
    name.startsWith('minified:') ? null : (state: CheckState.detected, reasons: const ['web_names_readable']);

/// The [address] for the close action, or null when the page must not open it. An
/// address in the folder of the app would start the app again, without end. [base]
/// is the `<base href>` of the app as a full address.
String? closeTarget(String address, String base) {
  final (target, app) = (Uri.tryParse(address), Uri.tryParse(base));
  if (target == null || !target.isScheme('https') || originOf(address) == null) return null;
  if (app == null || originOf(base) == null) return null;
  // A server can ignore the case, and often sends `/app` to `/app/` or HTTP to HTTPS.
  final isInApp = target.host == app.host &&
      '${target.path}/'.toLowerCase().startsWith(app.resolve('.').path.toLowerCase());
  return isInApp ? null : target.toString();
}
